# NetPulse: real-time network monitor

NetPulse tells you when your services are down or slow before your users do.
It probes endpoints over **TCP, HTTP(S), DNS and TLS**, breaks each request's
latency down by network phase, streams every result live to a browser over a
**hand-written WebSocket server**, and sends Discord or Slack alerts when a target's health changes.

It's written in Go with **zero third-party dependencies**. The DNS resolver, the WebSocket
protocol, the SSRF guard, the rate limiter and the stats engine are all built
from scratch on the standard library.

![NetPulse dashboard](docs/dashboard.png)
<sub>Dashboard running against local demo services: one healthy, one slow, one down.</sub>

---

## The problem

Outages usually reach you as a customer complaint. Even when you do know a service is
"slow", you can't tell whether to blame DNS, the network, the TLS handshake or the
application. NetPulse answers both questions continuously:

* **Is it up?** Active probes run on a schedule. Hysteresis decides *up / degraded / down*,
  so one lost packet doesn't page anyone.
* **Where does the time go?** Each HTTP probe is split into DNS lookup → TCP connect
  → TLS handshake → server time-to-first-byte (TTFB).
* **How bad is it?** Rolling availability, packet-loss %, p50/p95/p99 latency and
  RFC 3550 jitter per target.
* **Which DNS resolver is fastest from here?** A built-in race queries Cloudflare,
  Google, Quad9 and OpenDNS concurrently and compares their answers and RTT.

## Features

| Area | What it does |
|---|---|
| **Probes** | TCP 3-way-handshake latency · HTTP(S) with `httptrace` phase timing and status checks · DNS (A/AAAA/CNAME/MX/TXT/NS) against any resolver · TLS version, cipher and certificate-expiry warning |
| **DNS client (RFC 1035)** | Hand-encoded queries, a parser with **name-compression pointers** (and loop detection), random transaction IDs, stray-datagram rejection, **UDP→TCP fallback on truncation** (TC bit, RFC 7766) using 2-byte length framing |
| **WebSocket (RFC 6455)** | Opening handshake (`Sec-WebSocket-Accept` = base64(SHA-1(key + GUID))), frame codec with 7/16/64-bit lengths, client-mask enforcement, fragmentation reassembly, ping/pong keepalive, close handshake, **Origin check** against cross-site WebSocket hijacking |
| **Real-time fan-out** | Pub/sub hub with bounded per-client queues. Slow consumers are dropped instead of stalling everyone (back-pressure). Clients reconnect with exponential backoff. |
| **Health state machine** | `pending → up ⇄ degraded → down` with configurable fail/recover thresholds (flap suppression). Incidents open and close automatically with their duration. |
| **Statistics** | Ring buffer per target · availability / loss · min/avg/max · p50/p95/p99 (linear interpolation) · RFC 3550 inter-arrival jitter |
| **Alerting** | One webhook URL that works for Discord **and** Slack. Retries with exponential backoff on 5xx/429 and doesn't retry 4xx. |
| **Security** | **SSRF guard** in the dialer's `Control` hook. It checks the *resolved* IP of every connection, so DNS rebinding is blocked too. Blocks RFC 1918, loopback, link-local (cloud metadata `169.254.169.254`), CGNAT, ULA and multicast. Bearer admin token compared in constant time. Per-IP **token-bucket rate limiting**. Strict CSP. `DisallowUnknownFields` and body size limits. |
| **Ops** | Structured JSON logs · graceful shutdown · atomic state persistence (write-temp-then-rename) · `/healthz` · ~16 MB distroless image running as non-root · CI with `-race` |

## Architecture

```mermaid
flowchart LR
    subgraph NetPulse["NetPulse (single Go binary)"]
        S[Scheduler<br/>1 goroutine per target<br/>+ concurrency semaphore] --> P[Prober]
        P -->|guarded dialer| G{{SSRF guard<br/>checks resolved IP}}
        P --> D[DNS client<br/>RFC 1035, UDP→TCP]
        P --> R[Result]
        R --> M[Monitor<br/>ring buffers · stats ·<br/>state machine · incidents]
        M -->|events| H[WebSocket hub<br/>RFC 6455]
        M -->|transitions| A[Webhook alerter]
        API[REST API<br/>+ rate limiter] --> M
    end
    G --> I[(Internet targets)]
    D --> I
    H <-->|wss://| B[Browser dashboard]
    API <-->|https://| B
    A --> W[Discord / Slack]
```

```
cmd/netpulse/        entrypoint, config from env, graceful shutdown
internal/dnsclient/  DNS wire format + UDP/TCP stub resolver
internal/websocket/  RFC 6455 server + broadcast hub
internal/probe/      TCP / HTTP / DNS / TLS checks, error classification
internal/monitor/    scheduler, ring buffer, stats, state machine, incidents
internal/netguard/   SSRF protection (dial-time IP policy)
internal/alert/      Discord/Slack webhook notifier
internal/ratelimit/  per-key token bucket
internal/server/     REST API, middleware, WebSocket endpoint
web/static/          dashboard (vanilla JS + SVG charts, embedded in the binary)
```

## Run it

```bash
go run ./cmd/netpulse            # http://localhost:8080 with demo targets
```

```bash
make test                        # go vet + go test -race ./...
```

```bash
docker build -t netpulse . && docker run --rm -p 8080:8080 netpulse
```

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Listen port |
| `ADMIN_TOKEN` | *(empty = open)* | Required as `Authorization: Bearer …` to add/remove targets |
| `ALERT_WEBHOOK_URL` | | Discord or Slack incoming-webhook URL |
| `ALLOW_PRIVATE` | `false` | Allow probing private/loopback addresses (for LAN use) |
| `TRUST_PROXY` | `false` | Read the client IP from proxy headers (set on Render) |
| `FAIL_THRESHOLD` / `RECOVER_THRESHOLD` | `3` / `2` | Consecutive probes needed to go down or recover |
| `TARGETS_FILE` | | JSON seed file (see `targets.example.json`) |
| `DATA_DIR` | `./data` | Where `targets.json` is persisted |
| `WINDOW`, `MAX_TARGETS`, `CONCURRENCY` | `300`, `50`, `16` | Samples kept per target, target cap, probes in flight |

## API

| Method & path | Description |
|---|---|
| `GET /api/targets` | All targets with status, stats and sparkline data |
| `POST /api/targets` 🔒 | Add a target, e.g. `{"name":"API","type":"http","address":"https://x.com","intervalSec":30,"slowMs":800}` |
| `DELETE /api/targets/{id}` 🔒 | Stop monitoring a target |
| `GET /api/targets/{id}/samples?limit=300` | Raw probe results with phase timings |
| `GET /api/incidents` | Incident history, newest first |
| `GET /api/dns?name=github.com&type=A` | Resolver race (rate-limited) |
| `POST /api/check` | Run a one-off probe without scheduling it (rate-limited) |
| `GET /ws` | Live event stream: `snapshot`, `sample`, `status`, `targets` |
| `GET /healthz` | Liveness probe |

🔒 = needs `ADMIN_TOKEN` when one is set.

## Deploy (Render, free tier)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/aashimrepo11/computer-networks)

`render.yaml` is a Blueprint: it builds the Dockerfile, wires `/healthz` and generates an
`ADMIN_TOKEN`, which you can copy from the service's **Environment** tab. Optionally paste a
Discord or Slack webhook into `ALERT_WEBHOOK_URL`.

> Free Render instances sleep after 15 minutes without traffic, which pauses probing, and
> their disk is ephemeral, so added targets reset to the demo set on redeploy. For
> always-on monitoring use a paid instance or any VM, e.g. `docker run -d --restart=always -p 80:8080 -v np:/data netpulse`.

## Networking concepts demonstrated

TCP three-way handshake timing · DNS message format, label compression, UDP vs TCP
transport and truncation · TLS handshake, certificate chains and expiry · HTTP/1.1
Upgrade and the WebSocket framing layer · keepalives and idle-timeout proxies ·
back-pressure · exponential backoff · token-bucket rate limiting · RFC 1918 / special-purpose
address space and SSRF · latency percentiles and jitter (RFC 3550).

## Resume bullets

* Built **NetPulse**, a real-time network monitoring service in Go (stdlib only) that
  probes TCP/HTTP/DNS/TLS endpoints, breaks latency down into DNS/connect/TLS/TTFB phases and
  streams results to a live dashboard. Deployed on Render with Docker and GitHub Actions CI.
* Implemented an **RFC 1035 DNS resolver** from scratch (wire-format encoding, compression-pointer
  parsing, UDP→TCP fallback on truncation) and an **RFC 6455 WebSocket server** (handshake,
  framing, masking, fragmentation, ping/pong) with a back-pressured broadcast hub.
* Designed a hysteresis-based health state machine with automatic incident tracking,
  p50/p95/p99 and RFC 3550 jitter statistics, and Discord/Slack alerting with exponential-backoff retries.
* Hardened the public deployment with a dial-time **SSRF guard** that blocks private and metadata IPs
  and defeats DNS rebinding, per-IP token-bucket rate limiting, constant-time token auth and a strict CSP.
  Race-tested with `go test -race`.
