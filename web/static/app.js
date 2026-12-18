"use strict";
// NetPulse dashboard: live state over a WebSocket, charts drawn as SVG.

const $ = (s, el = document) => el.querySelector(s);
const state = {
  targets: new Map(),   // id -> TargetView
  incidents: [],
  selected: null,
  samples: [],          // samples for selected target
  view: "chart",
  info: { adminRequired: false },
};

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtMs = (v) => (v == null || isNaN(v) ? "–" : v >= 1000 ? (v / 1000).toFixed(2) + " s" : v >= 100 ? Math.round(v) + " ms" : v.toFixed(1) + " ms");
const fmtPct = (v) => (v == null ? "–" : (v >= 99.995 ? "100" : v.toFixed(2)) + "%");
const ago = (t) => {
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
};
const dur = (ms) => {
  const s = Math.round(ms / 1000);
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s";
  return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
};
const STATUS = {
  up: { icon: "●", label: "Up" },
  degraded: { icon: "▲", label: "Degraded" },
  down: { icon: "✕", label: "Down" },
  pending: { icon: "○", label: "Pending" },
};
const pill = (st) => `<span class="pill ${st}"><span class="ico" aria-hidden="true">${STATUS[st].icon}</span>${STATUS[st].label}</span>`;
const token = () => localStorage.getItem("netpulse-token") || "";

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (token()) headers.Authorization = "Bearer " + token();
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 204) return null;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

// ---------- WebSocket with exponential-backoff reconnect ----------
let backoff = 1000;
function connect() {
  const conn = $("#conn");
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
  ws.onopen = () => {
    backoff = 1000;
    conn.className = "conn live";
    $(".conn-label", conn).textContent = "Live";
  };
  ws.onmessage = (ev) => handle(JSON.parse(ev.data));
  ws.onclose = () => {
    conn.className = "conn down";
    $(".conn-label", conn).textContent = `Reconnecting in ${Math.round(backoff / 1000)}s…`;
    setTimeout(connect, backoff);
    backoff = Math.min(backoff * 2, 30000);
  };
}

function handle(ev) {
  switch (ev.type) {
    case "snapshot":
      state.targets = new Map(ev.targets.map((t) => [t.id, t]));
      state.incidents = ev.incidents || [];
      if (!state.selected && ev.targets.length) select(ev.targets[0].id);
      else if (state.selected) loadSamples(state.selected);
      renderAll();
      break;
    case "targets": {
      const next = new Map(ev.targets.map((t) => [t.id, t]));
      state.targets = next;
      if (state.selected && !next.has(state.selected)) {
        state.selected = null;
        $("#detail").hidden = true;
      }
      renderAll();
      break;
    }
    case "sample":
      state.targets.set(ev.target.id, ev.target);
      if (ev.sample.targetId === state.selected) {
        state.samples.push(ev.sample);
        if (state.samples.length > 300) state.samples.shift();
        renderDetail();
      }
      renderTiles();
      renderRow(ev.target);
      break;
    case "status":
      // A transition opens and/or closes incidents; refetch the authoritative list.
      fetchIncidents();
      break;
  }
}

async function fetchIncidents() {
  try { state.incidents = await api("/api/incidents?limit=50"); } catch { /* keep last */ }
  renderIncidents();
}

// ---------- Rendering ----------
function renderAll() {
  renderTiles();
  renderTable();
  renderIncidents();
  renderDetail();
}

function renderTiles() {
  const ts = [...state.targets.values()];
  const count = (s) => ts.filter((t) => t.status === s).length;
  $("#t-total").textContent = ts.length;
  $("#t-up").textContent = count("up");
  $("#t-degraded").textContent = count("degraded");
  $("#t-down").textContent = count("down");
  const withData = ts.filter((t) => t.stats.samples > 0);
  $("#t-avail").textContent = withData.length ? fmtPct(withData.reduce((a, t) => a + t.stats.availability, 0) / withData.length) : "–";
}

function sparkline(points) {
  const W = 120, H = 28, pad = 2;
  if (!points.length) return `<svg class="spark" width="${W}" height="${H}" aria-hidden="true"></svg>`;
  const ok = points.filter((p) => p.ok);
  const max = Math.max(1, ...ok.map((p) => p.ms));
  const x = (i) => pad + (i / Math.max(1, points.length - 1)) * (W - 2 * pad);
  const y = (ms) => H - 4 - (ms / max) * (H - 8);
  let d = "", fails = "";
  points.forEach((p, i) => {
    if (p.ok) d += (d && points[i - 1]?.ok ? "L" : "M") + x(i).toFixed(1) + " " + y(p.ms).toFixed(1);
    else fails += `<rect class="fail" x="${(x(i) - 1).toFixed(1)}" y="${H - 6}" width="2" height="6" rx="1"/>`;
  });
  const label = `${ok.length} of ${points.length} probes succeeded, max ${fmtMs(max)}`;
  return `<svg class="spark" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}"><path class="line" d="${d}"/>${fails}</svg>`;
}

function rowHTML(t) {
  const last = t.last;
  const lastTxt = !last ? "–" : last.ok ? fmtMs(last.latencyMs) : `<span class="pill down">${esc(last.error || "failed")}</span>`;
  const del = `<button class="btn icon del" data-id="${esc(t.id)}" title="Stop monitoring" aria-label="Remove ${esc(t.name)}">✕</button>`;
  return `<td>${pill(t.status)}</td>
    <td><div class="t-name">${esc(t.name)}</div><div class="t-addr">${esc(t.address)}${t.type === "dns" ? " @" + esc(t.resolver) + " " + esc(t.recordType) : ""}</div></td>
    <td><span class="badge">${esc(t.type)}</span></td>
    <td class="num">${lastTxt}</td>
    <td class="num">${t.stats.availability > 0 ? fmtMs(t.stats.p95Ms) : "–"}</td>
    <td class="num">${t.stats.samples ? fmtPct(t.stats.availability) : "–"}</td>
    <td>${sparkline(t.spark || [])}</td>
    <td>${del}</td>`;
}

function renderTable() {
  const tbody = $("#targets tbody");
  const rows = [...state.targets.values()].sort((a, b) => a.name.localeCompare(b.name));
  tbody.innerHTML = rows.length ? "" : `<tr><td colspan="8" class="hint">No targets yet — add one above.</td></tr>`;
  for (const t of rows) {
    const tr = document.createElement("tr");
    tr.className = "row" + (t.id === state.selected ? " selected" : "");
    tr.dataset.id = t.id;
    tr.tabIndex = 0;
    tr.innerHTML = rowHTML(t);
    tbody.appendChild(tr);
  }
}

function renderRow(t) {
  const tr = $(`#targets tr[data-id="${CSS.escape(t.id)}"]`);
  if (!tr) return renderTable();
  tr.innerHTML = rowHTML(t);
}

function renderIncidents() {
  const ol = $("#incidents");
  if (!state.incidents.length) { ol.innerHTML = `<li class="empty">No incidents yet.</li>`; return; }
  ol.innerHTML = state.incidents.slice(0, 50).map((i) => {
    const ongoing = !i.end;
    const length = dur((i.end || Date.now()) - i.start);
    return `<li>
      ${pill(i.status)}
      <span><strong>${esc(i.target)}</strong></span>
      <span class="when">${ongoing ? "ongoing · " + length : "resolved · lasted " + length}<br>${ago(i.start)}</span>
      <span class="why">${esc(i.reason || "")}</span>
    </li>`;
  }).join("");
}

// ---------- Detail panel ----------
async function select(id) {
  state.selected = id;
  state.samples = [];
  document.querySelectorAll("#targets tr.row").forEach((r) => r.classList.toggle("selected", r.dataset.id === id));
  $("#detail").hidden = false;
  await loadSamples(id);
}

async function loadSamples(id) {
  try {
    const s = await api(`/api/targets/${encodeURIComponent(id)}/samples?limit=300`);
    if (state.selected === id) { state.samples = s; renderDetail(); }
  } catch { /* target may have been removed */ }
}

function renderDetail() {
  const t = state.targets.get(state.selected);
  if (!t) return;
  $("#d-title").innerHTML = `${esc(t.name)} ${pill(t.status)}`;
  $("#d-meta").textContent = `${t.type.toUpperCase()} ${t.address}${t.type === "dns" ? ` @${t.resolver} ${t.recordType}` : ""} · every ${t.intervalSec}s · ${t.status} since ${ago(t.since)}`;
  const s = t.stats;
  const lat = (v) => (s.availability > 0 ? fmtMs(v) : "–");
  const stat = (k, v) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div></div>`;
  $("#d-stats").innerHTML = [
    stat("Availability", s.samples ? fmtPct(s.availability) : "–"),
    stat("Loss", s.samples ? fmtPct(s.lossPct) : "–"),
    stat("p50", lat(s.p50Ms)), stat("p95", lat(s.p95Ms)), stat("p99", lat(s.p99Ms)),
    stat("Avg", lat(s.avgMs)), stat("Jitter", lat(s.jitterMs)), stat("Samples", s.samples),
  ].join("");

  $("#d-chart-view").hidden = state.view !== "chart";
  $("#d-table-view").hidden = state.view !== "table";
  if (state.view === "chart") { drawLatency(); drawPhases(); } else drawSampleTable();

  const last = t.last;
  const kv = last ? { time: new Date(last.t).toLocaleTimeString(), result: last.ok ? "ok" : last.error, latency: fmtMs(last.latencyMs), ...(last.detail || {}) } : { result: "waiting for first probe…" };
  $("#d-detail").innerHTML = Object.entries(kv).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
}

function niceMax(v) {
  if (v <= 0) return 1;
  const e = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * e >= v) return m * e;
  return 10 * e;
}

function drawLatency() {
  const el = $("#d-chart");
  const data = state.samples;
  const W = Math.max(320, Math.round(el.clientWidth || 860)), H = 220, L = 52, R = 12, T = 10, B = 26;
  if (!data.length) { el.innerHTML = `<p class="hint">Waiting for samples…</p>`; return; }
  const okVals = data.filter((d) => d.ok).map((d) => d.latencyMs);
  const yMax = niceMax((Math.max(1, ...okVals) * 1.05) / 4) * 4; // 4 round-numbered steps
  const t0 = data[0].t, t1 = Math.max(data[data.length - 1].t, t0 + 1);
  const x = (t) => L + ((t - t0) / (t1 - t0)) * (W - L - R);
  const y = (v) => T + (1 - v / yMax) * (H - T - B);

  let grid = "";
  for (let i = 0; i <= 4; i++) {
    const v = (yMax / 4) * i;
    grid += `<line class="${i ? "gridline" : "baseline"}" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/>
      <text x="${L - 8}" y="${y(v) + 4}" text-anchor="end">${v >= 1000 ? +(v / 1000).toFixed(2) + "s" : +v.toFixed(v < 10 ? 2 : 0)}</text>`;
  }
  let xt = "";
  const tfmt = t1 - t0 < 15 * 60e3 ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : { hour: "2-digit", minute: "2-digit" };
  for (let i = 0; i <= 4; i++) {
    const t = t0 + ((t1 - t0) / 4) * i;
    xt += `<text x="${x(t)}" y="${H - 6}" text-anchor="${i === 0 ? "start" : i === 4 ? "end" : "middle"}">${new Date(t).toLocaleTimeString([], tfmt)}</text>`;
  }
  // Break the line at failures so a gap reads as "no measurement".
  let d = "", area = "", seg = [];
  const flush = () => {
    if (seg.length) {
      area += `M${x(seg[0].t)} ${y(0)}` + seg.map((p) => `L${x(p.t).toFixed(1)} ${y(p.latencyMs).toFixed(1)}`).join("") + `L${x(seg[seg.length - 1].t)} ${y(0)}Z`;
      d += seg.map((p, i) => `${i ? "L" : "M"}${x(p.t).toFixed(1)} ${y(p.latencyMs).toFixed(1)}`).join("");
    }
    seg = [];
  };
  let fails = "";
  for (const p of data) {
    if (p.ok) seg.push(p);
    else {
      flush();
      const cx = x(p.t), cy = y(0) - 6;
      fails += `<path class="fail-mark" d="M${cx - 4} ${cy - 4}L${cx + 4} ${cy + 4}M${cx + 4} ${cy - 4}L${cx - 4} ${cy + 4}"/>`;
    }
  }
  flush();
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Latency over time for the selected target">
    <g class="axis">${grid}${xt}</g>
    <path class="lat-area" d="${area}"/><path class="lat-line" d="${d}"/>${fails}
    <line class="crosshair" id="xh" y1="${T}" y2="${H - B}" visibility="hidden"/>
    <circle class="hover-dot" id="hd" r="4.5" visibility="hidden"/>
    <rect id="hit" x="${L}" y="${T}" width="${W - L - R}" height="${H - T - B}" fill="transparent"/>
  </svg>`;

  const svg = $("svg", el), xh = $("#xh", el), hd = $("#hd", el), tip = $("#tooltip");
  const hide = () => { xh.setAttribute("visibility", "hidden"); hd.setAttribute("visibility", "hidden"); tip.hidden = true; };
  $("#hit", el).addEventListener("mousemove", (e) => {
    const pt = svg.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY;
    const loc = pt.matrixTransform(svg.getScreenCTM().inverse());
    const tt = t0 + ((loc.x - L) / (W - L - R)) * (t1 - t0);
    let best = data[0];
    for (const p of data) if (Math.abs(p.t - tt) < Math.abs(best.t - tt)) best = p;
    const cx = x(best.t);
    xh.setAttribute("x1", cx); xh.setAttribute("x2", cx); xh.setAttribute("visibility", "visible");
    if (best.ok) { hd.setAttribute("cx", cx); hd.setAttribute("cy", y(best.latencyMs)); hd.setAttribute("visibility", "visible"); }
    else hd.setAttribute("visibility", "hidden");
    const phases = (best.phases || []).map((p) => `<div><span class="tt-k">${esc(p.name)}</span> ${fmtMs(p.ms)}</div>`).join("");
    tip.innerHTML = `<div><strong>${new Date(best.t).toLocaleTimeString()}</strong></div>
      <div>${best.ok ? fmtMs(best.latencyMs) : "✕ " + esc(best.error)}</div>${phases}`;
    tip.hidden = false;
    tip.style.left = Math.min(e.clientX + 14, innerWidth - 290) + "px";
    tip.style.top = e.clientY + 14 + "px";
  });
  $("#hit", el).addEventListener("mouseleave", hide);
}

const PHASE_ORDER = ["dns", "connect", "tls", "ttfb", "query"];
const PHASE_LABEL = { dns: "DNS lookup", connect: "TCP connect", tls: "TLS handshake", ttfb: "Server (TTFB)", query: "DNS query RTT" };

function drawPhases() {
  const el = $("#d-phase");
  const ok = state.samples.filter((s) => s.ok && s.phases?.length).slice(-50);
  if (!ok.length) { el.innerHTML = `<p class="hint">No successful probes yet.</p>`; return; }
  const sums = {};
  for (const s of ok) for (const p of s.phases) sums[p.name] = (sums[p.name] || 0) + p.ms;
  const phases = PHASE_ORDER.filter((n) => sums[n] != null).map((n) => ({ name: n, ms: sums[n] / ok.length }));
  const total = phases.reduce((a, p) => a + p.ms, 0) || 1;
  el.innerHTML = `<div class="phase-bar" role="img" aria-label="${esc(phases.map((p) => `${PHASE_LABEL[p.name]} ${fmtMs(p.ms)}`).join(", "))}">
      ${phases.map((p) => `<div class="phase-seg ph-${p.name}" data-w="${(p.ms / total) * 100}" title="${esc(PHASE_LABEL[p.name])}: ${fmtMs(p.ms)}"></div>`).join("")}
    </div>
    <div class="legend">${phases.map((p) => `<span><span class="sw ph-${p.name}"></span>${PHASE_LABEL[p.name]}<span class="val">${fmtMs(p.ms)} · ${Math.round((p.ms / total) * 100)}%</span></span>`).join("")}</div>`;
  // CSP forbids inline style attributes; set widths through the CSSOM.
  el.querySelectorAll(".phase-seg").forEach((s) => { s.style.flex = `${s.dataset.w} 1 0`; });
}

function drawSampleTable() {
  const rows = state.samples.slice().reverse();
  const names = PHASE_ORDER.filter((n) => rows.some((r) => r.phases?.some((p) => p.name === n)));
  $("#d-samples").innerHTML = `<thead><tr><th>Time</th><th>Result</th><th class="num">Total</th>${names.map((n) => `<th class="num">${PHASE_LABEL[n]}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => {
      const ph = Object.fromEntries((r.phases || []).map((p) => [p.name, p.ms]));
      return `<tr><td>${new Date(r.t).toLocaleTimeString()}</td><td>${r.ok ? "ok" : esc(r.error)}</td><td class="num">${fmtMs(r.latencyMs)}</td>${names.map((n) => `<td class="num">${ph[n] != null ? fmtMs(ph[n]) : "–"}</td>`).join("")}</tr>`;
    }).join("")}</tbody>`;
}

// ---------- DNS resolver race ----------
$("#dns-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const out = $("#dns-out");
  out.innerHTML = `<p class="hint">Querying…</p>`;
  try {
    const rows = await api(`/api/dns?name=${encodeURIComponent(f.get("name"))}&type=${encodeURIComponent(f.get("type"))}`);
    const okRows = rows.filter((r) => !r.error);
    const max = Math.max(1, ...okRows.map((r) => r.rttMs));
    const best = okRows.length ? Math.min(...okRows.map((r) => r.rttMs)) : null;
    out.innerHTML = rows.map((r) => `<div class="dns-row">
        <span class="res">${esc(r.server.replace(/:53$/, ""))}${r.rttMs === best ? '<span class="win">fastest</span>' : ""}</span>
        <span class="track">${r.error ? "" : `<div class="bar" data-w="${(r.rttMs / max) * 100}"></div>`}</span>
        <span class="ms">${r.error ? "–" : fmtMs(r.rttMs)}</span>
        <span class="ans">${r.error ? `<span class="err">✕ ${esc(r.error)}</span>` : `${esc(r.rcode)} · ${esc(r.transport)}${r.truncated ? " (truncated → TCP)" : ""} · ${r.answers.length ? r.answers.map((a) => esc(a.value) + ` <span class="tt-k">ttl ${a.ttl}</span>`).join(", ") : "no answers"}`}</span>
      </div>`).join("");
    out.querySelectorAll(".bar").forEach((b) => { b.style.width = b.dataset.w + "%"; });
  } catch (err) {
    out.innerHTML = `<p class="form-msg err">${esc(err.message)}</p>`;
  }
});

// ---------- Add / test / remove ----------
const addForm = $("#add-form");
$("#toggle-add").addEventListener("click", (e) => {
  addForm.hidden = !addForm.hidden;
  e.target.setAttribute("aria-expanded", String(!addForm.hidden));
});
addForm.type.addEventListener("change", () => {
  const t = addForm.type.value;
  addForm.querySelectorAll(".dns-only").forEach((el) => (el.hidden = t !== "dns"));
  addForm.address.placeholder = { http: "https://example.com", tcp: "example.com:443", dns: "example.com", tls: "example.com:443" }[t];
});

function formTarget() {
  const f = new FormData(addForm);
  const t = { name: f.get("name"), type: f.get("type"), address: f.get("address"), intervalSec: Number(f.get("intervalSec")) || 30 };
  if (f.get("slowMs")) t.slowMs = Number(f.get("slowMs"));
  if (t.type === "dns") { t.resolver = f.get("resolver") || "1.1.1.1"; t.recordType = f.get("recordType"); }
  if (f.get("token")) localStorage.setItem("netpulse-token", f.get("token"));
  return t;
}
const msg = (text, err) => { const m = $("#add-msg"); m.textContent = text; m.className = "form-msg" + (err ? " err" : ""); };

$("#test-btn").addEventListener("click", async () => {
  msg("Probing…");
  try {
    const { result: r } = await api("/api/check", { method: "POST", body: JSON.stringify(formTarget()) });
    const phases = (r.phases || []).map((p) => `${p.name} ${fmtMs(p.ms)}`).join(" · ");
    msg(r.ok ? `✓ OK in ${fmtMs(r.latencyMs)}${phases ? " — " + phases : ""}` : `✕ ${r.error}`, !r.ok);
  } catch (err) { msg(err.message, true); }
});

addForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const t = await api("/api/targets", { method: "POST", body: JSON.stringify(formTarget()) });
    msg(`Monitoring "${t.name}". First result in a few seconds.`);
    addForm.address.value = ""; addForm.name.value = "";
    select(t.id);
  } catch (err) { msg(err.message, true); }
});

$("#targets").addEventListener("click", async (e) => {
  const del = e.target.closest(".del");
  if (del) {
    e.stopPropagation();
    const t = state.targets.get(del.dataset.id);
    if (!confirm(`Stop monitoring "${t?.name}"?`)) return;
    if (state.info.adminRequired && !token()) {
      const v = prompt("Admin token");
      if (!v) return;
      localStorage.setItem("netpulse-token", v);
    }
    try { await api(`/api/targets/${encodeURIComponent(del.dataset.id)}`, { method: "DELETE" }); }
    catch (err) { alert(err.message); }
    return;
  }
  const row = e.target.closest("tr.row");
  if (row) select(row.dataset.id);
});
$("#targets").addEventListener("keydown", (e) => {
  const row = e.target.closest("tr.row");
  if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); select(row.dataset.id); }
});

document.querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => {
  state.view = b.dataset.view;
  document.querySelectorAll(".seg-btn").forEach((x) => { x.classList.toggle("active", x === b); x.setAttribute("aria-pressed", String(x === b)); });
  renderDetail();
}));

let resizeT;
addEventListener("resize", () => { clearTimeout(resizeT); resizeT = setTimeout(renderDetail, 150); });

// Refresh relative times.
setInterval(() => { renderIncidents(); }, 15000);

(async () => {
  try {
    state.info = await api("/api/info");
    $("#version").textContent = state.info.version;
    if (state.info.adminRequired) addForm.querySelector(".token-field").hidden = false;
  } catch { /* offline */ }
  connect();
})();
