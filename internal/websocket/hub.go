package websocket

import (
	"log/slog"
	"sync"
	"time"
)

// Hub fans broadcast messages out to every connected client. Each client has
// a bounded send queue; a client that falls behind is disconnected rather than
// allowed to block everyone else (back-pressure).
type Hub struct {
	mu      sync.RWMutex
	clients map[*client]struct{}
	log     *slog.Logger
}

type client struct {
	conn *Conn
	send chan []byte
	once sync.Once
}

// NewHub creates an empty hub.
func NewHub(log *slog.Logger) *Hub {
	return &Hub{clients: make(map[*client]struct{}), log: log}
}

// Count returns the number of live clients.
func (h *Hub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// Broadcast queues msg for every client without blocking.
func (h *Hub) Broadcast(msg []byte) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		select {
		case c.send <- msg:
		default:
			go h.drop(c, "slow consumer")
		}
	}
}

// Serve registers conn and blocks until it disconnects. hello, if non-nil,
// is sent first (e.g. an initial state snapshot).
func (h *Hub) Serve(conn *Conn, hello []byte) {
	c := &client{conn: conn, send: make(chan []byte, 64)}
	if hello != nil {
		c.send <- hello
	}
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
	h.log.Info("ws client connected", "remote", conn.RemoteAddr().String(), "clients", h.Count())

	go h.writer(c)
	// Reader loop: we don't expect client messages, but reading is required to
	// process control frames (ping/pong/close) and detect disconnects.
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			break
		}
	}
	h.drop(c, "read closed")
}

func (h *Hub) writer(c *client) {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case msg, ok := <-c.send:
			if !ok {
				return
			}
			if err := c.conn.WriteMessage(OpText, msg); err != nil {
				h.drop(c, "write error")
				return
			}
		case <-ticker.C:
			if err := c.conn.Ping(); err != nil {
				h.drop(c, "ping failed")
				return
			}
		}
	}
}

func (h *Hub) drop(c *client, reason string) {
	c.once.Do(func() {
		h.mu.Lock()
		delete(h.clients, c)
		h.mu.Unlock()
		close(c.send)
		c.conn.Close()
		h.log.Info("ws client disconnected", "reason", reason, "clients", h.Count())
	})
}
