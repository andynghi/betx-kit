// Package ws provides a race-free, topic-partitioned WebSocket fan-out hub
// with non-blocking publishing and automatic slow-consumer eviction.
package ws

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	defaultSendBufferSize = 64
	defaultWriteWait      = 10 * time.Second
	defaultPongWait       = 60 * time.Second
	defaultMaxMessageSize = 64 * 1024
)

// HubConfig configures a WebSocket Hub.
type HubConfig struct {
	SendBufferSize int
	WriteWait      time.Duration
	PongWait       time.Duration
	PingPeriod     time.Duration
	MaxMessageSize int64
	CheckOrigin    func(*http.Request) bool
	Logger         *slog.Logger
}

// HubStats is a point-in-time snapshot of Hub operational metrics.
type HubStats struct {
	ConnectedClients   int64
	ActiveTopics       int
	MessagesPublished  uint64
	SlowClientsDropped uint64
}

// Message is the standard JSON envelope for topic-routed WebSocket events.
type Message struct {
	Topic     string          `json:"topic"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	Timestamp time.Time       `json:"timestamp"`
}

// Hub manages active WebSocket clients and topic-based message fan-out.
type Hub struct {
	cfg      HubConfig
	upgrader websocket.Upgrader

	mu      sync.RWMutex
	clients map[*client]struct{}
	topics  map[string]map[*client]struct{}
	closed  bool

	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	published   atomic.Uint64
	slowDropped atomic.Uint64
}

// NewHub constructs a Hub using cfg with safe defaults applied for zero-valued
// fields.
func NewHub(cfg HubConfig) *Hub {
	if cfg.SendBufferSize <= 0 {
		cfg.SendBufferSize = defaultSendBufferSize
	}
	if cfg.WriteWait <= 0 {
		cfg.WriteWait = defaultWriteWait
	}
	if cfg.PongWait <= 0 {
		cfg.PongWait = defaultPongWait
	}
	if cfg.PingPeriod <= 0 || cfg.PingPeriod >= cfg.PongWait {
		cfg.PingPeriod = (cfg.PongWait * 9) / 10
		if cfg.PingPeriod <= 0 {
			cfg.PingPeriod = time.Millisecond
		}
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = defaultMaxMessageSize
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	return &Hub{
		cfg: cfg,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin:     cfg.CheckOrigin,
		},
		clients: make(map[*client]struct{}),
		topics:  make(map[string]map[*client]struct{}),
		done:    make(chan struct{}),
	}
}

// Run blocks until ctx is canceled or Close is invoked. When ctx is canceled,
// Run gracefully closes all connected clients.
func (h *Hub) Run(ctx context.Context) {
	select {
	case <-ctx.Done():
		h.Close()
	case <-h.done:
	}
}

// ServeWS upgrades an HTTP connection to WebSocket, subscribes the client to
// initialTopics, and starts its read and write pumps. Clients may also send
// JSON control frames {"action":"subscribe","topic":"..."} and
// {"action":"unsubscribe","topic":"..."} at runtime.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request, initialTopics ...string) {
	if h.isClosed() {
		http.Error(w, "websocket hub closed", http.StatusServiceUnavailable)
		return
	}

	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		h.cfg.Logger.WarnContext(r.Context(), "ws upgrade failed", slog.Any("error", err))
		return
	}

	c := newClient(h, conn)

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close()
		return
	}
	h.clients[c] = struct{}{}
	for _, topic := range initialTopics {
		if topic != "" {
			h.subscribeLocked(c, topic)
		}
	}
	h.wg.Add(2)
	h.mu.Unlock()

	go c.writePump()
	go c.readPump()
}

// Publish fans out payload to all clients subscribed to topic without blocking.
// Slow clients whose outbound buffer is full are evicted immediately.
func (h *Hub) Publish(topic string, payload []byte) {
	if topic == "" {
		return
	}

	var evicted []*client

	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	h.published.Add(1)
	if subs, ok := h.topics[topic]; ok {
		for c := range subs {
			select {
			case c.send <- payload:
			default:
				evicted = append(evicted, c)
			}
		}
	}
	h.mu.RUnlock()

	if len(evicted) > 0 {
		h.evictSlowClients(evicted)
	}
}

// Broadcast sends payload to every connected client without blocking. Slow
// clients whose outbound buffer is full are evicted immediately.
func (h *Hub) Broadcast(payload []byte) {
	var evicted []*client

	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	h.published.Add(1)
	for c := range h.clients {
		select {
		case c.send <- payload:
		default:
			evicted = append(evicted, c)
		}
	}
	h.mu.RUnlock()

	if len(evicted) > 0 {
		h.evictSlowClients(evicted)
	}
}

// Stats returns a snapshot of current hub statistics.
func (h *Hub) Stats() HubStats {
	h.mu.RLock()
	connected := int64(len(h.clients))
	activeTopics := len(h.topics)
	h.mu.RUnlock()

	return HubStats{
		ConnectedClients:   connected,
		ActiveTopics:       activeTopics,
		MessagesPublished:  h.published.Load(),
		SlowClientsDropped: h.slowDropped.Load(),
	}
}

// Close shuts down the hub, disconnects all active clients, and waits for
// client goroutines to exit. Close is idempotent.
func (h *Hub) Close() {
	h.closeOnce.Do(func() {
		close(h.done)

		h.mu.Lock()
		h.closed = true
		conns := make([]*websocket.Conn, 0, len(h.clients))
		for c := range h.clients {
			conns = append(conns, c.conn)
			h.removeClientLocked(c)
		}
		h.mu.Unlock()

		for _, conn := range conns {
			_ = conn.Close()
		}
		h.wg.Wait()
	})
}

func (h *Hub) isClosed() bool {
	h.mu.RLock()
	closed := h.closed
	h.mu.RUnlock()
	return closed
}

func (h *Hub) subscribe(c *client, topic string) {
	if topic == "" {
		return
	}
	h.mu.Lock()
	if !h.closed {
		if _, ok := h.clients[c]; ok {
			h.subscribeLocked(c, topic)
		}
	}
	h.mu.Unlock()
}

func (h *Hub) subscribeLocked(c *client, topic string) {
	subs, ok := h.topics[topic]
	if !ok {
		subs = make(map[*client]struct{})
		h.topics[topic] = subs
	}
	subs[c] = struct{}{}
	c.topics[topic] = struct{}{}
}

func (h *Hub) unsubscribe(c *client, topic string) {
	if topic == "" {
		return
	}
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		h.unsubscribeLocked(c, topic)
	}
	h.mu.Unlock()
}

func (h *Hub) unsubscribeLocked(c *client, topic string) {
	delete(c.topics, topic)
	if subs, ok := h.topics[topic]; ok {
		delete(subs, c)
		if len(subs) == 0 {
			delete(h.topics, topic)
		}
	}
}

func (h *Hub) unregister(c *client) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		h.removeClientLocked(c)
	}
	h.mu.Unlock()
}

func (h *Hub) removeClientLocked(c *client) {
	delete(h.clients, c)
	for topic := range c.topics {
		if subs, ok := h.topics[topic]; ok {
			delete(subs, c)
			if len(subs) == 0 {
				delete(h.topics, topic)
			}
		}
	}
	clear(c.topics)
	c.closeSend()
}

func (h *Hub) evictSlowClients(evicted []*client) {
	dropped := make([]*client, 0, len(evicted))

	h.mu.Lock()
	for _, c := range evicted {
		if _, ok := h.clients[c]; ok {
			h.removeClientLocked(c)
			h.slowDropped.Add(1)
			dropped = append(dropped, c)
		}
	}
	h.mu.Unlock()

	for _, c := range dropped {
		_ = c.conn.Close()
	}
}
