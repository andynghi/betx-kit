package ws_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/andynghi/betx-kit/ws"
)

func dialTestWS(t *testing.T, srvURL string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srvURL, "http")
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", wsURL, err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func waitForCondition(t *testing.T, check func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestHubPublishSubscribeAndBroadcast(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hub := ws.NewHub(ws.HubConfig{
		SendBufferSize: 16,
		WriteWait:      2 * time.Second,
		PongWait:       5 * time.Second,
		PingPeriod:     2 * time.Second,
		CheckOrigin:    func(*http.Request) bool { return true },
	})
	go hub.Run(ctx)
	defer hub.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(w, r, r.URL.Query().Get("topic"))
	}))
	defer srv.Close()

	c1 := dialTestWS(t, srv.URL+"?topic=market.btc")
	c2 := dialTestWS(t, srv.URL+"?topic=market.eth")

	waitForCondition(t, func() bool {
		st := hub.Stats()
		return st.ConnectedClients == 2 && st.ActiveTopics == 2
	}, "2 clients and 2 topics")

	msg, err := json.Marshal(ws.Message{
		Topic:     "market.btc",
		Type:      "odds.update",
		Payload:   json.RawMessage(`{"price":"1.95"}`),
		Timestamp: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("marshal message: %v", err)
	}
	hub.Publish("market.btc", msg)

	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, got, err := c1.ReadMessage()
	if err != nil {
		t.Fatalf("c1 read: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("c1 got %s, want %s", got, msg)
	}

	if err := c2.WriteJSON(map[string]string{"action": "subscribe", "topic": "market.btc"}); err != nil {
		t.Fatalf("c2 subscribe: %v", err)
	}
	if err := c2.WriteJSON(map[string]string{"action": "unsubscribe", "topic": "market.eth"}); err != nil {
		t.Fatalf("c2 unsubscribe: %v", err)
	}

	waitForCondition(t, func() bool {
		return hub.Stats().ActiveTopics == 1
	}, "market.eth removed after unsubscribe")

	hub.Broadcast([]byte(`{"type":"heartbeat"}`))

	for i, c := range []*websocket.Conn{c1, c2} {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, data, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("client %d read broadcast: %v", i, err)
		}
		if string(data) != `{"type":"heartbeat"}` {
			t.Fatalf("client %d got %s, want heartbeat", i, data)
		}
	}

	st := hub.Stats()
	if st.MessagesPublished != 2 {
		t.Fatalf("MessagesPublished = %d, want 2", st.MessagesPublished)
	}
}

func TestHubSlowConsumerEviction(t *testing.T) {
	hub := ws.NewHub(ws.HubConfig{
		SendBufferSize: 4,
		WriteWait:      500 * time.Millisecond,
		PongWait:       5 * time.Second,
		PingPeriod:     2 * time.Second,
		CheckOrigin:    func(*http.Request) bool { return true },
	})
	defer hub.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(w, r, "odds")
	}))
	defer srv.Close()

	slowConn := dialTestWS(t, srv.URL)
	fastConn := dialTestWS(t, srv.URL)

	waitForCondition(t, func() bool {
		return hub.Stats().ConnectedClients == 2
	}, "2 connected clients")

	fastDone := make(chan struct{})
	var fastReceived int64
	var fastMu sync.Mutex
	go func() {
		defer close(fastDone)
		for {
			if _, _, err := fastConn.ReadMessage(); err != nil {
				return
			}
			fastMu.Lock()
			fastReceived++
			fastMu.Unlock()
		}
	}()

	payload := []byte(strings.Repeat("x", 16*1024))
	start := time.Now()
	for i := 0; i < 4000; i++ {
		hub.Publish("odds", payload)
		if hub.Stats().SlowClientsDropped > 0 {
			break
		}
		if i%2 == 0 {
			time.Sleep(200 * time.Microsecond)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Fatalf("Publish took too long (%v), publisher may have blocked", elapsed)
	}

	st := hub.Stats()
	if st.SlowClientsDropped != 1 {
		t.Fatalf("SlowClientsDropped = %d, want 1", st.SlowClientsDropped)
	}
	if st.ConnectedClients != 1 {
		t.Fatalf("ConnectedClients = %d, want 1 (fast client still connected)", st.ConnectedClients)
	}

	_ = slowConn.SetReadDeadline(time.Now().Add(time.Second))
	for {
		if _, _, err := slowConn.ReadMessage(); err != nil {
			break
		}
	}

	hub.Publish("odds", []byte(`{"after":"eviction"}`))

	waitForCondition(t, func() bool {
		fastMu.Lock()
		n := fastReceived
		fastMu.Unlock()
		return n > 0
	}, "fast client received messages")

	_ = fastConn.Close()
	<-fastDone
}

func TestHubConcurrentSubscribePublishRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hub := ws.NewHub(ws.HubConfig{
		SendBufferSize: 128,
		WriteWait:      2 * time.Second,
		PongWait:       5 * time.Second,
		PingPeriod:     2 * time.Second,
		CheckOrigin:    func(*http.Request) bool { return true },
	})
	go hub.Run(ctx)
	defer hub.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(w, r, "t0")
	}))
	defer srv.Close()

	const clientCount = 8
	conns := make([]*websocket.Conn, clientCount)
	var readWG sync.WaitGroup
	for i := 0; i < clientCount; i++ {
		c := dialTestWS(t, srv.URL)
		conns[i] = c
		readWG.Add(1)
		go func(conn *websocket.Conn) {
			defer readWG.Done()
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}(c)
	}

	waitForCondition(t, func() bool {
		return hub.Stats().ConnectedClients == clientCount
	}, "all clients connected")

	var wg sync.WaitGroup
	for i := 0; i < clientCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			topic := fmt.Sprintf("t%d", idx%3)
			_ = conns[idx].WriteJSON(map[string]string{"action": "subscribe", "topic": topic})
			_ = conns[idx].WriteJSON(map[string]string{"action": "unsubscribe", "topic": "t0"})
		}(i)
	}

	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func(pub int) {
			defer wg.Done()
			msg := []byte(fmt.Sprintf(`{"pub":%d}`, pub))
			for j := 0; j < 50; j++ {
				hub.Publish(fmt.Sprintf("t%d", j%3), msg)
				if j%10 == 0 {
					hub.Broadcast(msg)
					_ = hub.Stats()
				}
			}
		}(p)
	}

	wg.Wait()
	hub.Close()
	readWG.Wait()

	if got := hub.Stats().ConnectedClients; got != 0 {
		t.Fatalf("ConnectedClients after Close = %d, want 0", got)
	}
}

func BenchmarkHubPublish(b *testing.B) {
	hub := ws.NewHub(ws.HubConfig{
		SendBufferSize: 1024,
		CheckOrigin:    func(*http.Request) bool { return true },
	})
	defer hub.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeWS(w, r, "bench.topic")
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	const subscribers = 16
	conns := make([]*websocket.Conn, 0, subscribers)
	for i := 0; i < subscribers; i++ {
		conn, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			b.Fatalf("dial: %v", err)
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		conns = append(conns, conn)
		go func(c *websocket.Conn) {
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}
		}(conn)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for hub.Stats().ConnectedClients < subscribers && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	payload := []byte(`{"topic":"bench.topic","type":"tick","payload":{"bid":1.95,"ask":1.96}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hub.Publish("bench.topic", payload)
	}
}
