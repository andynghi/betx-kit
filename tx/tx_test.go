package tx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andynghi/betx-kit/clock"
	"github.com/andynghi/betx-kit/tx"
)

type recordingPublisher struct {
	mu        sync.Mutex
	published []tx.OutboxEvent
	failIDs   map[string]int
}

func (p *recordingPublisher) Publish(_ context.Context, evt tx.OutboxEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if rem := p.failIDs[evt.ID]; rem > 0 {
		p.failIDs[evt.ID] = rem - 1
		return fmt.Errorf("broker unavailable for %s", evt.ID)
	}
	p.published = append(p.published, evt)
	return nil
}

func (p *recordingPublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.published)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNoopManager(t *testing.T) {
	var mgr tx.Manager = tx.NoopManager{}
	ctx := context.Background()

	called := false
	if err := mgr.WithinTx(ctx, func(_ context.Context) error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("WithinTx returned unexpected error: %v", err)
	}
	if !called {
		t.Fatal("WithinTx did not invoke callback")
	}

	wantErr := errors.New("boom")
	if err := mgr.WithinTx(ctx, func(_ context.Context) error {
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("WithinTx err = %v, want %v", err, wantErr)
	}

	if err := mgr.WithinTx(ctx, nil); err != nil {
		t.Fatalf("WithinTx(nil) err = %v, want nil", err)
	}
}

func TestOutboxRelay_ProcessOnceAndRetry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	store := tx.NewMemoryOutboxStore()
	pub := &recordingPublisher{
		failIDs: map[string]int{"evt-2": 1},
	}

	for _, id := range []string{"evt-1", "evt-2", "evt-3"} {
		if err := store.Insert(ctx, tx.OutboxEvent{
			ID:            id,
			AggregateType: "order",
			AggregateID:   "ord-" + id,
			Topic:         "orders.matched",
			Payload:       []byte(`{"id":"` + id + `"}`),
			Headers:       map[string]string{"trace_id": "tr-1"},
			CreatedAt:     now,
		}); err != nil {
			t.Fatalf("Insert(%s) failed: %v", id, err)
		}
	}

	var errEvents []string
	relay := tx.NewOutboxRelay(
		store,
		pub,
		tx.WithClock(clk),
		tx.WithBatchSize(10),
		tx.WithLogger(discardLogger()),
		tx.WithOnError(func(evt tx.OutboxEvent, _ error) {
			errEvents = append(errEvents, evt.ID)
		}),
	)

	n, err := relay.ProcessOnce(ctx)
	if err != nil {
		t.Fatalf("ProcessOnce #1 failed: %v", err)
	}
	if n != 2 {
		t.Fatalf("ProcessOnce #1 published = %d, want 2", n)
	}
	if len(errEvents) != 1 || errEvents[0] != "evt-2" {
		t.Fatalf("onError events = %v, want [evt-2]", errEvents)
	}

	evt2, ok := store.Get("evt-2")
	if !ok {
		t.Fatal("evt-2 missing from store")
	}
	if evt2.PublishedAt != nil || evt2.Attempts != 1 || evt2.LastError == "" {
		t.Fatalf("evt-2 unexpected state after failure: %+v", evt2)
	}

	clk.Advance(time.Minute)
	n, err = relay.ProcessOnce(ctx)
	if err != nil {
		t.Fatalf("ProcessOnce #2 failed: %v", err)
	}
	if n != 1 {
		t.Fatalf("ProcessOnce #2 published = %d, want 1", n)
	}

	evt2, _ = store.Get("evt-2")
	if evt2.PublishedAt == nil || !evt2.PublishedAt.Equal(now.Add(time.Minute)) || evt2.LastError != "" {
		t.Fatalf("evt-2 unexpected state after retry: %+v", evt2)
	}
	if pub.count() != 3 {
		t.Fatalf("published count = %d, want 3", pub.count())
	}
}

func TestOutboxRelay_RunAndGracefulShutdown(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	store := tx.NewMemoryOutboxStore()
	pub := &recordingPublisher{}

	relay := tx.NewOutboxRelay(
		store,
		pub,
		tx.WithClock(clk),
		tx.WithPollInterval(50*time.Millisecond),
		tx.WithBatchSize(2),
		tx.WithLogger(discardLogger()),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- relay.Run(ctx)
	}()

	for i := range 5 {
		id := fmt.Sprintf("evt-%d", i)
		if err := store.Insert(context.Background(), tx.OutboxEvent{
			ID:        id,
			Topic:     "ledger.posted",
			Payload:   []byte(id),
			CreatedAt: now,
		}); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for pub.count() < 5 && time.Now().Before(deadline) {
		clk.Advance(50 * time.Millisecond)
		time.Sleep(5 * time.Millisecond)
	}
	if pub.count() != 5 {
		t.Fatalf("published count = %d, want 5", pub.count())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit after context cancellation")
	}
}

func TestOutboxRelay_ConcurrentWorkersRaceFree(t *testing.T) {
	ctx := context.Background()
	store := tx.NewMemoryOutboxStore()
	pub := &recordingPublisher{}

	const total = 60
	for i := range total {
		if err := store.Insert(ctx, tx.OutboxEvent{
			ID:      fmt.Sprintf("evt-%03d", i),
			Topic:   "bets.settled",
			Payload: []byte(`{}`),
		}); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	var publishedTotal atomic.Int64
	const workers = 6
	var wg sync.WaitGroup
	wg.Add(workers)

	for range workers {
		relay := tx.NewOutboxRelay(
			store,
			pub,
			tx.WithBatchSize(5),
			tx.WithLogger(discardLogger()),
		)
		go func() {
			defer wg.Done()
			for {
				n, err := relay.ProcessOnce(ctx)
				if err != nil {
					t.Errorf("ProcessOnce failed: %v", err)
					return
				}
				if n == 0 {
					return
				}
				publishedTotal.Add(int64(n))
			}
		}()
	}

	wg.Wait()

	if publishedTotal.Load() != total {
		t.Fatalf("publishedTotal = %d, want %d", publishedTotal.Load(), total)
	}
	if pub.count() != total {
		t.Fatalf("pub.count() = %d, want %d (duplicate delivery detected)", pub.count(), total)
	}
	if len(store.Events()) != total {
		t.Fatalf("store.Events() = %d, want %d", len(store.Events()), total)
	}
}
