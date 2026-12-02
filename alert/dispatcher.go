package alert

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	defaultDispatcherBufSize = 64
	defaultDispatchTimeout   = 10 * time.Second
)

// AsyncDispatcher delivers alert events asynchronously through a bounded
// channel and a single background worker, with optional cooldown deduplication
// and graceful draining on Close.
type AsyncDispatcher struct {
	notifier Notifier
	guard    *CooldownGuard
	logger   *slog.Logger

	mu     sync.RWMutex
	closed bool
	ch     chan Event
	wg     sync.WaitGroup
}

// NewAsyncDispatcher starts a background worker that consumes up to bufSize
// queued events (default 64) and delivers them via notifier (and optional guard).
func NewAsyncDispatcher(notifier Notifier, guard *CooldownGuard, bufSize int, logger *slog.Logger) *AsyncDispatcher {
	if notifier == nil {
		notifier = NoopNotifier{}
	}
	if bufSize <= 0 {
		bufSize = defaultDispatcherBufSize
	}
	if logger == nil {
		logger = slog.Default()
	}

	d := &AsyncDispatcher{
		notifier: notifier,
		guard:    guard,
		logger:   logger,
		ch:       make(chan Event, bufSize),
	}
	d.wg.Add(1)
	go d.run()
	return d
}

// Enqueue submits evt without blocking. It returns false when the dispatcher
// buffer is full or Close has already been called.
func (d *AsyncDispatcher) Enqueue(evt Event) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.closed {
		return false
	}
	select {
	case d.ch <- cloneEvent(evt):
		return true
	default:
		return false
	}
}

// Close stops accepting new events, drains all buffered events through the
// worker, and blocks until the worker goroutine exits. Close is idempotent.
func (d *AsyncDispatcher) Close() {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()
	d.wg.Wait()
}

func (d *AsyncDispatcher) run() {
	defer d.wg.Done()
	for evt := range d.ch {
		d.dispatch(evt)
	}
}

func (d *AsyncDispatcher) dispatch(evt Event) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultDispatchTimeout)
	defer cancel()

	var err error
	if d.guard != nil {
		_, err = d.guard.SendWithCooldown(ctx, d.notifier, evt)
	} else {
		err = d.notifier.Send(ctx, evt)
	}
	if err != nil {
		d.logger.WarnContext(ctx, "alert dispatch failed",
			slog.String("source", evt.Source),
			slog.String("surface", evt.Surface),
			slog.String("title", evt.Title),
			slog.String("error", err.Error()),
		)
	}
}
