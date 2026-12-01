package tx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/andynghi/betx-kit/clock"
)

const (
	defaultPollInterval = 200 * time.Millisecond
	defaultBatchSize    = 100
)

// OutboxEvent represents a domain event persisted atomically with state changes
// for asynchronous delivery by an OutboxRelay.
type OutboxEvent struct {
	ID            string
	AggregateType string
	AggregateID   string
	Topic         string
	Payload       []byte
	Headers       map[string]string
	CreatedAt     time.Time
	PublishedAt   *time.Time
	Attempts      int
	LastError     string
}

// OutboxStore persists, claims, and updates delivery state for outbox events.
type OutboxStore interface {
	// Insert stores a new unpublished outbox event.
	Insert(ctx context.Context, evt OutboxEvent) error
	// ClaimBatch claims up to limit unpublished events for delivery.
	ClaimBatch(ctx context.Context, limit int) ([]OutboxEvent, error)
	// MarkPublished marks the event with id as published at publishedAt.
	MarkPublished(ctx context.Context, id string, publishedAt time.Time) error
	// MarkFailed records a delivery failure for the event with id so it can be retried.
	MarkFailed(ctx context.Context, id string, errMsg string) error
}

// Publisher delivers claimed outbox events to a message broker or transport.
type Publisher interface {
	// Publish sends evt to its target topic.
	Publish(ctx context.Context, evt OutboxEvent) error
}

// RelayOption configures an OutboxRelay instance.
type RelayOption func(*OutboxRelay)

// WithPollInterval configures how long the relay waits between idle polls.
func WithPollInterval(d time.Duration) RelayOption {
	return func(r *OutboxRelay) {
		if d > 0 {
			r.pollInterval = d
		}
	}
}

// WithBatchSize configures the maximum number of events claimed per poll cycle.
func WithBatchSize(n int) RelayOption {
	return func(r *OutboxRelay) {
		if n > 0 {
			r.batchSize = n
		}
	}
}

// WithClock configures the Clock used for publish timestamps and polling timers.
func WithClock(c clock.Clock) RelayOption {
	return func(r *OutboxRelay) {
		if c != nil {
			r.clk = c
		}
	}
}

// WithLogger configures the structured logger used by the relay.
func WithLogger(l *slog.Logger) RelayOption {
	return func(r *OutboxRelay) {
		if l != nil {
			r.logger = l
		}
	}
}

// WithOnError registers a callback invoked whenever publishing or marking an event fails.
func WithOnError(fn func(OutboxEvent, error)) RelayOption {
	return func(r *OutboxRelay) {
		r.onError = fn
	}
}

// OutboxRelay polls an OutboxStore and forwards events to a Publisher.
type OutboxRelay struct {
	store        OutboxStore
	pub          Publisher
	pollInterval time.Duration
	batchSize    int
	clk          clock.Clock
	logger       *slog.Logger
	onError      func(OutboxEvent, error)
}

// NewOutboxRelay constructs an OutboxRelay with sensible defaults and optional overrides.
func NewOutboxRelay(store OutboxStore, pub Publisher, opts ...RelayOption) *OutboxRelay {
	r := &OutboxRelay{
		store:        store,
		pub:          pub,
		pollInterval: defaultPollInterval,
		batchSize:    defaultBatchSize,
		clk:          clock.NewSystem(),
		logger:       slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// ProcessOnce claims a single batch from the store, publishes each event, and
// returns the number of successfully published events.
func (r *OutboxRelay) ProcessOnce(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	events, err := r.store.ClaimBatch(ctx, r.batchSize)
	if err != nil {
		return 0, fmt.Errorf("tx: claim outbox batch: %w", err)
	}

	published := 0
	for _, evt := range events {
		if err := ctx.Err(); err != nil {
			return published, err
		}

		if pubErr := r.pub.Publish(ctx, evt); pubErr != nil {
			if markErr := r.store.MarkFailed(ctx, evt.ID, pubErr.Error()); markErr != nil {
				r.logger.ErrorContext(ctx, "failed to mark outbox event failed",
					slog.String("event_id", evt.ID),
					slog.Any("error", markErr),
				)
			}
			r.logger.ErrorContext(ctx, "failed to publish outbox event",
				slog.String("event_id", evt.ID),
				slog.String("topic", evt.Topic),
				slog.Any("error", pubErr),
			)
			if r.onError != nil {
				r.onError(evt, pubErr)
			}
			continue
		}

		if markErr := r.store.MarkPublished(ctx, evt.ID, r.clk.Now()); markErr != nil {
			r.logger.ErrorContext(ctx, "failed to mark outbox event published",
				slog.String("event_id", evt.ID),
				slog.Any("error", markErr),
			)
			if r.onError != nil {
				r.onError(evt, markErr)
			}
			return published, fmt.Errorf("tx: mark published %s: %w", evt.ID, markErr)
		}

		published++
	}

	return published, nil
}

// Run continuously polls and publishes outbox events until ctx is canceled,
// exiting cleanly with nil on cancellation.
func (r *OutboxRelay) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		n, err := r.ProcessOnce(ctx)
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if err != nil {
			r.logger.ErrorContext(ctx, "outbox relay cycle failed", slog.Any("error", err))
		}

		if n >= r.batchSize {
			continue
		}

		select {
		case <-ctx.Done():
			return nil
		case <-r.clk.After(r.pollInterval):
		}
	}
}

type memoryOutboxEntry struct {
	event    OutboxEvent
	inFlight bool
}

// MemoryOutboxStore is a thread-safe in-memory OutboxStore implementation
// suitable for unit tests and local development.
type MemoryOutboxStore struct {
	mu      sync.Mutex
	order   []string
	entries map[string]*memoryOutboxEntry
}

// NewMemoryOutboxStore constructs an empty MemoryOutboxStore.
func NewMemoryOutboxStore() *MemoryOutboxStore {
	return &MemoryOutboxStore{
		entries: make(map[string]*memoryOutboxEntry),
	}
}

// Insert stores evt in memory, returning an error if its ID is empty or already exists.
func (s *MemoryOutboxStore) Insert(ctx context.Context, evt OutboxEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if evt.ID == "" {
		return errors.New("tx: outbox event ID must not be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.entries[evt.ID]; exists {
		return fmt.Errorf("tx: duplicate outbox event ID %q", evt.ID)
	}
	s.order = append(s.order, evt.ID)
	s.entries[evt.ID] = &memoryOutboxEntry{event: cloneOutboxEvent(evt)}
	return nil
}

// ClaimBatch claims up to limit unpublished, non-in-flight events in insertion order.
func (s *MemoryOutboxStore) ClaimBatch(ctx context.Context, limit int) ([]OutboxEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	batch := make([]OutboxEvent, 0, limit)
	for _, id := range s.order {
		if len(batch) >= limit {
			break
		}
		entry := s.entries[id]
		if entry.event.PublishedAt != nil || entry.inFlight {
			continue
		}
		entry.inFlight = true
		batch = append(batch, cloneOutboxEvent(entry.event))
	}
	return batch, nil
}

// MarkPublished marks the event with id as published at publishedAt.
func (s *MemoryOutboxStore) MarkPublished(ctx context.Context, id string, publishedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[id]
	if !ok {
		return fmt.Errorf("tx: outbox event %q not found", id)
	}
	ts := publishedAt.UTC()
	entry.event.PublishedAt = &ts
	entry.event.LastError = ""
	entry.inFlight = false
	return nil
}

// MarkFailed increments Attempts, records errMsg, and releases the event for retry.
func (s *MemoryOutboxStore) MarkFailed(ctx context.Context, id string, errMsg string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[id]
	if !ok {
		return fmt.Errorf("tx: outbox event %q not found", id)
	}
	entry.event.Attempts++
	entry.event.LastError = errMsg
	entry.inFlight = false
	return nil
}

// Get returns a defensive copy of the stored event with id.
func (s *MemoryOutboxStore) Get(id string) (OutboxEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[id]
	if !ok {
		return OutboxEvent{}, false
	}
	return cloneOutboxEvent(entry.event), true
}

// Events returns defensive copies of all stored events in insertion order.
func (s *MemoryOutboxStore) Events() []OutboxEvent {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]OutboxEvent, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, cloneOutboxEvent(s.entries[id].event))
	}
	return out
}

func cloneOutboxEvent(evt OutboxEvent) OutboxEvent {
	cp := evt
	if evt.Payload != nil {
		cp.Payload = bytes.Clone(evt.Payload)
	}
	if evt.Headers != nil {
		cp.Headers = make(map[string]string, len(evt.Headers))
		maps.Copy(cp.Headers, evt.Headers)
	}
	if evt.PublishedAt != nil {
		ts := evt.PublishedAt.UTC()
		cp.PublishedAt = &ts
	}
	return cp
}
