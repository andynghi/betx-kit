package idempotency

import (
	"context"
	"sync"
	"time"

	"github.com/andynghi/betx-kit/clock"
)

// MemoryStore is a thread-safe, in-memory implementation of Store that
// respects TTL expiration using an injectable clock.Clock.
type MemoryStore struct {
	mu      sync.Mutex
	clk     clock.Clock
	records map[string]*Record
}

// NewMemoryStore constructs a MemoryStore backed by clk. If clk is nil,
// clock.NewSystem() is used.
func NewMemoryStore(clk clock.Clock) *MemoryStore {
	if clk == nil {
		clk = clock.NewSystem()
	}
	return &MemoryStore{
		clk:     clk,
		records: make(map[string]*Record),
	}
}

// Acquire atomically reserves key with reqHash for ttl if no unexpired record
// exists. If an unexpired record already exists, it returns a copy of that
// record with acquired=false.
func (s *MemoryStore) Acquire(ctx context.Context, key, reqHash string, ttl time.Duration) (*Record, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clk.Now()
	if rec, ok := s.records[key]; ok {
		if rec.ExpiresAt.IsZero() || now.Before(rec.ExpiresAt) {
			return cloneRecord(rec), false, nil
		}
		delete(s.records, key)
	}

	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = now.Add(ttl)
	}
	s.records[key] = &Record{
		Key:         key,
		RequestHash: reqHash,
		Status:      StatusInProgress,
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
	}
	return nil, true, nil
}

// Complete marks an acquired key as StatusCompleted and stores its response
// metadata and body for ttl.
func (s *MemoryStore) Complete(ctx context.Context, key string, statusCode int, contentType string, body []byte, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clk.Now()
	rec, ok := s.records[key]
	if !ok {
		rec = &Record{
			Key:       key,
			CreatedAt: now,
		}
		s.records[key] = rec
	}

	rec.Status = StatusCompleted
	rec.StatusCode = statusCode
	rec.ContentType = contentType
	rec.Body = append([]byte(nil), body...)
	if ttl > 0 {
		rec.ExpiresAt = now.Add(ttl)
	} else {
		rec.ExpiresAt = time.Time{}
	}
	return nil
}

// Abort removes an in-progress or stored record for key so a subsequent
// request with the same key may execute again.
func (s *MemoryStore) Abort(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	delete(s.records, key)
	s.mu.Unlock()
	return nil
}

func cloneRecord(r *Record) *Record {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Body != nil {
		cp.Body = append([]byte(nil), r.Body...)
	}
	return &cp
}
