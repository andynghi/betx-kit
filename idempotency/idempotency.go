// Package idempotency provides an atomic idempotency key store contract,
// an in-memory reference implementation, and HTTP middleware for safe
// request deduplication on mutating endpoints.
package idempotency

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const (
	// HeaderKey is the request header carrying the client-supplied idempotency key.
	HeaderKey = "Idempotency-Key"
	// HeaderReplayed is set to "true" on responses served from a completed record.
	HeaderReplayed = "Idempotency-Replayed"
)

// Status represents the lifecycle state of an idempotency record.
type Status string

const (
	// StatusInProgress indicates a request with this key is currently executing.
	StatusInProgress Status = "in_progress"
	// StatusCompleted indicates a final response has been persisted for replay.
	StatusCompleted Status = "completed"
)

// Record stores the request fingerprint and cached response associated with an
// idempotency key.
type Record struct {
	Key         string
	RequestHash string
	Status      Status
	StatusCode  int
	ContentType string
	Body        []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Store persists and coordinates idempotency locks and cached responses.
type Store interface {
	Acquire(ctx context.Context, key, reqHash string, ttl time.Duration) (existing *Record, acquired bool, err error)
	Complete(ctx context.Context, key string, statusCode int, contentType string, body []byte, ttl time.Duration) error
	Abort(ctx context.Context, key string) error
}

// HashRequest computes a deterministic SHA-256 hex digest of an HTTP method,
// request path, and raw request body.
func HashRequest(method, path string, body []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(path))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}
