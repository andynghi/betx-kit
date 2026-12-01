// Package tx provides a database-agnostic transaction manager interface and a
// transactional outbox relay for reliable event publishing.
package tx

import "context"

// Manager executes a callback inside a database transaction, propagating
// transaction handles via context.Context.
type Manager interface {
	// WithinTx invokes fn within a transaction boundary and commits if fn returns nil,
	// or rolls back if fn returns an error.
	WithinTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// NoopManager is a Manager implementation that runs callbacks directly without
// starting a transaction, intended for unit tests.
type NoopManager struct{}

// WithinTx executes fn directly using ctx without transaction wrapping.
func (NoopManager) WithinTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if fn == nil {
		return nil
	}
	return fn(ctx)
}
