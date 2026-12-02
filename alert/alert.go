// Package alert provides structured operational alerting, PII and secret
// scrubbing, volatile-field incident fingerprinting, send-then-mark cooldown
// deduplication, Telegram and Log API transports, and a bounded asynchronous
// dispatcher.
package alert

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"
)

// Severity classifies the operational urgency of an alert event.
type Severity string

const (
	// SeverityInfo indicates an informational operational notice.
	SeverityInfo Severity = "INFO"
	// SeverityWarn indicates a degraded or unusual condition requiring attention.
	SeverityWarn Severity = "WARN"
	// SeverityError indicates a runtime error that impacted a request or job.
	SeverityError Severity = "ERROR"
	// SeverityCritical indicates an urgent outage or invariant violation.
	SeverityCritical Severity = "CRITICAL"
)

// ErrSimulatedFailure is returned by MemoryNotifier when FailNext is true.
var ErrSimulatedFailure = errors.New("alert: simulated send failure")

// Event represents a structured operational alert ready for deduplication and
// delivery to one or more Notifier transports.
type Event struct {
	Source      string            `json:"source,omitempty"`
	Surface     string            `json:"surface,omitempty"`
	Severity    Severity          `json:"severity,omitempty"`
	Title       string            `json:"title,omitempty"`
	Message     string            `json:"message,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Fields      map[string]string `json:"fields,omitempty"`
	OccurredAt  time.Time         `json:"occurred_at,omitempty"`
}

// Notifier delivers alert events to a downstream destination.
type Notifier interface {
	// Send delivers evt to the underlying transport.
	Send(ctx context.Context, evt Event) error
}

// NoopNotifier is a Notifier that discards all events and always returns nil.
type NoopNotifier struct{}

// Send implements Notifier by ignoring evt and returning nil.
func (NoopNotifier) Send(context.Context, Event) error {
	return nil
}

// MemoryNotifier is a thread-safe in-memory Notifier for unit and integration tests.
type MemoryNotifier struct {
	mu       sync.Mutex
	events   []Event
	FailNext bool
}

// Send records evt in memory unless FailNext is true, in which case FailNext is
// reset to false and ErrSimulatedFailure is returned without recording evt.
func (m *MemoryNotifier) Send(_ context.Context, evt Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.FailNext {
		m.FailNext = false
		return ErrSimulatedFailure
	}
	m.events = append(m.events, cloneEvent(evt))
	return nil
}

// Events returns a deep copy of all events successfully delivered to MemoryNotifier.
func (m *MemoryNotifier) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]Event, len(m.events))
	for i, evt := range m.events {
		out[i] = cloneEvent(evt)
	}
	return out
}

// Reset clears all recorded events and resets FailNext to false.
func (m *MemoryNotifier) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.events = nil
	m.FailNext = false
}

func cloneEvent(evt Event) Event {
	if evt.Fields != nil {
		evt.Fields = maps.Clone(evt.Fields)
	}
	return evt
}
