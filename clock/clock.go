// Package clock provides an injectable UTC clock interface and a deterministic,
// thread-safe fake clock for time-sensitive unit tests and replays.
package clock

import (
	"sync"
	"time"
)

// Clock abstracts wall-clock time and timer creation so production code can use
// real UTC time while tests can control time deterministically.
type Clock interface {
	// Now returns the current UTC time.
	Now() time.Time
	// Since returns the time elapsed since t.
	Since(t time.Time) time.Duration
	// After waits for duration d to elapse and then sends the current UTC time
	// on the returned channel.
	After(d time.Duration) <-chan time.Time
}

type systemClock struct{}

// NewSystem returns a Clock backed by the operating system clock in UTC.
func NewSystem() Clock {
	return systemClock{}
}

func (systemClock) Now() time.Time {
	return time.Now().UTC()
}

func (s systemClock) Since(t time.Time) time.Duration {
	return s.Now().Sub(t)
}

func (s systemClock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- s.Now()
		return ch
	}
	time.AfterFunc(d, func() {
		ch <- time.Now().UTC()
	})
	return ch
}

type fakeWaiter struct {
	deadline time.Time
	ch       chan time.Time
}

// Fake is a thread-safe, manually controlled Clock for deterministic testing.
type Fake struct {
	mu      sync.RWMutex
	now     time.Time
	waiters []fakeWaiter
}

// NewFake returns a Fake clock initialized to initial converted to UTC.
func NewFake(initial time.Time) *Fake {
	return &Fake{
		now: initial.UTC(),
	}
}

// Now returns the current simulated UTC time.
func (f *Fake) Now() time.Time {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.now
}

// Since returns the simulated duration elapsed since t.
func (f *Fake) Since(t time.Time) time.Duration {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.now.Sub(t)
}

// After returns a channel that receives the simulated UTC time once the fake
// clock reaches or passes Now().Add(d) via Advance or Set.
func (f *Fake) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	if d <= 0 {
		f.mu.RLock()
		now := f.now
		f.mu.RUnlock()
		ch <- now
		return ch
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.waiters = append(f.waiters, fakeWaiter{
		deadline: f.now.Add(d),
		ch:       ch,
	})
	return ch
}

// Advance moves the simulated clock forward by d and fires any due After waiters.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(d)
	f.notifyWaitersLocked()
}

// Set sets the simulated clock to t in UTC and fires any due After waiters.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = t.UTC()
	f.notifyWaitersLocked()
}

func (f *Fake) notifyWaitersLocked() {
	kept := f.waiters[:0]
	for _, w := range f.waiters {
		if !w.deadline.After(f.now) {
			w.ch <- f.now
			continue
		}
		kept = append(kept, w)
	}
	for i := len(kept); i < len(f.waiters); i++ {
		f.waiters[i] = fakeWaiter{}
	}
	f.waiters = kept
}
