package alert

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/andynghi/betx-kit/clock"
)

const defaultCooldownMaxEntries = 1000

// CooldownConfig configures a CooldownGuard.
type CooldownConfig struct {
	DefaultCooldown  time.Duration
	SurfaceCooldowns map[string]time.Duration
	Clock            clock.Clock
	MaxEntries       int
}

type cooldownEntry struct {
	markedAt  time.Time
	expiresAt time.Time
}

// CooldownGuard suppresses duplicate alerts within a configurable per-surface
// cooldown window using a send-then-mark lifecycle so failed deliveries never
// silence retries.
type CooldownGuard struct {
	mu               sync.Mutex
	defaultCooldown  time.Duration
	surfaceCooldowns map[string]time.Duration
	clk              clock.Clock
	maxEntries       int
	entries          map[string]cooldownEntry
}

// NewCooldownGuard constructs a thread-safe CooldownGuard with sensible defaults.
func NewCooldownGuard(cfg CooldownConfig) *CooldownGuard {
	clk := cfg.Clock
	if clk == nil {
		clk = clock.NewSystem()
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultCooldownMaxEntries
	}
	var surfaceCooldowns map[string]time.Duration
	if len(cfg.SurfaceCooldowns) > 0 {
		surfaceCooldowns = maps.Clone(cfg.SurfaceCooldowns)
	}
	return &CooldownGuard{
		defaultCooldown:  cfg.DefaultCooldown,
		surfaceCooldowns: surfaceCooldowns,
		clk:              clk,
		maxEntries:       maxEntries,
		entries:          make(map[string]cooldownEntry),
	}
}

// Allow reports whether key on surface is outside its cooldown window without
// marking it as sent.
func (g *CooldownGuard) Allow(key, surface string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	cd := g.cooldownForLocked(surface)
	if cd <= 0 {
		return true
	}

	entry, ok := g.entries[cooldownMapKey(surface, key)]
	if !ok {
		return true
	}

	now := g.clk.Now()
	if !now.Before(entry.expiresAt) {
		delete(g.entries, cooldownMapKey(surface, key))
		return true
	}
	return false
}

// Mark records a successful delivery for key on surface, suppressing subsequent
// identical alerts until the surface's cooldown duration has elapsed.
func (g *CooldownGuard) Mark(key, surface string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	cd := g.cooldownForLocked(surface)
	if cd <= 0 {
		return
	}

	now := g.clk.Now()
	g.entries[cooldownMapKey(surface, key)] = cooldownEntry{
		markedAt:  now,
		expiresAt: now.Add(cd),
	}

	if len(g.entries) > g.maxEntries {
		g.pruneLocked(now)
	}
}

// SendWithCooldown evaluates the cooldown for evt, invokes notifier.Send when
// allowed, and marks the cooldown key only if Send returns nil. It returns
// sent=false, err=nil when the event was suppressed by an active cooldown.
func (g *CooldownGuard) SendWithCooldown(ctx context.Context, notifier Notifier, evt Event) (bool, error) {
	if notifier == nil {
		return false, nil
	}

	key := eventCooldownKey(evt)
	if !g.Allow(key, evt.Surface) {
		return false, nil
	}

	if err := notifier.Send(ctx, evt); err != nil {
		return false, err
	}

	g.Mark(key, evt.Surface)
	return true, nil
}

func (g *CooldownGuard) cooldownForLocked(surface string) time.Duration {
	if g.surfaceCooldowns != nil {
		if d, ok := g.surfaceCooldowns[surface]; ok {
			return d
		}
	}
	return g.defaultCooldown
}

func (g *CooldownGuard) pruneLocked(now time.Time) {
	for k, e := range g.entries {
		if !now.Before(e.expiresAt) {
			delete(g.entries, k)
		}
	}
	for len(g.entries) > g.maxEntries {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, e := range g.entries {
			if first || e.markedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.markedAt
				first = false
			}
		}
		if first {
			break
		}
		delete(g.entries, oldestKey)
	}
}

func cooldownMapKey(surface, key string) string {
	return surface + "\x00" + key
}

func eventCooldownKey(evt Event) string {
	if evt.Fingerprint != "" {
		return evt.Fingerprint
	}
	return evt.Source + "|" + evt.Surface + "|" + FingerprintIncident(evt.Title+"\n"+evt.Message)
}
