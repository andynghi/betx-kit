package fealert

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andynghi/betx-kit/alert"
	"github.com/andynghi/betx-kit/clock"
)

const (
	defaultAppName           = "App"
	defaultPerIPPerMinute    = 3
	defaultGlobalPerMinute   = 10
	defaultFrontendCooldown  = 60 * time.Second
	defaultAdminCooldown     = 300 * time.Second
	defaultMaxBodyBytes      = 16384
	defaultDispatcherBufSize = 64
	floodWindow              = time.Minute
	maxTrackedIPs            = 2048
)

// Config configures a browser JavaScript exception beacon Handler.
type Config struct {
	// AppName identifies the application in alert titles and HMAC token binding.
	AppName string
	// Environment is appended to alert source titles when non-empty (e.g. "Production").
	Environment string
	// HMACSecret enables 12-hour rolling HMAC token verification when non-empty.
	// Requests missing a valid token receive HTTP 403.
	HMACSecret string
	// AllowedOriginHosts lists permitted Origin/Referer hostnames when HMACSecret is empty.
	AllowedOriginHosts []string
	// FirstPartyHosts restricts accepted script source hosts when non-empty.
	FirstPartyHosts []string
	// PerIPPerMinute caps alerts accepted per client IP within a rolling 60-second window.
	// Defaults to 3.
	PerIPPerMinute int
	// GlobalPerMinute caps total alerts accepted across all IPs within a rolling 60-second window.
	// Defaults to 10.
	GlobalPerMinute int
	// FrontendCooldown sets the deduplication window for frontend and login surfaces.
	// Defaults to 60s.
	FrontendCooldown time.Duration
	// AdminCooldown sets the deduplication window for admin surfaces.
	// Defaults to 300s.
	AdminCooldown time.Duration
	// MaxBodyBytes caps the incoming beacon request body size. Defaults to 16384 (16 KiB).
	MaxBodyBytes int64
	// Clock supplies UTC timestamps for HMAC checks, cooldowns, and rate limiting.
	// Defaults to clock.NewSystem().
	Clock clock.Clock
	// UserResolver optionally extracts a user attribution label (e.g. "user#alice")
	// from the incoming HTTP request. Defaults to "guest" when nil or returning empty.
	UserResolver func(*http.Request) string
	// Notifier delivers scrubbed, deduplicated alert events. Defaults to alert.NoopNotifier{}.
	Notifier alert.Notifier
	// Logger records operational warnings such as queue saturation. Defaults to slog.Default().
	Logger *slog.Logger
	// OnOutcome is an optional hook invoked for every processed beacon request
	// (for example, to increment Prometheus counters).
	OnOutcome func(surface Surface, outcome Outcome)
}

// HandlerStats holds an atomic point-in-time snapshot of beacon disposition counts.
type HandlerStats struct {
	Alerted     uint64
	Filtered    uint64
	Bot         uint64
	Forbidden   uint64
	Deduped     uint64
	RateLimited uint64
	Invalid     uint64
}

// Handler is an http.Handler that receives browser JavaScript error beacons,
// enforces authentication, noise filtering, PII scrubbing, deduplication, and
// flood circuit-breakers, and dispatches alerts asynchronously without blocking.
type Handler struct {
	appName            string
	environment        string
	hmacSecret         string
	allowedOriginHosts []string
	firstPartyHosts    []string
	perIPPerMinute     int
	globalPerMinute    int
	maxBodyBytes       int64
	clk                clock.Clock
	userResolver       func(*http.Request) string
	logger             *slog.Logger
	onOutcome          func(surface Surface, outcome Outcome)

	guard      *alert.CooldownGuard
	dispatcher *alert.AsyncDispatcher

	mu         sync.Mutex
	ipHits     map[string][]time.Time
	globalHits []time.Time

	statAlerted     atomic.Uint64
	statFiltered    atomic.Uint64
	statBot         atomic.Uint64
	statForbidden   atomic.Uint64
	statDeduped     atomic.Uint64
	statRateLimited atomic.Uint64
	statInvalid     atomic.Uint64
}

// NewHandler constructs a ready-to-serve Handler with sensible defaults for
// any zero-valued fields in cfg. Call Close during graceful shutdown to drain
// queued alerts.
func NewHandler(cfg Config) *Handler {
	appName := strings.TrimSpace(cfg.AppName)
	if appName == "" {
		appName = defaultAppName
	}
	perIP := cfg.PerIPPerMinute
	if perIP <= 0 {
		perIP = defaultPerIPPerMinute
	}
	globalCap := cfg.GlobalPerMinute
	if globalCap <= 0 {
		globalCap = defaultGlobalPerMinute
	}
	frontendCD := cfg.FrontendCooldown
	if frontendCD <= 0 {
		frontendCD = defaultFrontendCooldown
	}
	adminCD := cfg.AdminCooldown
	if adminCD <= 0 {
		adminCD = defaultAdminCooldown
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.NewSystem()
	}
	notifier := cfg.Notifier
	if notifier == nil {
		notifier = alert.NoopNotifier{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var allowedOrigins []string
	if len(cfg.AllowedOriginHosts) > 0 {
		allowedOrigins = append([]string(nil), cfg.AllowedOriginHosts...)
	}
	var firstParty []string
	if len(cfg.FirstPartyHosts) > 0 {
		firstParty = append([]string(nil), cfg.FirstPartyHosts...)
	}

	guard := alert.NewCooldownGuard(alert.CooldownConfig{
		DefaultCooldown: frontendCD,
		SurfaceCooldowns: map[string]time.Duration{
			string(SurfaceFrontend): frontendCD,
			string(SurfaceLogin):    frontendCD,
			string(SurfaceAdmin):    adminCD,
		},
		Clock: clk,
	})

	return &Handler{
		appName:            appName,
		environment:        strings.TrimSpace(cfg.Environment),
		hmacSecret:         cfg.HMACSecret,
		allowedOriginHosts: allowedOrigins,
		firstPartyHosts:    firstParty,
		perIPPerMinute:     perIP,
		globalPerMinute:    globalCap,
		maxBodyBytes:       maxBody,
		clk:                clk,
		userResolver:       cfg.UserResolver,
		logger:             logger,
		onOutcome:          cfg.OnOutcome,
		guard:              guard,
		dispatcher:         alert.NewAsyncDispatcher(notifier, nil, defaultDispatcherBufSize, logger),
		ipHits:             make(map[string][]time.Time),
	}
}

// ServeHTTP processes an incoming browser error beacon request.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Cache-Control", "no-store")

	if IsBotUserAgent(r.UserAgent()) {
		h.recordOutcome(SurfaceFrontend, OutcomeBot)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if h.hmacSecret == "" && !VerifyOrigin(r, h.allowedOriginHosts) {
		h.recordOutcome(SurfaceFrontend, OutcomeForbidden)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	rep, err := decodeReport(w, r, h.maxBodyBytes)
	if err != nil {
		h.recordOutcome(SurfaceFrontend, OutcomeInvalid)
		if errors.Is(err, errPayloadTooLarge) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	surface := normalizeSurface(rep.Surface)
	now := h.clk.Now()

	if h.hmacSecret != "" && !VerifyRollingToken(h.hmacSecret, h.appName, string(surface), rep.Token, now) {
		h.recordOutcome(surface, OutcomeForbidden)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	if drop, _ := ShouldDropNoise(rep, h.firstPartyHosts); drop {
		h.recordOutcome(surface, OutcomeFiltered)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	clientIP := ClientIP(r)
	if clientIP == "" {
		clientIP = "unknown"
	}

	dedupKey := BuildDedupKey(h.appName, rep)
	evt := h.buildEvent(r, rep, surface, clientIP, dedupKey, now)

	h.mu.Lock()
	if !h.guard.Allow(dedupKey, string(surface)) {
		h.mu.Unlock()
		h.recordOutcome(surface, OutcomeDeduped)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !h.allowFloodLocked(clientIP, now) {
		h.mu.Unlock()
		h.recordOutcome(surface, OutcomeRateLimited)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !h.dispatcher.Enqueue(evt) {
		h.mu.Unlock()
		h.logger.WarnContext(r.Context(), "fealert dispatcher queue full; dropping event",
			slog.String("surface", string(surface)),
			slog.String("fingerprint", dedupKey),
		)
		h.recordOutcome(surface, OutcomeRateLimited)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.guard.Mark(dedupKey, string(surface))
	h.recordFloodLocked(clientIP, now)
	h.mu.Unlock()

	h.recordOutcome(surface, OutcomeAlerted)
	w.WriteHeader(http.StatusNoContent)
}

// Close flushes all queued alert events and waits for the background dispatcher
// worker to exit. Close is idempotent.
func (h *Handler) Close() {
	h.dispatcher.Close()
}

// Stats returns a point-in-time snapshot of handler outcome counters.
func (h *Handler) Stats() HandlerStats {
	return HandlerStats{
		Alerted:     h.statAlerted.Load(),
		Filtered:    h.statFiltered.Load(),
		Bot:         h.statBot.Load(),
		Forbidden:   h.statForbidden.Load(),
		Deduped:     h.statDeduped.Load(),
		RateLimited: h.statRateLimited.Load(),
		Invalid:     h.statInvalid.Load(),
	}
}

func (h *Handler) buildEvent(
	r *http.Request,
	rep Report,
	surface Surface,
	clientIP string,
	dedupKey string,
	now time.Time,
) alert.Event {
	cleanMsg := alert.ScrubText(rep.Message, 280)
	cleanSrc := alert.ScrubURL(rep.Source, 200)
	cleanPage := alert.ScrubURL(rep.Page, 200)
	cleanStack := alert.ScrubText(rep.Stack, 400)

	errType := alert.ScrubText(rep.Type, 64)
	if errType == "" {
		errType = "UncaughtError"
	}

	user := "guest"
	if h.userResolver != nil {
		if resolved := alert.ScrubText(h.userResolver(r), 64); resolved != "" {
			user = resolved
		}
	}

	fields := map[string]string{
		"surface": strings.ToUpper(string(surface)) + "_JS (" + errType + ")",
		"user":    user,
		"at":      formatLocation(cleanSrc, rep.Line, rep.Col),
		"page":    cleanPage,
		"ip":      clientIP,
	}
	if cleanStack != "" {
		fields["stack"] = cleanStack
	}

	return alert.Event{
		Source:      buildSourceTitle(h.appName, surface, h.environment),
		Surface:     string(surface),
		Severity:    alert.SeverityError,
		Title:       errType,
		Message:     cleanMsg,
		Fingerprint: dedupKey,
		Fields:      fields,
		OccurredAt:  now,
	}
}

func (h *Handler) recordOutcome(surface Surface, outcome Outcome) {
	switch outcome {
	case OutcomeAlerted:
		h.statAlerted.Add(1)
	case OutcomeFiltered:
		h.statFiltered.Add(1)
	case OutcomeBot:
		h.statBot.Add(1)
	case OutcomeForbidden:
		h.statForbidden.Add(1)
	case OutcomeDeduped:
		h.statDeduped.Add(1)
	case OutcomeRateLimited:
		h.statRateLimited.Add(1)
	case OutcomeInvalid:
		h.statInvalid.Add(1)
	}
	if h.onOutcome != nil {
		h.onOutcome(surface, outcome)
	}
}

func (h *Handler) allowFloodLocked(ip string, now time.Time) bool {
	h.globalHits = pruneWindow(h.globalHits, now)
	if len(h.globalHits) >= h.globalPerMinute {
		return false
	}

	hits := pruneWindow(h.ipHits[ip], now)
	if len(hits) == 0 {
		delete(h.ipHits, ip)
	} else {
		h.ipHits[ip] = hits
	}
	return len(hits) < h.perIPPerMinute
}

func (h *Handler) recordFloodLocked(ip string, now time.Time) {
	h.globalHits = append(h.globalHits, now)
	h.ipHits[ip] = append(h.ipHits[ip], now)

	if len(h.ipHits) > maxTrackedIPs {
		h.pruneIPMapLocked(now)
	}
}

func (h *Handler) pruneIPMapLocked(now time.Time) {
	for ip, hits := range h.ipHits {
		pruned := pruneWindow(hits, now)
		if len(pruned) == 0 {
			delete(h.ipHits, ip)
		} else {
			h.ipHits[ip] = pruned
		}
	}
	for len(h.ipHits) > maxTrackedIPs {
		var oldestIP string
		var oldestTime time.Time
		first := true
		for ip, hits := range h.ipHits {
			last := hits[len(hits)-1]
			if first || last.Before(oldestTime) {
				oldestIP = ip
				oldestTime = last
				first = false
			}
		}
		if first {
			break
		}
		delete(h.ipHits, oldestIP)
	}
}

func pruneWindow(hits []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-floodWindow)
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	return kept
}

func buildSourceTitle(appName string, surface Surface, env string) string {
	surfaceLabel := "Frontend"
	switch surface {
	case SurfaceAdmin:
		surfaceLabel = "Admin"
	case SurfaceLogin:
		surfaceLabel = "Login"
	}
	if env != "" {
		return appName + " " + surfaceLabel + " " + env
	}
	return appName + " " + surfaceLabel
}

func formatLocation(src string, line, col int) string {
	loc := src
	if loc == "" {
		loc = "inline"
	}
	if line > 0 || col > 0 {
		return loc + ":" + strconv.Itoa(line) + ":" + strconv.Itoa(col)
	}
	return loc
}
