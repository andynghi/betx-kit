package fealert_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andynghi/betx-kit/alert"
	"github.com/andynghi/betx-kit/clock"
	"github.com/andynghi/betx-kit/fealert"
)

const testBrowserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func mustJSONRequest(t *testing.T, rep fealert.Report) *http.Request {
	t.Helper()
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://app.betx.io/api/v1/fe-js-error", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", testBrowserUA)
	req.Header.Set("Origin", "https://app.betx.io")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.RemoteAddr = "203.0.113.10:54321"
	return req
}

func validReport() fealert.Report {
	return fealert.Report{
		Surface: string(fealert.SurfaceFrontend),
		Type:    "TypeError",
		Message: "Cannot read properties of undefined (reading 'placeBet')",
		Source:  "https://app.betx.io/assets/orderbook.js?v=1",
		Line:    42,
		Col:     17,
		Page:    "https://app.betx.io/markets/btc-usdt",
		Stack:   "TypeError: Cannot read properties of undefined\n    at placeBet (https://app.betx.io/assets/orderbook.js:42:17)",
	}
}

func TestMethodNotAllowedAndNoSetCookie(t *testing.T) {
	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		AllowedOriginHosts: []string{"app.betx.io"},
		Notifier:           notifier,
	})
	defer h.Close()

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "https://app.betx.io/api/v1/fe-js-error", nil)
		req.Header.Set("User-Agent", testBrowserUA)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("method %s: got status %d, want 405", method, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != http.MethodPost {
			t.Fatalf("method %s: Allow=%q, want POST", method, got)
		}
		if got := rec.Header().Get("Set-Cookie"); got != "" {
			t.Fatalf("method %s: unexpected Set-Cookie header %q", method, got)
		}
	}
}

func TestRollingHMACAuthAndBucketRollover(t *testing.T) {
	// Start cleanly at the beginning of a 12-hour bucket (43200s).
	start := time.Unix(43200*1000, 0).UTC()
	fakeClk := clock.NewFake(start)
	notifier := &alert.MemoryNotifier{}
	const secret = "super-secret-hmac-key"

	h := fealert.NewHandler(fealert.Config{
		AppName:     "BetX",
		Environment: "Production",
		HMACSecret:  secret,
		Clock:       fakeClk,
		Notifier:    notifier,
	})

	// 1. Invalid token -> 403 Forbidden.
	badRep := validReport()
	badRep.Token = "00000000000000000000000000000000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mustJSONRequest(t, badRep))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("invalid token: got %d, want 403", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("unexpected Set-Cookie on 403 response")
	}

	// 2. Token signed for wrong surface -> 403 Forbidden.
	wrongSurfaceRep := validReport()
	wrongSurfaceRep.Token = fealert.SignRollingToken(secret, "BetX", string(fealert.SurfaceAdmin), fakeClk.Now())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mustJSONRequest(t, wrongSurfaceRep))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong surface token: got %d, want 403", rec.Code)
	}

	// 3. Valid token for current bucket -> 204 and alerted.
	tokT0 := fealert.SignRollingToken(secret, "BetX", string(fealert.SurfaceFrontend), fakeClk.Now())
	if len(tokT0) != 32 {
		t.Fatalf("expected 32-char rolling token, got len=%d (%q)", len(tokT0), tokT0)
	}
	rep1 := validReport()
	rep1.Token = tokT0
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mustJSONRequest(t, rep1))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid current bucket token: got %d, want 204", rec.Code)
	}

	// 4. Advance 12 hours -> previous bucket (bucket - 1) MUST remain valid!
	fakeClk.Advance(12 * time.Hour)
	rep2 := validReport()
	rep2.Message = "Different error after 12h bucket rollover"
	rep2.Token = tokT0
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mustJSONRequest(t, rep2))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid previous bucket token (bucket-1): got %d, want 204", rec.Code)
	}

	// 5. Advance another 12 hours (24h total, bucket - 2) -> expired -> 403!
	fakeClk.Advance(12 * time.Hour)
	rep3 := validReport()
	rep3.Message = "Error with expired 24h token"
	rep3.Token = tokT0
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, mustJSONRequest(t, rep3))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired bucket-2 token: got %d, want 403", rec.Code)
	}

	h.Close()

	events := notifier.Events()
	if len(events) != 2 {
		t.Fatalf("got %d delivered events, want 2", len(events))
	}
	stats := h.Stats()
	if stats.Alerted != 2 || stats.Forbidden != 3 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestVerifyOriginAndProxySafety(t *testing.T) {
	tests := []struct {
		name         string
		allowedHosts []string
		host         string
		xfh          string
		secFetchSite string
		origin       string
		referer      string
		want         bool
	}{
		{
			name:         "cross-site sec-fetch rejected even with matching origin",
			allowedHosts: []string{"app.betx.io"},
			secFetchSite: "cross-site",
			origin:       "https://app.betx.io",
			want:         false,
		},
		{
			name:         "reverse proxy localhost host ignored when allowedHosts matches Origin",
			allowedHosts: []string{"app.betx.io"},
			host:         "localhost:3001",
			secFetchSite: "same-origin",
			origin:       "https://app.betx.io:443",
			want:         true,
		},
		{
			name:         "mismatched Origin rejected",
			allowedHosts: []string{"app.betx.io"},
			secFetchSite: "same-site",
			origin:       "https://evil.example.com",
			want:         false,
		},
		{
			name:         "null Origin rejected",
			allowedHosts: []string{"app.betx.io"},
			origin:       "null",
			want:         false,
		},
		{
			name:         "Referer fallback allowed when Origin empty",
			allowedHosts: []string{"app.betx.io"},
			referer:      "https://app.betx.io/markets/123",
			want:         true,
		},
		{
			name:         "same-origin with empty Origin and Referer allowed when allowedHosts empty",
			allowedHosts: nil,
			host:         "app.betx.io",
			secFetchSite: "same-origin",
			want:         true,
		},
		{
			name:         "same-origin with empty Origin and Referer checks allowedHosts",
			allowedHosts: []string{"app.betx.io"},
			host:         "evil.example.com",
			secFetchSite: "same-origin",
			want:         false,
		},
		{
			name:         "empty allowedHosts falls back to X-Forwarded-Host first entry",
			allowedHosts: nil,
			host:         "localhost:3001",
			xfh:          "app.betx.io, proxy.internal",
			origin:       "https://app.betx.io",
			want:         true,
		},
		{
			name:         "empty allowedHosts falls back to r.Host when XFH missing",
			allowedHosts: nil,
			host:         "app.betx.io:8443",
			origin:       "https://app.betx.io",
			want:         true,
		},
		{
			name:         "no origin headers at all rejected",
			allowedHosts: []string{"app.betx.io"},
			host:         "app.betx.io",
			want:         false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://placeholder/api/fe-js-error", nil)
			if tc.host != "" {
				req.Host = tc.host
			}
			if tc.xfh != "" {
				req.Header.Set("X-Forwarded-Host", tc.xfh)
			}
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				req.Header.Set("Referer", tc.referer)
			}
			if got := fealert.VerifyOrigin(req, tc.allowedHosts); got != tc.want {
				t.Fatalf("VerifyOrigin() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHandlerOriginModeRejectionAndFormEncodedPayload(t *testing.T) {
	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		Environment:        "Production",
		AllowedOriginHosts: []string{"app.betx.io"},
		Notifier:           notifier,
	})

	// Cross-site request -> 403 Forbidden.
	crossReq := mustJSONRequest(t, validReport())
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, crossReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site origin: got %d, want 403", rec.Code)
	}

	// Valid URL-encoded form beacon (WP/Rails style) behind localhost proxy.
	form := url.Values{}
	form.Set("surface", "login")
	form.Set("type", "ReferenceError")
	form.Set("message", "turnstileWidget is not defined")
	form.Set("source", "https://app.betx.io/assets/login.js")
	form.Set("line", "88")
	form.Set("col", "12")
	form.Set("page", "https://app.betx.io/login")

	formReq := httptest.NewRequest(http.MethodPost, "http://localhost:3001/api/fe-js-error", strings.NewReader(form.Encode()))
	formReq.Host = "localhost:3001"
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8")
	formReq.Header.Set("User-Agent", testBrowserUA)
	formReq.Header.Set("Origin", "https://app.betx.io")
	formReq.Header.Set("Sec-Fetch-Site", "same-origin")
	formReq.RemoteAddr = "198.51.100.5:4444"

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, formReq)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("form beacon: got %d, want 204", rec.Code)
	}

	// Malformed JSON -> 400 Bad Request.
	badJSON := httptest.NewRequest(http.MethodPost, "https://app.betx.io/api/fe-js-error", strings.NewReader("{broken"))
	badJSON.Header.Set("Content-Type", "application/json")
	badJSON.Header.Set("User-Agent", testBrowserUA)
	badJSON.Header.Set("Origin", "https://app.betx.io")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badJSON)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed json: got %d, want 400", rec.Code)
	}

	// Oversized body (> 16 KiB) -> 413 Request Entity Too Large.
	bigBody := strings.Repeat("a", 20000)
	bigReq := httptest.NewRequest(http.MethodPost, "https://app.betx.io/api/fe-js-error", strings.NewReader(`{"message":"`+bigBody+`"}`))
	bigReq.Header.Set("Content-Type", "application/json")
	bigReq.Header.Set("User-Agent", testBrowserUA)
	bigReq.Header.Set("Origin", "https://app.betx.io")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, bigReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: got %d, want 413", rec.Code)
	}

	h.Close()

	events := notifier.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].Source != "BetX Login Production" || events[0].Surface != "login" {
		t.Fatalf("unexpected login event metadata: %+v", events[0])
	}
	stats := h.Stats()
	if stats.Forbidden != 1 || stats.Alerted != 1 || stats.Invalid != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestBotUserAgentDrop(t *testing.T) {
	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		AllowedOriginHosts: []string{"app.betx.io"},
		Notifier:           notifier,
	})

	bots := []string{
		"",
		"Googlebot/2.1 (+http://www.google.com/bot.html)",
		"meta-externalagent/1.1",
		"meta-webindexer/1.1",
		"facebookexternalhit/1.1",
		"Mozilla/5.0 HeadlessChrome/120.0",
		"Mozilla/5.0 Chrome-Lighthouse",
		"Pingdom.com_bot_version_1.4",
		"UptimeRobot/2.0",
		"Bytespider",
		"AhrefsBot/7.0",
		"SemrushBot/7",
		"python-requests/2.31.0",
		"curl/8.6.0",
		"Wget/1.21",
		"Go-http-client/2.0",
	}

	for _, ua := range bots {
		if !fealert.IsBotUserAgent(ua) {
			t.Fatalf("IsBotUserAgent(%q) = false, want true", ua)
		}
		req := mustJSONRequest(t, validReport())
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("bot UA %q: got status %d, want 204", ua, rec.Code)
		}
	}

	h.Close()
	if len(notifier.Events()) != 0 {
		t.Fatalf("expected 0 alerts for bots, got %d", len(notifier.Events()))
	}
	if got := h.Stats().Bot; got != uint64(len(bots)) {
		t.Fatalf("Bot stat=%d, want %d", got, len(bots))
	}
}

func TestNoiseSuppressionRules(t *testing.T) {
	firstParty := []string{"app.betx.io"}

	dropCases := []struct {
		name string
		rep  fealert.Report
	}{
		{
			name: "empty message",
			rep:  fealert.Report{Message: "   ", Source: "https://app.betx.io/app.js", Line: 10},
		},
		{
			name: "Script error.",
			rep:  fealert.Report{Message: "Script error.", Source: "https://app.betx.io/app.js", Line: 10},
		},
		{
			name: "ResizeObserver loop",
			rep:  fealert.Report{Message: "ResizeObserver loop completed with undelivered notifications.", Source: "https://app.betx.io/app.js", Line: 10},
		},
		{
			name: "Non-Error promise rejection undefined",
			rep:  fealert.Report{Message: "Non-Error promise rejection captured with value: undefined", Source: "https://app.betx.io/app.js", Line: 10},
		},
		{
			name: "Block All Cookies WebKit SecurityError",
			rep:  fealert.Report{Message: "SecurityError: The operation is insecure.", Source: "https://app.betx.io/app.js", Line: 22},
		},
		{
			name: "Block All Cookies Blink localStorage SecurityError",
			rep:  fealert.Report{Message: "Failed to read the 'localStorage' property from 'Window': Access is denied for this document.", Source: "https://app.betx.io/app.js", Line: 22},
		},
		{
			name: "AbortError rejection",
			rep:  fealert.Report{Message: "AbortError: The user aborted a request.", Source: "https://app.betx.io/app.js", Line: 15},
		},
		{
			name: "Failed to fetch",
			rep:  fealert.Report{Message: "TypeError: Failed to fetch", Source: "https://app.betx.io/app.js", Line: 15},
		},
		{
			name: "rest_cookie_invalid_nonce",
			rep:  fealert.Report{Message: "[rest_cookie_invalid_nonce] Cookie check failed", Source: "https://app.betx.io/app.js", Line: 15},
		},
		{
			name: "iOS Chrome _gCrWeb injection",
			rep:  fealert.Report{Message: "TypeError: window.__gCrWeb.autofill is undefined", Source: "https://app.betx.io/app.js", Line: 5},
		},
		{
			name: "MetaMask wallet global in stack",
			rep:  fealert.Report{Message: "Cannot redefine property", Source: "https://app.betx.io/app.js", Line: 12, Stack: "at Object.<anonymous> (metamask-inpage.js:1:42)"},
		},
		{
			name: "WeixinJSBridge injection",
			rep:  fealert.Report{Message: "WeixinJSBridge is not defined", Source: "https://app.betx.io/app.js", Line: 12},
		},
		{
			name: "chrome-extension source",
			rep:  fealert.Report{Message: "TypeError: foo", Source: "chrome-extension://abcdef/content.js", Line: 12},
		},
		{
			name: "third-party analytics in stack",
			rep:  fealert.Report{Message: "TypeError: tag failed", Source: "https://app.betx.io/app.js", Line: 12, Stack: "at https://www.googletagmanager.com/gtm.js:1:20"},
		},
		{
			name: "third-party host blocked by firstPartyHosts",
			rep:  fealert.Report{Message: "TypeError: widget crashed", Source: "https://cdn.other-vendor.com/widget.js", Line: 30},
		},
		{
			name: "document line-1 DOCTYPE browser injection",
			rep: fealert.Report{
				Message: "SyntaxError: Unexpected token '<'",
				Source:  "https://app.betx.io/markets?tab=live",
				Page:    "https://app.betx.io/markets?tab=live",
				Line:    1,
				Col:     10,
			},
		},
		{
			name: "empty location guard",
			rep: fealert.Report{
				Message: "Unknown runtime failure",
				Source:  "",
				Page:    "https://app.betx.io/markets",
				Line:    0,
				Col:     0,
				Stack:   "",
			},
		},
		{
			name: "Nov 30 synthetic :1:1 stack overflow scanner probe",
			rep: fealert.Report{
				Message: "RangeError: Maximum call stack size exceeded",
				Source:  "https://app.betx.io/assets/chunk-main.js",
				Line:    1,
				Col:     1,
			},
		},
		{
			name: "Nov 30 synthetic :1:2 stack overflow scanner probe",
			rep: fealert.Report{
				Message: "RangeError: Maximum call stack size exceeded",
				Source:  "https://app.betx.io/assets/chunk-main.js",
				Line:    1,
				Col:     2,
			},
		},
		{
			name: "Bootstrap requires jQuery cascade",
			rep: fealert.Report{
				Message: "Error: Bootstrap's JavaScript requires jQuery",
				Source:  "https://app.betx.io/assets/vendor/bootstrap.min.js",
				Line:    6,
			},
		},
		{
			name: "jQuery is not defined on vendor path",
			rep: fealert.Report{
				Message: "ReferenceError: jQuery is not defined",
				Source:  "https://app.betx.io/wp-content/plugins/slick/slick.min.js",
				Line:    18,
			},
		},
	}

	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		AllowedOriginHosts: []string{"app.betx.io"},
		FirstPartyHosts:    firstParty,
		PerIPPerMinute:     100,
		GlobalPerMinute:    100,
		Notifier:           notifier,
	})

	for _, tc := range dropCases {
		t.Run(tc.name, func(t *testing.T) {
			drop, reason := fealert.ShouldDropNoise(tc.rep, firstParty)
			if !drop || reason == "" {
				t.Fatalf("ShouldDropNoise() = (%v, %q), want (true, non-empty)", drop, reason)
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, mustJSONRequest(t, tc.rep))
			if rec.Code != http.StatusNoContent {
				t.Fatalf("handler status=%d, want 204", rec.Code)
			}
		})
	}

	// Genuine minified recursion bug (line 1, col 4521) MUST NOT be dropped.
	realRecursion := fealert.Report{
		Type:    "RangeError",
		Message: "RangeError: Maximum call stack size exceeded",
		Source:  "https://app.betx.io/assets/orderbook.min.js",
		Line:    1,
		Col:     4521,
		Page:    "https://app.betx.io/markets",
	}
	if drop, reason := fealert.ShouldDropNoise(realRecursion, firstParty); drop {
		t.Fatalf("real recursion bug wrongly dropped: %q", reason)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, mustJSONRequest(t, realRecursion))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("real recursion status=%d, want 204", rec.Code)
	}

	h.Close()

	if len(notifier.Events()) != 1 {
		t.Fatalf("got %d alerts, want 1 (only genuine recursion)", len(notifier.Events()))
	}
	if stats := h.Stats(); stats.Filtered != uint64(len(dropCases)) || stats.Alerted != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestScrubbingUserResolverAndClientIP(t *testing.T) {
	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		Environment:        "Production",
		AllowedOriginHosts: []string{"app.betx.io"},
		UserResolver: func(r *http.Request) string {
			if id := r.Header.Get("X-User-ID"); id != "" {
				return "user#" + id
			}
			return ""
		},
		Notifier: notifier,
	})

	rep := fealert.Report{
		Surface: "frontend",
		Type:    "UncaughtError",
		Message: "Auth failed for alice@example.com id S1234567A jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcDEF1234567890",
		Source:  "https://app.betx.io/assets/auth.js?token=supersecret&v=2",
		Line:    77,
		Col:     9,
		Page:    "https://app.betx.io/checkout?password=mySecret123&email=alice@example.com&market=btc",
		Stack:   "Error: token=abc123456789 at https://app.betx.io/assets/auth.js:77:9",
	}

	req := mustJSONRequest(t, rep)
	req.Header.Set("X-User-ID", "alice")
	req.Header.Set("CF-Connecting-IP", "198.51.100.77")
	req.Header.Set("X-Forwarded-For", "10.0.0.1, 10.0.0.2")
	req.Header.Set("X-Real-IP", "10.0.0.3")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("got status %d, want 204", rec.Code)
	}
	h.Close()

	events := notifier.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	evt := events[0]

	for _, secret := range []string{"alice@example.com", "S1234567A", "eyJhbGciOiJIUzI1NiJ9", "supersecret", "mySecret123", "abc123456789"} {
		if strings.Contains(evt.Message, secret) ||
			strings.Contains(evt.Fields["page"], secret) ||
			strings.Contains(evt.Fields["at"], secret) ||
			strings.Contains(evt.Fields["stack"], secret) {
			t.Fatalf("secret %q leaked into event: %+v", secret, evt)
		}
	}
	if evt.Fields["user"] != "user#alice" {
		t.Fatalf("user field = %q, want user#alice", evt.Fields["user"])
	}
	if evt.Fields["ip"] != "198.51.100.77" {
		t.Fatalf("ip field = %q, want 198.51.100.77", evt.Fields["ip"])
	}

	// Verify ClientIP precedence chain.
	rXFF := httptest.NewRequest(http.MethodPost, "/", nil)
	rXFF.Header.Set("X-Forwarded-For", "203.0.113.55, 10.0.0.1")
	rXFF.Header.Set("X-Real-IP", "10.0.0.9")
	if got := fealert.ClientIP(rXFF); got != "203.0.113.55" {
		t.Fatalf("XFF ClientIP=%q, want 203.0.113.55", got)
	}
	rReal := httptest.NewRequest(http.MethodPost, "/", nil)
	rReal.Header.Set("X-Real-IP", "203.0.113.88")
	if got := fealert.ClientIP(rReal); got != "203.0.113.88" {
		t.Fatalf("X-Real-IP ClientIP=%q, want 203.0.113.88", got)
	}
	rRemote := httptest.NewRequest(http.MethodPost, "/", nil)
	rRemote.RemoteAddr = "192.0.2.99:12345"
	if got := fealert.ClientIP(rRemote); got != "192.0.2.99" {
		t.Fatalf("RemoteAddr ClientIP=%q, want 192.0.2.99", got)
	}
}

func TestCooldownDedupFrontendVsAdminAndInlineAcrossPages(t *testing.T) {
	fakeClk := clock.NewFake(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	notifier := &alert.MemoryNotifier{}

	var outcomesMu sync.Mutex
	outcomes := make(map[fealert.Outcome]int)

	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		AllowedOriginHosts: []string{"app.betx.io"},
		FrontendCooldown:   60 * time.Second,
		AdminCooldown:      300 * time.Second,
		PerIPPerMinute:     100,
		GlobalPerMinute:    100,
		Clock:              fakeClk,
		Notifier:           notifier,
		OnOutcome: func(_ fealert.Surface, o fealert.Outcome) {
			outcomesMu.Lock()
			outcomes[o]++
			outcomesMu.Unlock()
		},
	})

	// 1. Frontend inline error on page A (line 120, col 15) and page B (line 245, col 15)
	// must deduplicate via "inline|15" even with different order IDs in message!
	inlineA := fealert.Report{
		Surface: "frontend",
		Type:    "TypeError",
		Message: "Order 123456 failed to render",
		Source:  "https://app.betx.io/checkout?currency=USD",
		Page:    "https://app.betx.io/checkout?currency=USD",
		Line:    120,
		Col:     15,
	}
	inlineB := fealert.Report{
		Surface: "frontend",
		Type:    "TypeError",
		Message: "Order 987654 failed to render",
		Source:  "https://app.betx.io/promotions?tab=vip",
		Page:    "https://app.betx.io/promotions?tab=vip",
		Line:    245,
		Col:     15,
	}
	if fealert.BuildDedupKey("BetX", inlineA) != fealert.BuildDedupKey("BetX", inlineB) {
		t.Fatalf("expected identical inline dedup keys across pages")
	}

	h.ServeHTTP(httptest.NewRecorder(), mustJSONRequest(t, inlineA))
	fakeClk.Advance(30 * time.Second)
	h.ServeHTTP(httptest.NewRecorder(), mustJSONRequest(t, inlineB)) // Deduped (30s < 60s)
	fakeClk.Advance(30 * time.Second)
	h.ServeHTTP(httptest.NewRecorder(), mustJSONRequest(t, inlineB)) // Alerted (60s elapsed)

	// 2. Admin surface error uses 300s cooldown.
	adminRep := fealert.Report{
		Surface: "admin",
		Type:    "TypeError",
		Message: "Settlement grid crash on batch 550e8400-e29b-41d4-a716-446655440000",
		Source:  "https://app.betx.io/admin/bundle.js?v=1",
		Page:    "https://app.betx.io/admin/settlements",
		Line:    99,
		Col:     4,
	}
	adminRep2 := adminRep
	adminRep2.Message = "Settlement grid crash on batch 11111111-2222-3333-4444-555555555555"
	adminRep2.Source = "https://app.betx.io/admin/bundle.js?v=2&_nonce=xyz"

	h.ServeHTTP(httptest.NewRecorder(), mustJSONRequest(t, adminRep)) // Alerted
	fakeClk.Advance(299 * time.Second)
	h.ServeHTTP(httptest.NewRecorder(), mustJSONRequest(t, adminRep2)) // Deduped (299s < 300s)
	fakeClk.Advance(1 * time.Second)
	h.ServeHTTP(httptest.NewRecorder(), mustJSONRequest(t, adminRep2)) // Alerted (300s elapsed)

	h.Close()

	if len(notifier.Events()) != 4 {
		t.Fatalf("got %d delivered events, want 4", len(notifier.Events()))
	}
	stats := h.Stats()
	if stats.Alerted != 4 || stats.Deduped != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	outcomesMu.Lock()
	defer outcomesMu.Unlock()
	if outcomes[fealert.OutcomeAlerted] != 4 || outcomes[fealert.OutcomeDeduped] != 2 {
		t.Fatalf("unexpected OnOutcome counts: %+v", outcomes)
	}
}

func TestPerIPAndGlobalFloodCircuitBreakers(t *testing.T) {
	fakeClk := clock.NewFake(time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
	notifier := &alert.MemoryNotifier{}

	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		AllowedOriginHosts: []string{"app.betx.io"},
		PerIPPerMinute:     3,
		GlobalPerMinute:    10,
		Clock:              fakeClk,
		Notifier:           notifier,
	})

	sendDistinct := func(ip string, id int) {
		rep := validReport()
		rep.Message = fmt.Sprintf("Distinct error alpha-%c-%d", 'A'+(id%26), id)
		rep.Line = 10 + id
		req := mustJSONRequest(t, rep)
		req.RemoteAddr = ip + ":55555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("ip=%s id=%d: got status %d, want 204", ip, id, rec.Code)
		}
	}

	// Same IP sends 4 distinct errors -> 3 alerted, 4th rate-limited.
	for i := 1; i <= 4; i++ {
		sendDistinct("203.0.113.1", i)
	}
	if stats := h.Stats(); stats.Alerted != 3 || stats.RateLimited != 1 {
		t.Fatalf("after per-IP flood: %+v", stats)
	}

	// Remaining global quota is 7 (10 - 3). Spread across other IPs (<=3 per IP).
	for i := 5; i <= 11; i++ {
		sendDistinct(fmt.Sprintf("203.0.113.%d", i), i)
	}
	if stats := h.Stats(); stats.Alerted != 10 || stats.RateLimited != 1 {
		t.Fatalf("at global cap boundary: %+v", stats)
	}

	// 11th global alert within the same minute from a fresh IP -> rate-limited!
	sendDistinct("203.0.113.99", 12)
	if stats := h.Stats(); stats.Alerted != 10 || stats.RateLimited != 2 {
		t.Fatalf("after global flood cap: %+v", stats)
	}

	// Advance 60s -> rolling window resets, original IP can alert again.
	fakeClk.Advance(time.Minute)
	sendDistinct("203.0.113.1", 13)

	h.Close()
	if stats := h.Stats(); stats.Alerted != 11 || stats.RateLimited != 2 {
		t.Fatalf("after window reset: %+v", stats)
	}
	if len(notifier.Events()) != 11 {
		t.Fatalf("delivered events=%d, want 11", len(notifier.Events()))
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		AppName:            "BetX",
		AllowedOriginHosts: []string{"app.betx.io"},
		PerIPPerMinute:     3,
		GlobalPerMinute:    10,
		Notifier:           notifier,
	})

	const workers = 32
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := range workers {
		go func(id int) {
			defer wg.Done()
			// Half send identical error (testing dedup race), half send distinct errors (testing flood race).
			rep := validReport()
			if id%2 == 0 {
				rep.Message = "Concurrent duplicate crash"
			} else {
				rep.Message = fmt.Sprintf("Concurrent unique crash #%c", 'a'+(id%26))
				rep.Line = 100 + id
			}
			req := mustJSONRequest(t, rep)
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:40000", (id%5)+1)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Errorf("worker %d: status=%d, want 204", id, rec.Code)
			}
			_ = h.Stats()
		}(i)
	}

	wg.Wait()
	h.Close()

	stats := h.Stats()
	total := stats.Alerted + stats.Deduped + stats.RateLimited
	if total != workers {
		t.Fatalf("total outcomes=%d, want %d (stats=%+v)", total, workers, stats)
	}
	if stats.Alerted == 0 || stats.Alerted > 10 {
		t.Fatalf("alerted=%d out of expected [1,10] global cap range", stats.Alerted)
	}
	if uint64(len(notifier.Events())) != stats.Alerted {
		t.Fatalf("delivered=%d != alerted stat=%d", len(notifier.Events()), stats.Alerted)
	}
}

func TestEdgeCasesAuthFilterAndDefaults(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if got := fealert.SignRollingToken("", "BetX", "frontend", now); got != "" {
		t.Fatalf("empty secret SignRollingToken = %q, want empty", got)
	}
	if fealert.VerifyRollingToken("", "BetX", "frontend", "0123456789abcdef0123456789abcdef", now) {
		t.Fatalf("empty secret must fail VerifyRollingToken")
	}
	if fealert.VerifyRollingToken("secret", "BetX", "frontend", "short", now) {
		t.Fatalf("short token must fail VerifyRollingToken")
	}
	if fealert.VerifyOrigin(nil, nil) {
		t.Fatalf("nil request must fail VerifyOrigin")
	}
	if got := fealert.ClientIP(nil); got != "" {
		t.Fatalf("nil request ClientIP = %q, want empty", got)
	}

	rIPv6 := httptest.NewRequest(http.MethodPost, "/", nil)
	rIPv6.RemoteAddr = "[2001:db8::1]:443"
	if got := fealert.ClientIP(rIPv6); got != "2001:db8::1" {
		t.Fatalf("IPv6 ClientIP = %q, want 2001:db8::1", got)
	}

	firstParty := []string{"https://app.betx.io:443"}
	// Relative path and protocol-relative first-party path pass; schemeless third-party host is dropped.
	if drop, reason := fealert.ShouldDropNoise(fealert.Report{
		Message: "TypeError: relative path error",
		Source:  "/assets/app.js",
		Line:    12,
	}, firstParty); drop {
		t.Fatalf("relative path wrongly dropped: %q", reason)
	}
	if drop, reason := fealert.ShouldDropNoise(fealert.Report{
		Message: "TypeError: protocol-relative first-party",
		Source:  "//app.betx.io/assets/app.js",
		Line:    12,
	}, firstParty); drop {
		t.Fatalf("protocol-relative first-party wrongly dropped: %q", reason)
	}
	if drop, _ := fealert.ShouldDropNoise(fealert.Report{
		Message: "TypeError: schemeless third-party",
		Source:  "cdn.evil.com/tracker.js",
		Line:    12,
	}, firstParty); !drop {
		t.Fatalf("schemeless third-party host should be dropped")
	}

	// Default zero-config handler (NoopNotifier, default AppName, default clock) + empty body 400.
	notifier := &alert.MemoryNotifier{}
	h := fealert.NewHandler(fealert.Config{
		Notifier: notifier,
	})
	emptyReq := httptest.NewRequest(http.MethodPost, "https://app.betx.io/api/fe-js-error", strings.NewReader("   "))
	emptyReq.Header.Set("User-Agent", testBrowserUA)
	emptyReq.Header.Set("Origin", "https://app.betx.io")
	emptyReq.Host = "app.betx.io"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, emptyReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty body status = %d, want 400", rec.Code)
	}

	// Inline error with empty Type & empty Source uses defaults ("UncaughtError", "inline:10:4").
	inlineReq := mustJSONRequest(t, fealert.Report{
		Message: "ReferenceError: inlineHandler is not defined",
		Line:    10,
		Col:     4,
		Page:    "https://app.betx.io/dashboard",
	})
	inlineReq.Host = "app.betx.io"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, inlineReq)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("inline default status = %d, want 204", rec.Code)
	}
	h.Close()

	events := notifier.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].Source != "App Frontend" || events[0].Title != "UncaughtError" || events[0].Fields["at"] != "inline:10:4" {
		t.Fatalf("unexpected default event: %+v", events[0])
	}
}
