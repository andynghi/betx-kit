package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/andynghi/betx-kit/clock"
)

func TestNoopAndMemoryNotifier(t *testing.T) {
	ctx := context.Background()

	var noop NoopNotifier
	if err := noop.Send(ctx, Event{Title: "ignored"}); err != nil {
		t.Fatalf("NoopNotifier.Send error = %v, want nil", err)
	}

	mem := &MemoryNotifier{}
	fields := map[string]string{"env": "prod"}
	evt := Event{
		Source:   "BetX",
		Surface:  "backend",
		Severity: SeverityError,
		Title:    "Order Rejected",
		Message:  "insufficient liquidity",
		Fields:   fields,
	}
	if err := mem.Send(ctx, evt); err != nil {
		t.Fatalf("MemoryNotifier.Send error = %v", err)
	}

	// Mutating caller map after Send must not mutate stored event.
	fields["env"] = "mutated"

	got := mem.Events()
	if len(got) != 1 {
		t.Fatalf("len(Events) = %d, want 1", len(got))
	}
	if got[0].Fields["env"] != "prod" {
		t.Fatalf("stored field = %q, want %q", got[0].Fields["env"], "prod")
	}

	// Mutating returned slice map must not affect internal storage.
	got[0].Fields["env"] = "mutated-again"
	if mem.Events()[0].Fields["env"] != "prod" {
		t.Fatal("Events() did not return a deep copy")
	}

	mem.FailNext = true
	if err := mem.Send(ctx, evt); !errors.Is(err, ErrSimulatedFailure) {
		t.Fatalf("Send with FailNext error = %v, want ErrSimulatedFailure", err)
	}
	if len(mem.Events()) != 1 {
		t.Fatalf("failed Send must not record event, got %d", len(mem.Events()))
	}
	if err := mem.Send(ctx, evt); err != nil {
		t.Fatalf("subsequent Send after FailNext error = %v, want nil", err)
	}
	if len(mem.Events()) != 2 {
		t.Fatalf("len(Events) = %d, want 2", len(mem.Events()))
	}

	mem.Reset()
	if len(mem.Events()) != 0 {
		t.Fatalf("len(Events) after Reset = %d, want 0", len(mem.Events()))
	}
}

func TestScrubText(t *testing.T) {
	t.Run("control characters and whitespace", func(t *testing.T) {
		got := ScrubText("line1\r\nline2\tline3\x00\x1fend", 0)
		want := "line1 line2 line3 end"
		if got != want {
			t.Fatalf("ScrubText() = %q, want %q", got, want)
		}
	})

	t.Run("sensitive query key values", func(t *testing.T) {
		raw := "login failed: ?password=Hunter2&api_key=sk_live_abc&access_token=tok123&refresh_token=ref456&otp=998877&nric=S1234567A&safe=ok"
		got := ScrubText(raw, 0)
		for _, leaked := range []string{"Hunter2", "sk_live_abc", "tok123", "ref456", "998877", "S1234567A"} {
			if strings.Contains(got, leaked) {
				t.Errorf("ScrubText leaked secret %q in %q", leaked, got)
			}
		}
		if !strings.Contains(got, "safe=ok") {
			t.Errorf("ScrubText stripped non-sensitive param: %q", got)
		}
		if !strings.Contains(got, "password=[REDACTED]") || !strings.Contains(got, "api_key=[REDACTED]") {
			t.Errorf("ScrubText missing [REDACTED] markers: %q", got)
		}
	})

	t.Run("JWT hex token email and Singapore IDs", func(t *testing.T) {
		jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
		hex32 := "0123456789abcdef0123456789abcdef"
		hex64 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		raw := fmt.Sprintf("auth=%s bearer %s hash %s sha %s user alice.smith+vip@betx.io id S1234567A fin G7654321Z short deadbeef",
			"secretval", jwt, hex32, hex64)

		got := ScrubText(raw, 0)
		for _, leaked := range []string{"secretval", jwt, hex32, hex64, "alice.smith+vip@betx.io", "S1234567A", "G7654321Z"} {
			if strings.Contains(got, leaked) {
				t.Errorf("ScrubText leaked %q in %q", leaked, got)
			}
		}
		for _, wantMarker := range []string{"auth=[REDACTED]", "[REDACTED_JWT]", "[REDACTED_TOKEN]", "[REDACTED_EMAIL]", "[REDACTED_ID]", "deadbeef"} {
			if !strings.Contains(got, wantMarker) {
				t.Errorf("ScrubText missing %q in %q", wantMarker, got)
			}
		}
	})

	t.Run("rune-safe truncation", func(t *testing.T) {
		got := ScrubText("xin chào thế giới", 8)
		if !utf8.ValidString(got) {
			t.Fatalf("truncated string is invalid UTF-8: %q", got)
		}
		if utf8.RuneCountInString(got) != 8 {
			t.Fatalf("rune count = %d, want 8 (%q)", utf8.RuneCountInString(got), got)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		if got := ScrubText(" \t\r\n ", 10); got != "" {
			t.Fatalf("ScrubText whitespace = %q, want empty", got)
		}
	})
}

func TestScrubURL(t *testing.T) {
	t.Run("strips fragment userinfo redacts sensitive and sorts query deterministically", func(t *testing.T) {
		raw := "https://admin:superpass@app.betx.io/orders/alice@betx.io?z=last&TOKEN=mySecret&a=first&Email=bob@betx.io&redirect_to=https%3A%2F%2Fapp.betx.io%2Fcb%3Fcode%3D999999%26b%3D2%26a%3D1%23frag-secret#access_token=topsecret"
		got := ScrubURL(raw, 0)

		for _, leaked := range []string{"admin:superpass", "superpass", "mySecret", "alice@betx.io", "bob@betx.io", "999999", "frag-secret", "topsecret", "#"} {
			if strings.Contains(got, leaked) {
				t.Errorf("ScrubURL leaked %q in %q", leaked, got)
			}
		}

		// Verify deterministic alphabetical parameter ordering: Email, TOKEN, a, redirect_to, z.
		idxEmail := strings.Index(got, "Email=[REDACTED]")
		idxToken := strings.Index(got, "TOKEN=[REDACTED]")
		idxA := strings.Index(got, "a=first")
		idxRedirect := strings.Index(got, "redirect_to=")
		idxZ := strings.Index(got, "z=last")
		if idxEmail < 0 || idxToken < 0 || idxA < 0 || idxRedirect < 0 || idxZ < 0 {
			t.Fatalf("missing expected query params in %q", got)
		}
		if idxEmail >= idxToken || idxToken >= idxA || idxA >= idxRedirect || idxRedirect >= idxZ {
			t.Fatalf("query parameters not sorted deterministically in %q", got)
		}
		if !strings.Contains(got, "/orders/[REDACTED_EMAIL]") {
			t.Errorf("path email was not scrubbed in %q", got)
		}
	})

	t.Run("invalid URL falls back to ScrubText", func(t *testing.T) {
		got := ScrubURL("://bad url email=user@example.com S1234567A", 0)
		if strings.Contains(got, "user@example.com") || strings.Contains(got, "S1234567A") {
			t.Fatalf("fallback ScrubText leaked PII: %q", got)
		}
	})

	t.Run("truncates to maxLen", func(t *testing.T) {
		got := ScrubURL("https://example.com/very/long/path?a=1&b=2", 20)
		if utf8.RuneCountInString(got) != 20 {
			t.Fatalf("rune count = %d, want 20 (%q)", utf8.RuneCountInString(got), got)
		}
	})
}

func TestNormalizeMessage(t *testing.T) {
	msg1 := "order 550e8400-e29b-41d4-a716-446655440000 failed with HTTP 502 on shard 987654"
	msg2 := "order 12345678-1234-1234-1234-1234567890ab failed with HTTP 502 on shard 10001"
	msg3 := "order 12345678-1234-1234-1234-1234567890ab failed with HTTP 503 on shard 10001"

	n1 := NormalizeMessage(msg1)
	n2 := NormalizeMessage(msg2)
	n3 := NormalizeMessage(msg3)

	if n1 != n2 {
		t.Fatalf("NormalizeMessage mismatch:\n  n1 = %q\n  n2 = %q", n1, n2)
	}
	if n1 == n3 {
		t.Fatalf("NormalizeMessage should preserve 3-digit HTTP status codes: %q", n1)
	}
	if !strings.Contains(n1, "<uuid>") || !strings.Contains(n1, "#") || !strings.Contains(n1, "502") {
		t.Fatalf("unexpected normalized output: %q", n1)
	}
}

func TestFingerprintIncident(t *testing.T) {
	sampleA := strings.Join([]string{
		"time: 2026-12-02T10:00:00Z",
		"state: degraded",
		"updated_at: 2026-12-02T10:00:01Z",
		"current_time: 1700000001",
		"now: 1700000001",
		"checked_at: 2026-12-02T10:00:02Z",
		"feed_updated_at: 2026-12-02T09:59:00Z",
		"delay_ms: 420",
		"remain_sec: 15",
		"elapsed_ms: 812",
		"service: matching-engine",
		"error: timeout waiting for lock 550e8400-e29b-41d4-a716-446655440000 on port 8080",
	}, "\n")

	sampleB := strings.Join([]string{
		"Time: 2026-12-02T10:05:30Z",
		"STATE: failing",
		"Updated_At: 2026-12-02T10:05:31Z",
		"current_time: 1700000999",
		"now: 1700000999",
		"checked_at: 2026-12-02T10:05:32Z",
		"feed_updated_at: 2026-12-02T10:04:00Z",
		"delay_ms: 9999",
		"remain_sec: 3",
		"elapsed: 25s",
		"service: matching-engine",
		"error: timeout waiting for lock 99999999-aaaa-bbbb-cccc-111111111111 on port 9090",
	}, "\r\n")

	fpA := FingerprintIncident(sampleA)
	fpB := FingerprintIncident(sampleB)

	if len(fpA) != 16 {
		t.Fatalf("len(fpA) = %d, want 16 (%q)", len(fpA), fpA)
	}
	if fpA != fpB {
		t.Fatalf("volatile fields changed fingerprint: fpA=%q fpB=%q", fpA, fpB)
	}

	fpDifferent := FingerprintIncident("service: settlement-worker\nerror: deadlock detected")
	if fpDifferent == fpA {
		t.Fatalf("distinct incidents collided: %q", fpDifferent)
	}

	volatileOnly := "time: 12:00\nstate: down\nnow: 123\ndelay_sec: 5\nremain_ms: 100\nelapsed: 2s\ndb_updated_at: 2026-01-01"
	if got := FingerprintIncident(volatileOnly); got != "all" {
		t.Fatalf("volatile-only fingerprint = %q, want %q", got, "all")
	}
	if got := FingerprintIncident("   \n\t  "); got != "all" {
		t.Fatalf("blank fingerprint = %q, want %q", got, "all")
	}
}

func TestCooldownGuardSendThenMark(t *testing.T) {
	ctx := context.Background()
	fakeClock := clock.NewFake(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	guard := NewCooldownGuard(CooldownConfig{
		DefaultCooldown: 5 * time.Minute,
		SurfaceCooldowns: map[string]time.Duration{
			"frontend": 60 * time.Second,
			"admin":    30 * time.Second,
		},
		Clock:      fakeClock,
		MaxEntries: 10,
	})

	mem := &MemoryNotifier{FailNext: true}
	evt := Event{
		Source:   "BetX Frontend Production",
		Surface:  "frontend",
		Severity: SeverityError,
		Title:    "TypeError",
		Message:  "Cannot read properties of undefined on order 12345",
	}

	// 1. First attempt fails -> MUST NOT mark cooldown.
	sent, err := guard.SendWithCooldown(ctx, mem, evt)
	if sent || !errors.Is(err, ErrSimulatedFailure) {
		t.Fatalf("first send = (%v, %v), want (false, ErrSimulatedFailure)", sent, err)
	}

	// 2. Immediate retry succeeds -> MUST mark cooldown.
	sent, err = guard.SendWithCooldown(ctx, mem, evt)
	if !sent || err != nil {
		t.Fatalf("retry send = (%v, %v), want (true, nil)", sent, err)
	}

	// 3. Duplicate within 60s frontend cooldown (even with different 4+ digit order ID) -> suppressed.
	evtVariant := evt
	evtVariant.Message = "Cannot read properties of undefined on order 98765"
	fakeClock.Advance(59 * time.Second)
	sent, err = guard.SendWithCooldown(ctx, mem, evtVariant)
	if sent || err != nil {
		t.Fatalf("duplicate within cooldown = (%v, %v), want (false, nil)", sent, err)
	}

	// 4. Advance past 60s frontend cooldown -> allowed again.
	fakeClock.Advance(1 * time.Second)
	sent, err = guard.SendWithCooldown(ctx, mem, evtVariant)
	if !sent || err != nil {
		t.Fatalf("post-cooldown send = (%v, %v), want (true, nil)", sent, err)
	}

	// 5. Same fingerprint on admin surface uses 30s surface cooldown independently.
	adminEvt := evt
	adminEvt.Surface = "admin"
	sent, err = guard.SendWithCooldown(ctx, mem, adminEvt)
	if !sent || err != nil {
		t.Fatalf("admin send = (%v, %v), want (true, nil)", sent, err)
	}
	fakeClock.Advance(30 * time.Second)
	sent, err = guard.SendWithCooldown(ctx, mem, adminEvt)
	if !sent || err != nil {
		t.Fatalf("admin post-30s send = (%v, %v), want (true, nil)", sent, err)
	}

	if len(mem.Events()) != 4 {
		t.Fatalf("delivered events = %d, want 4", len(mem.Events()))
	}
}

func TestCooldownGuardAllowDoesNotMarkAndPrunesMaxEntries(t *testing.T) {
	fakeClock := clock.NewFake(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	guard := NewCooldownGuard(CooldownConfig{
		DefaultCooldown: 10 * time.Second,
		Clock:           fakeClock,
		MaxEntries:      3,
	})

	if !guard.Allow("k1", "backend") {
		t.Fatal("first Allow should be true")
	}
	if !guard.Allow("k1", "backend") {
		t.Fatal("second Allow without Mark should still be true")
	}

	guard.Mark("k1", "backend")
	if guard.Allow("k1", "backend") {
		t.Fatal("Allow after Mark should be false")
	}

	// Fill beyond MaxEntries=3 to trigger oldest-entry pruning.
	fakeClock.Advance(1 * time.Second)
	guard.Mark("k2", "backend")
	fakeClock.Advance(1 * time.Second)
	guard.Mark("k3", "backend")
	fakeClock.Advance(1 * time.Second)
	guard.Mark("k4", "backend")

	if len(guard.entries) > 3 {
		t.Fatalf("entries len = %d, want <= 3", len(guard.entries))
	}
	// k1 was oldest and should have been evicted.
	if !guard.Allow("k1", "backend") {
		t.Fatal("oldest key k1 should have been evicted when exceeding MaxEntries")
	}
	if guard.Allow("k4", "backend") {
		t.Fatal("newest key k4 should still be in cooldown")
	}
}

func TestCooldownGuardZeroCooldownAndNilNotifier(t *testing.T) {
	guard := NewCooldownGuard(CooldownConfig{DefaultCooldown: 0})
	mem := &MemoryNotifier{}
	evt := Event{Title: "ping", Fingerprint: "fp1"}

	if sent, err := guard.SendWithCooldown(context.Background(), nil, evt); sent || err != nil {
		t.Fatalf("nil notifier = (%v, %v), want (false, nil)", sent, err)
	}

	for range 3 {
		sent, err := guard.SendWithCooldown(context.Background(), mem, evt)
		if !sent || err != nil {
			t.Fatalf("zero cooldown send = (%v, %v), want (true, nil)", sent, err)
		}
	}
	if len(mem.Events()) != 3 {
		t.Fatalf("events = %d, want 3", len(mem.Events()))
	}
}

func TestTelegramNotifierSendAndDryRun(t *testing.T) {
	ctx := context.Background()

	t.Run("dry-run when disabled makes zero network calls", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

		notifier := NewTelegramNotifier(TelegramConfig{
			BotToken:   "12345:SECRET_TOKEN",
			ChatID:     "-100999",
			Enabled:    false,
			APIBaseURL: srv.URL,
			Logger:     logger,
		})
		if err := notifier.Send(ctx, Event{
			Source:   "BetX Staging",
			Surface:  "backend",
			Severity: SeverityWarn,
			Title:    "Cache Miss Spike",
		}); err != nil {
			t.Fatalf("dry-run Send error = %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("dry-run made %d HTTP calls, want 0", calls.Load())
		}
		logOut := logBuf.String()
		if !strings.Contains(logOut, "alert dry-run (telegram disabled)") {
			t.Fatalf("missing dry-run log message: %s", logOut)
		}
		if strings.Contains(logOut, "SECRET_TOKEN") {
			t.Fatalf("dry-run log leaked BotToken: %s", logOut)
		}
	})

	t.Run("enabled sends formatted HTML payload", func(t *testing.T) {
		var gotPath string
		var gotContentType string
		var gotBody telegramSendMessageRequest

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotContentType = r.Header.Get("Content-Type")
			if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
				t.Errorf("decode request body: %v", err)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		notifier := NewTelegramNotifier(TelegramConfig{
			BotToken:   "999:TOP_SECRET",
			ChatID:     "-100123456",
			ThreadID:   42,
			Enabled:    true,
			APIBaseURL: srv.URL,
			Timeout:    2 * time.Second,
		})

		evt := Event{
			Source:     "BetX Watchdog",
			Surface:    "watchdog",
			Severity:   SeverityCritical,
			Title:      "Feed <Down> & Stale",
			Message:    "if a < b && c > d { panic(\"boom\") }",
			Fields:     map[string]string{"zeta": "2", "alpha": "<1>"},
			OccurredAt: time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC),
		}
		if err := notifier.Send(ctx, evt); err != nil {
			t.Fatalf("Send error = %v", err)
		}

		if gotPath != "/bot999:TOP_SECRET/sendMessage" {
			t.Fatalf("path = %q, want /bot999:TOP_SECRET/sendMessage", gotPath)
		}
		if gotContentType != "application/json" {
			t.Fatalf("Content-Type = %q, want application/json", gotContentType)
		}
		if gotBody.ChatID != "-100123456" || gotBody.MessageThreadID != 42 || gotBody.ParseMode != "HTML" || !gotBody.DisableWebPagePreview {
			t.Fatalf("unexpected telegram payload: %+v", gotBody)
		}
		if !strings.Contains(gotBody.Text, "🚨 <b>[CRITICAL] Feed &lt;Down&gt; &amp; Stale</b>") {
			t.Fatalf("title not escaped properly: %s", gotBody.Text)
		}
		if strings.Index(gotBody.Text, "<b>alpha:</b> &lt;1&gt;") > strings.Index(gotBody.Text, "<b>zeta:</b> 2") {
			t.Fatalf("fields not sorted deterministically: %s", gotBody.Text)
		}
		if !strings.Contains(gotBody.Text, "<code>if a &lt; b &amp;&amp; c &gt; d { panic(&#34;boom&#34;) }</code>") {
			t.Fatalf("message not escaped in <code> block: %s", gotBody.Text)
		}
	})

	t.Run("non-2xx returns error and transport error never leaks BotToken", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Too Many Requests"}`))
		}))
		defer srv.Close()

		notifier := NewTelegramNotifier(TelegramConfig{
			BotToken:   "secret-bot-token-xyz",
			ChatID:     "-1001",
			Enabled:    true,
			APIBaseURL: srv.URL,
		})
		err := notifier.Send(ctx, Event{Title: "Rate Limited"})
		if err == nil || !strings.Contains(err.Error(), "429") {
			t.Fatalf("err = %v, want status 429 error", err)
		}
		if strings.Contains(err.Error(), "secret-bot-token-xyz") {
			t.Fatalf("error leaked BotToken: %v", err)
		}

		// Close server to force a connection error and verify BotToken is not leaked.
		srv.Close()
		err = notifier.Send(ctx, Event{Title: "Connection Refused"})
		if err == nil {
			t.Fatal("expected transport error against closed server")
		}
		if strings.Contains(err.Error(), "secret-bot-token-xyz") {
			t.Fatalf("transport error leaked BotToken: %v", err)
		}
	})
}

func TestFormatTelegramHTMLLengthGuard(t *testing.T) {
	evt := Event{
		Source:   "BetX",
		Surface:  "backend",
		Severity: SeverityInfo,
		Title:    "Long Dump",
		Message:  strings.Repeat("a<b&c>d", 1000),
	}
	out := FormatTelegramHTML(evt)
	if utf8.RuneCountInString(out) > maxTelegramTextRunes {
		t.Fatalf("FormatTelegramHTML rune count = %d, exceeds %d", utf8.RuneCountInString(out), maxTelegramTextRunes)
	}
	if !strings.HasSuffix(out, "</code>") {
		t.Fatalf("truncated HTML missing closing </code> tag: %q", out[len(out)-30:])
	}
}

func TestLogAPINotifier(t *testing.T) {
	ctx := context.Background()

	t.Run("dry-run when disabled", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var logBuf bytes.Buffer
		notifier := NewLogAPINotifier(LogAPIConfig{
			URL:     srv.URL,
			APIKey:  "super-secret-api-key",
			Enabled: false,
			Logger:  slog.New(slog.NewJSONHandler(&logBuf, nil)),
		})
		if err := notifier.Send(ctx, Event{Title: "DryRun"}); err != nil {
			t.Fatalf("dry-run Send error = %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("dry-run made %d calls, want 0", calls.Load())
		}
		if strings.Contains(logBuf.String(), "super-secret-api-key") {
			t.Fatalf("dry-run log leaked APIKey: %s", logBuf.String())
		}
	})

	t.Run("enabled posts bearer auth and JSON event", func(t *testing.T) {
		var gotAuth string
		var gotEvent Event
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			if err := json.NewDecoder(r.Body).Decode(&gotEvent); err != nil {
				t.Errorf("decode event: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		notifier := NewLogAPINotifier(LogAPIConfig{
			URL:     srv.URL,
			APIKey:  "log-api-key-123",
			Enabled: true,
		})
		if err := notifier.Send(ctx, Event{
			Source:   "BetX Frontend",
			Surface:  "frontend",
			Severity: SeverityError,
			Title:    "Unhandled Rejection",
			Message:  "chunk load failed 12345",
		}); err != nil {
			t.Fatalf("Send error = %v", err)
		}
		if gotAuth != "Bearer log-api-key-123" {
			t.Fatalf("Authorization = %q, want Bearer log-api-key-123", gotAuth)
		}
		if gotEvent.Title != "Unhandled Rejection" || len(gotEvent.Fingerprint) != 16 {
			t.Fatalf("unexpected decoded event: %+v", gotEvent)
		}
	})

	t.Run("non-2xx returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal error"))
		}))
		defer srv.Close()

		notifier := NewLogAPINotifier(LogAPIConfig{
			URL:     srv.URL,
			Enabled: true,
		})
		err := notifier.Send(ctx, Event{Title: "Boom"})
		if err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("err = %v, want status 500 error", err)
		}
	})
}

type blockingNotifier struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	count   atomic.Int32
}

func (b *blockingNotifier) Send(_ context.Context, _ Event) error {
	b.once.Do(func() { close(b.started) })
	<-b.release
	b.count.Add(1)
	return nil
}

func TestAsyncDispatcherDrainBackpressureAndRace(t *testing.T) {
	t.Run("drains queued events with cooldown guard", func(t *testing.T) {
		mem := &MemoryNotifier{}
		fakeClock := clock.NewFake(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
		guard := NewCooldownGuard(CooldownConfig{
			DefaultCooldown: time.Minute,
			Clock:           fakeClock,
		})

		d := NewAsyncDispatcher(mem, guard, 16, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
		// Enqueue 5 duplicate events + 3 distinct events.
		for range 5 {
			if !d.Enqueue(Event{Surface: "frontend", Title: "Dup", Message: "same error 12345"}) {
				t.Fatal("Enqueue returned false unexpectedly")
			}
		}
		for i := range 3 {
			if !d.Enqueue(Event{Surface: "frontend", Title: fmt.Sprintf("Unique-%d", i), Fingerprint: fmt.Sprintf("fp-%d", i)}) {
				t.Fatal("Enqueue returned false unexpectedly")
			}
		}

		d.Close()
		// Close must be idempotent.
		d.Close()

		if d.Enqueue(Event{Title: "after-close"}) {
			t.Fatal("Enqueue after Close must return false")
		}

		if got := len(mem.Events()); got != 4 {
			t.Fatalf("delivered events = %d, want 4 (1 deduped + 3 unique)", got)
		}
	})

	t.Run("non-blocking drop when buffer is full", func(t *testing.T) {
		bn := &blockingNotifier{
			started: make(chan struct{}),
			release: make(chan struct{}),
		}
		d := NewAsyncDispatcher(bn, nil, 1, nil)

		if !d.Enqueue(Event{Title: "in-flight"}) {
			t.Fatal("first Enqueue should succeed")
		}
		<-bn.started

		if !d.Enqueue(Event{Title: "buffered"}) {
			t.Fatal("second Enqueue into bufSize=1 should succeed")
		}
		if d.Enqueue(Event{Title: "overflow"}) {
			t.Fatal("third Enqueue while worker blocked and buffer full must return false")
		}

		close(bn.release)
		d.Close()

		if bn.count.Load() != 2 {
			t.Fatalf("processed count = %d, want 2", bn.count.Load())
		}
	})

	t.Run("concurrent Enqueue and Close is race-free", func(t *testing.T) {
		mem := &MemoryNotifier{}
		d := NewAsyncDispatcher(mem, nil, 32, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))

		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := range 50 {
					d.Enqueue(Event{
						Source:  "race-test",
						Surface: "backend",
						Title:   fmt.Sprintf("worker-%d-%d", id, j),
						Fields:  map[string]string{"i": fmt.Sprint(id)},
					})
				}
			}(i)
		}

		var closeWG sync.WaitGroup
		for range 3 {
			closeWG.Add(1)
			go func() {
				defer closeWG.Done()
				time.Sleep(time.Millisecond)
				d.Close()
			}()
		}

		wg.Wait()
		closeWG.Wait()
	})

	t.Run("worker survives notifier error and drains remaining events", func(t *testing.T) {
		mem := &MemoryNotifier{FailNext: true}
		var logBuf bytes.Buffer
		d := NewAsyncDispatcher(mem, nil, 8, slog.New(slog.NewJSONHandler(&logBuf, nil)))

		d.Enqueue(Event{Title: "fails-first"})
		d.Enqueue(Event{Title: "succeeds-second"})
		d.Close()

		events := mem.Events()
		if len(events) != 1 || events[0].Title != "succeeds-second" {
			t.Fatalf("events = %+v, want only succeeds-second", events)
		}
		if !strings.Contains(logBuf.String(), "alert dispatch failed") {
			t.Fatalf("expected warning log for failed dispatch, got: %s", logBuf.String())
		}
	})
}

func BenchmarkScrubText(b *testing.B) {
	raw := "Error at https://app.betx.io/login?password=Secret123&token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig1234567890&user=alice@betx.io id=S1234567A hash=0123456789abcdef0123456789abcdef\r\nstack trace line"
	b.ReportAllocs()
	for b.Loop() {
		_ = ScrubText(raw, 512)
	}
}

func BenchmarkFingerprintIncident(b *testing.B) {
	raw := strings.Join([]string{
		"time: 2026-12-02T10:00:00Z",
		"state: degraded",
		"feed_updated_at: 2026-12-02T09:59:00Z",
		"delay_ms: 420",
		"remain_sec: 15",
		"elapsed_ms: 812",
		"service: matching-engine",
		"error: timeout waiting for lock 550e8400-e29b-41d4-a716-446655440000 on port 8080",
	}, "\n")
	b.ReportAllocs()
	for b.Loop() {
		_ = FingerprintIncident(raw)
	}
}
