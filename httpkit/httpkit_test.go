package httpkit_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/andynghi/betx-kit/apperr"
	"github.com/andynghi/betx-kit/httpkit"
	"github.com/andynghi/betx-kit/observe"
)

type hijackableRecorder struct {
	*httptest.ResponseRecorder
	hijacked bool
	flushed  bool
}

func (h *hijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return nil, nil, nil
}

func (h *hijackableRecorder) Flush() {
	h.flushed = true
	h.ResponseRecorder.Flush()
}

func TestDecodeJSON(t *testing.T) {
	t.Parallel()

	type payload struct {
		Market string `json:"market"`
		Stake  int64  `json:"stake"`
	}

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/bets", strings.NewReader(`{"market":"BTC","stake":100}`))
		got, err := httpkit.DecodeJSON[payload](req, 1024)
		if err != nil {
			t.Fatalf("DecodeJSON error: %v", err)
		}
		if got.Market != "BTC" || got.Stake != 100 {
			t.Fatalf("DecodeJSON = %+v, want {BTC 100}", got)
		}
	})

	t.Run("unknown field rejected", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/bets", strings.NewReader(`{"market":"BTC","extra":1}`))
		_, err := httpkit.DecodeJSON[payload](req, 1024)
		if !apperr.IsCode(err, apperr.CodeInvalidArgument) {
			t.Fatalf("expected CodeInvalidArgument, got %v", err)
		}
	})

	t.Run("trailing token rejected", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/bets", strings.NewReader(`{"market":"BTC"}{"market":"ETH"}`))
		_, err := httpkit.DecodeJSON[payload](req, 1024)
		if !apperr.IsCode(err, apperr.CodeInvalidArgument) {
			t.Fatalf("expected CodeInvalidArgument, got %v", err)
		}
	})

	t.Run("exceeds maxBytes", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/bets", strings.NewReader(`{"market":"BTC-USD-PERP","stake":1000}`))
		_, err := httpkit.DecodeJSON[payload](req, 10)
		if !apperr.IsCode(err, apperr.CodeInvalidArgument) {
			t.Fatalf("expected CodeInvalidArgument, got %v", err)
		}
	})

	t.Run("empty body", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/bets", strings.NewReader(""))
		_, err := httpkit.DecodeJSON[payload](req, 1024)
		if !apperr.IsCode(err, apperr.CodeInvalidArgument) {
			t.Fatalf("expected CodeInvalidArgument, got %v", err)
		}
	})
}

func TestWriteJSONAndWriteError(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	httpkit.WriteJSON(rec, http.StatusCreated, map[string]string{"id": "bet-1"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/bets/42", nil)
	req = req.WithContext(observe.WithRequestID(req.Context(), "req-42"))
	errRec := httptest.NewRecorder()
	httpkit.WriteError(errRec, req, apperr.NotFound("bet not found"))

	if errRec.Code != http.StatusNotFound {
		t.Fatalf("WriteError status = %d, want 404", errRec.Code)
	}
	if ct := errRec.Header().Get("Content-Type"); ct != apperr.ProblemContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, apperr.ProblemContentType)
	}
	var prob apperr.Problem
	if err := json.Unmarshal(errRec.Body.Bytes(), &prob); err != nil {
		t.Fatalf("unmarshal problem: %v", err)
	}
	if prob.Code != apperr.CodeNotFound || prob.Instance != "/v1/bets/42" || prob.RequestID != "req-42" {
		t.Fatalf("unexpected problem: %+v", prob)
	}
}

func TestMiddlewareChainAndRequestIDRecoverAccessLogSecurity(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger := observe.NewLogger(observe.LogConfig{
		Level:  slog.LevelInfo,
		Format: "json",
		Output: &logBuf,
	})

	reg := prometheus.NewRegistry()
	metrics := observe.NewHTTPMetrics(reg, "httpkit_test")

	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic("boom")
		}
		if r.URL.Path == "/body" {
			_, err := io.ReadAll(r.Body)
			if err != nil {
				httpkit.WriteError(w, r, apperr.InvalidArgument("body too large"))
				return
			}
		}
		httpkit.WriteJSON(w, http.StatusOK, map[string]string{
			"request_id": observe.RequestIDFromContext(r.Context()),
		})
	})

	h := httpkit.Chain(
		baseHandler,
		httpkit.RequestID(),
		httpkit.SecurityHeaders(),
		httpkit.CORS(httpkit.CORSConfig{
			AllowedOrigins:   []string{"https://app.betx.io"},
			AllowCredentials: true,
			MaxAge:           600,
		}),
		httpkit.Metrics(metrics),
		httpkit.AccessLog(logger),
		httpkit.Recover(logger),
		httpkit.MaxBodyBytes(16),
	)

	t.Run("normal request generates request id and security headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ok", nil)
		req.Header.Set("Origin", "https://app.betx.io")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if rec.Header().Get(httpkit.RequestIDHeader) == "" {
			t.Fatalf("expected generated X-Request-ID header")
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("X-Frame-Options") != "DENY" ||
			rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("missing security headers: %v", rec.Header())
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.betx.io" {
			t.Fatalf("missing CORS origin header: %v", rec.Header())
		}
		if rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
			t.Fatalf("missing CORS credentials header")
		}
	})

	t.Run("preflight CORS returns 204", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "/ok", nil)
		req.Header.Set("Origin", "https://app.betx.io")
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("preflight status = %d, want 204", rec.Code)
		}
		if rec.Header().Get("Access-Control-Max-Age") != "600" {
			t.Fatalf("Access-Control-Max-Age = %q, want 600", rec.Header().Get("Access-Control-Max-Age"))
		}
	})

	t.Run("panic recovered as RFC 9457 500", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/panic", nil)
		req.Header.Set(httpkit.RequestIDHeader, "req-panic-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("panic status = %d, want 500", rec.Code)
		}
		if rec.Header().Get("Content-Type") != apperr.ProblemContentType {
			t.Fatalf("Content-Type = %q, want %q", rec.Header().Get("Content-Type"), apperr.ProblemContentType)
		}
		var prob apperr.Problem
		if err := json.Unmarshal(rec.Body.Bytes(), &prob); err != nil {
			t.Fatalf("unmarshal problem: %v", err)
		}
		if prob.RequestID != "req-panic-1" || prob.Code != apperr.CodeInternal {
			t.Fatalf("unexpected panic problem: %+v", prob)
		}
	})

	t.Run("max body bytes enforced", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/body", strings.NewReader(strings.Repeat("a", 64)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("max body status = %d, want 400", rec.Code)
		}
	})
}

func TestAccessLogPreservesHijackerAndFlusher(t *testing.T) {
	t.Parallel()

	logger := observe.NewLogger(observe.LogConfig{Output: io.Discard})
	h := httpkit.AccessLog(logger)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Errorf("ResponseWriter does not implement http.Flusher")
			return
		}
		flusher.Flush()

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Errorf("ResponseWriter does not implement http.Hijacker")
			return
		}
		if _, _, err := hijacker.Hijack(); err != nil {
			t.Errorf("Hijack error: %v", err)
		}
	}))

	rec := &hijackableRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ws", nil))

	if !rec.flushed || !rec.hijacked {
		t.Fatalf("expected flushed=true and hijacked=true, got flushed=%v hijacked=%v", rec.flushed, rec.hijacked)
	}
}

func TestRunServerGracefulShutdown(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	logger := observe.NewLogger(observe.LogConfig{Output: io.Discard})

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpkit.RunServer(
			ctx,
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				httpkit.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			}),
			httpkit.ServerConfig{
				Addr:            "127.0.0.1:0",
				ShutdownTimeout: 2 * time.Second,
			},
			logger,
		)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunServer returned error on graceful shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RunServer graceful shutdown")
	}
}

func TestRunServerInvalidAddr(t *testing.T) {
	t.Parallel()

	err := httpkit.RunServer(
		context.Background(),
		http.NewServeMux(),
		httpkit.ServerConfig{Addr: "127.0.0.1:999999"},
		observe.NewLogger(observe.LogConfig{Output: io.Discard}),
	)
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("expected bind error for invalid addr, got %v", err)
	}
}
