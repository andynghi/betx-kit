package observe_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"

	"github.com/andynghi/betx-kit/observe"
)

func TestContextHelpers(t *testing.T) {
	t.Parallel()

	emptyCtx := context.Background()
	if got := observe.RequestIDFromContext(emptyCtx); got != "" {
		t.Fatalf("RequestIDFromContext(empty) = %q, want empty", got)
	}
	if got := observe.ActorIDFromContext(emptyCtx); got != "" {
		t.Fatalf("ActorIDFromContext(empty) = %q, want empty", got)
	}
	if got := observe.TraceIDFromContext(emptyCtx); got != "" {
		t.Fatalf("TraceIDFromContext(empty) = %q, want empty", got)
	}

	ctx := observe.WithRequestID(emptyCtx, "req-123")
	ctx = observe.WithActorID(ctx, "user-456")

	if got := observe.RequestIDFromContext(ctx); got != "req-123" {
		t.Fatalf("RequestIDFromContext = %q, want %q", got, "req-123")
	}
	if got := observe.ActorIDFromContext(ctx); got != "user-456" {
		t.Fatalf("ActorIDFromContext = %q, want %q", got, "user-456")
	}
	if got := observe.TraceIDFromContext(ctx); got != "" {
		t.Fatalf("TraceIDFromContext(no span) = %q, want empty", got)
	}
}

func TestNewLoggerAndContextInjection(t *testing.T) {
	ctx := context.Background()
	shutdown, err := observe.InitTracer(ctx, observe.TracerConfig{
		ServiceName:    "betx-test",
		ServiceVersion: "1.0.0",
		SampleRatio:    1.0,
	})
	if err != nil {
		t.Fatalf("InitTracer error: %v", err)
	}
	defer func() {
		if err := shutdown(ctx); err != nil {
			t.Errorf("shutdown tracer: %v", err)
		}
	}()

	var buf bytes.Buffer
	logger := observe.NewLogger(observe.LogConfig{
		Level:   slog.LevelDebug,
		Format:  "json",
		Service: "matching-engine",
		Output:  &buf,
	})

	spanCtx, span := otel.Tracer("test").Start(ctx, "place-bet")
	defer span.End()

	spanCtx = observe.WithRequestID(spanCtx, "req-abc")
	spanCtx = observe.WithActorID(spanCtx, "actor-xyz")

	if got := observe.TraceIDFromContext(spanCtx); got != span.SpanContext().TraceID().String() {
		t.Fatalf("TraceIDFromContext = %q, want %q", got, span.SpanContext().TraceID().String())
	}

	logger.WithGroup("order").With(slog.String("market", "BTC-USD")).InfoContext(spanCtx, "bet placed")

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v\nraw: %s", err, buf.String())
	}

	if entry["service"] != "matching-engine" {
		t.Errorf("service = %v, want matching-engine", entry["service"])
	}
	if entry["msg"] != "bet placed" {
		t.Errorf("msg = %v, want bet placed", entry["msg"])
	}
	orderGroup, ok := entry["order"].(map[string]any)
	if !ok {
		t.Fatalf("expected order group in %v", entry)
	}
	if orderGroup["request_id"] != "req-abc" {
		t.Errorf("request_id = %v, want req-abc", orderGroup["request_id"])
	}
	if orderGroup["actor_id"] != "actor-xyz" {
		t.Errorf("actor_id = %v, want actor-xyz", orderGroup["actor_id"])
	}
	if orderGroup["trace_id"] != span.SpanContext().TraceID().String() {
		t.Errorf("trace_id = %v, want %s", orderGroup["trace_id"], span.SpanContext().TraceID().String())
	}
	if orderGroup["span_id"] != span.SpanContext().SpanID().String() {
		t.Errorf("span_id = %v, want %s", orderGroup["span_id"], span.SpanContext().SpanID().String())
	}
}

func TestNewLoggerTextFormat(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := observe.NewLogger(observe.LogConfig{
		Level:   slog.LevelInfo,
		Format:  "text",
		Service: "ledger",
		Output:  &buf,
	})

	ctx := observe.WithRequestID(context.Background(), "req-text-1")
	logger.DebugContext(ctx, "ignored debug")
	logger.InfoContext(ctx, "ledger synced")

	out := buf.String()
	if strings.Contains(out, "ignored debug") {
		t.Errorf("expected debug log to be filtered out: %s", out)
	}
	if !strings.Contains(out, "service=ledger") || !strings.Contains(out, "request_id=req-text-1") {
		t.Errorf("unexpected text log output: %s", out)
	}
}

func TestInitTracerPropagatorsAndSampling(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ratio float64
	}{
		{name: "never", ratio: 0},
		{name: "fractional", ratio: 0.5},
		{name: "always", ratio: 1.0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			shutdown, err := observe.InitTracer(ctx, observe.TracerConfig{
				ServiceName: "",
				SampleRatio: tc.ratio,
			})
			if err != nil {
				t.Fatalf("InitTracer(%s): %v", tc.name, err)
			}
			defer func() { _ = shutdown(ctx) }()

			prop := otel.GetTextMapPropagator()
			carrier := propagation.MapCarrier{}
			spanCtx, span := otel.Tracer("prop-test").Start(ctx, "op")
			prop.Inject(spanCtx, carrier)
			span.End()

			if carrier["traceparent"] == "" {
				t.Fatalf("expected W3C traceparent header to be injected")
			}
		})
	}
}

func TestHTTPMetricsAndHandler(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	m := observe.NewHTTPMetrics(reg, "betx")

	m.IncInFlight()
	m.Observe(http.MethodPost, "/v1/orders", http.StatusCreated, 25*time.Millisecond)
	m.DecInFlight()

	var nilMetrics *observe.HTTPMetrics
	nilMetrics.IncInFlight()
	nilMetrics.Observe(http.MethodGet, "/nil", http.StatusOK, time.Millisecond)
	nilMetrics.DecInFlight()

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	observe.MetricsHandler(reg).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("MetricsHandler status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`betx_http_requests_total{method="POST",route="/v1/orders",status="201"} 1`,
		`betx_http_request_duration_seconds_count{method="POST",route="/v1/orders",status="201"} 1`,
		`betx_http_requests_in_flight 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nbody:\n%s", want, body)
		}
	}

	if observe.MetricsHandler(nil) == nil {
		t.Fatalf("MetricsHandler(nil) returned nil")
	}
}
