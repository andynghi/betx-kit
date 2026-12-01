// Package observe provides context-aware structured logging, OpenTelemetry
// tracing initialization, and Prometheus HTTP metrics instrumentation.
package observe

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

type contextKey int

const (
	requestIDKey contextKey = iota
	actorIDKey
)

// WithRequestID returns a derived context carrying the given request ID.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestIDFromContext extracts the request ID stored in ctx, or returns an
// empty string if none is present.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

// WithActorID returns a derived context carrying the given actor ID.
func WithActorID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, actorIDKey, id)
}

// ActorIDFromContext extracts the actor ID stored in ctx, or returns an empty
// string if none is present.
func ActorIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(actorIDKey).(string)
	return v
}

// TraceIDFromContext extracts the OpenTelemetry trace ID from the active span
// in ctx, or returns an empty string if no valid span is present.
func TraceIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	sc := trace.SpanFromContext(ctx).SpanContext()
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}

// LogConfig configures the structured logger created by NewLogger.
type LogConfig struct {
	Level   slog.Level
	Format  string
	Service string
	Output  io.Writer
}

// ContextHandler wraps a slog.Handler and enriches every log record with
// request_id, actor_id, trace_id, and span_id extracted from the record's
// context.
type ContextHandler struct {
	base slog.Handler
}

// NewContextHandler wraps base with automatic context attribute extraction.
func NewContextHandler(base slog.Handler) *ContextHandler {
	return &ContextHandler{base: base}
}

// Enabled reports whether the underlying handler handles records at the given
// level.
func (h *ContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.base.Enabled(ctx, level)
}

// Handle enriches record with correlation fields from ctx and forwards it to
// the underlying handler.
func (h *ContextHandler) Handle(ctx context.Context, r slog.Record) error {
	cloned := r.Clone()
	if reqID := RequestIDFromContext(ctx); reqID != "" {
		cloned.AddAttrs(slog.String("request_id", reqID))
	}
	if actorID := ActorIDFromContext(ctx); actorID != "" {
		cloned.AddAttrs(slog.String("actor_id", actorID))
	}
	if ctx != nil {
		if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
			cloned.AddAttrs(
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
		}
	}
	return h.base.Handle(ctx, cloned)
}

// WithAttrs returns a new ContextHandler whose underlying handler includes the
// provided attributes.
func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{base: h.base.WithAttrs(attrs)}
}

// WithGroup returns a new ContextHandler whose underlying handler opens the
// named group.
func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{base: h.base.WithGroup(name)}
}

// NewLogger constructs a structured slog.Logger using ContextHandler with JSON
// output by default or text output when cfg.Format is "text".
func NewLogger(cfg LogConfig) *slog.Logger {
	out := cfg.Output
	if out == nil {
		out = os.Stdout
	}
	opts := &slog.HandlerOptions{
		Level: cfg.Level,
	}

	var base slog.Handler
	if strings.EqualFold(cfg.Format, "text") {
		base = slog.NewTextHandler(out, opts)
	} else {
		base = slog.NewJSONHandler(out, opts)
	}

	if cfg.Service != "" {
		base = base.WithAttrs([]slog.Attr{slog.String("service", cfg.Service)})
	}
	return slog.New(NewContextHandler(base))
}
