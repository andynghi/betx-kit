// Package httpkit provides composable stdlib net/http middleware, strict JSON
// request/response helpers, RFC 9457 error encoding, and graceful HTTP server
// lifecycle management.
package httpkit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/andynghi/betx-kit/apperr"
	"github.com/andynghi/betx-kit/observe"
)

// DecodeJSON strictly decodes a single JSON value from r.Body into T,
// disallowing unknown fields and trailing tokens. If maxBytes is positive,
// reading is bounded to maxBytes. Any decoding or validation error is returned
// as an *apperr.Error with apperr.CodeInvalidArgument.
func DecodeJSON[T any](r *http.Request, maxBytes int64) (T, error) {
	var zero T
	if r == nil || r.Body == nil {
		return zero, apperr.InvalidArgument("request body is required")
	}

	var reader io.Reader = r.Body
	if maxBytes > 0 {
		reader = http.MaxBytesReader(nil, r.Body, maxBytes)
	}

	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()

	var value T
	if err := dec.Decode(&value); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return zero, apperr.InvalidArgument(fmt.Sprintf("request body exceeds maximum size of %d bytes", maxErr.Limit)).WithCause(err)
		}
		if errors.Is(err, io.EOF) {
			return zero, apperr.InvalidArgument("request body must not be empty").WithCause(err)
		}
		return zero, apperr.InvalidArgument("invalid JSON request body").WithCause(err)
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return zero, apperr.InvalidArgument("request body must contain a single JSON value")
	}

	return value, nil
}

// WriteJSON encodes v as JSON and writes it to w with the given HTTP status
// code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	payload, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"failed to encode JSON response"}`))
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// WriteError encodes err as an RFC 9457 Problem Details response with
// Content-Type application/problem+json, automatically attaching request path,
// request ID, and trace ID from r when available.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	var instance, requestID, traceID string
	if r != nil {
		if r.URL != nil {
			instance = r.URL.Path
		}
		ctx := r.Context()
		requestID = observe.RequestIDFromContext(ctx)
		traceID = observe.TraceIDFromContext(ctx)
	}

	problem := apperr.ToProblem(err, instance, requestID, traceID)
	status := problem.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}

	payload, marshalErr := json.Marshal(problem)
	if marshalErr != nil {
		w.Header().Set("Content-Type", apperr.ProblemContentType)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"title":"Internal Server Error","status":500}`))
		return
	}

	w.Header().Set("Content-Type", apperr.ProblemContentType)
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}
