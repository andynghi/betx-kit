package apperr_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/andynghi/betx-kit/apperr"
)

func TestConstructorsAndHTTPStatus(t *testing.T) {
	tests := []struct {
		name       string
		err        *apperr.Error
		wantCode   apperr.Code
		wantStatus int
	}{
		{"InvalidArgument", apperr.InvalidArgument("bad input"), apperr.CodeInvalidArgument, http.StatusBadRequest},
		{"NotFound", apperr.NotFound("missing"), apperr.CodeNotFound, http.StatusNotFound},
		{"Conflict", apperr.Conflict("version mismatch"), apperr.CodeConflict, http.StatusConflict},
		{"Unauthorized", apperr.Unauthorized("no token"), apperr.CodeUnauthorized, http.StatusUnauthorized},
		{"Forbidden", apperr.Forbidden("denied"), apperr.CodeForbidden, http.StatusForbidden},
		{"InsufficientFunds", apperr.InsufficientFunds("low balance"), apperr.CodeInsufficientFunds, http.StatusUnprocessableEntity},
		{"RiskLimitExceeded", apperr.RiskLimitExceeded("exposure"), apperr.CodeRiskLimitExceeded, http.StatusUnprocessableEntity},
		{"MarketSuspended", apperr.MarketSuspended("halted"), apperr.CodeMarketSuspended, http.StatusConflict},
		{"IdempotencyConflict", apperr.IdempotencyConflict("reused key"), apperr.CodeIdempotencyConflict, http.StatusConflict},
		{"RateLimited", apperr.RateLimited("slow down"), apperr.CodeRateLimited, http.StatusTooManyRequests},
		{"Unavailable", apperr.Unavailable("downstream"), apperr.CodeUnavailable, http.StatusServiceUnavailable},
		{"Internal", apperr.Internal("boom"), apperr.CodeInternal, http.StatusInternalServerError},
		{"Unknown", apperr.New(apperr.Code("CUSTOM_UNKNOWN"), "custom"), apperr.Code("CUSTOM_UNKNOWN"), http.StatusInternalServerError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Code() != tc.wantCode {
				t.Fatalf("Code() = %q, want %q", tc.err.Code(), tc.wantCode)
			}
			if tc.err.HTTPStatus() != tc.wantStatus {
				t.Fatalf("HTTPStatus() = %d, want %d", tc.err.HTTPStatus(), tc.wantStatus)
			}
			if !apperr.IsCode(tc.err, tc.wantCode) {
				t.Fatalf("IsCode() = false, want true")
			}
		})
	}
}

func TestImmutabilityAndWrapping(t *testing.T) {
	cause := errors.New("sql: no rows")
	base := apperr.NotFound("order not found")
	withDetail := base.WithDetail("order_id", "ord_123")
	withCause := withDetail.WithCause(cause)

	if base.Details() != nil {
		t.Fatalf("base details mutated: %v", base.Details())
	}
	if base.Unwrap() != nil {
		t.Fatalf("base cause mutated: %v", base.Unwrap())
	}
	if withDetail.Unwrap() != nil {
		t.Fatalf("withDetail cause mutated: %v", withDetail.Unwrap())
	}
	if !errors.Is(withCause, cause) {
		t.Fatal("errors.Is did not match cause")
	}
	if got := withCause.Error(); !strings.Contains(got, "NOT_FOUND: order not found: sql: no rows") {
		t.Fatalf("unexpected Error(): %q", got)
	}

	details := withCause.Details()
	details["order_id"] = "mutated"
	if got := withCause.Details()["order_id"]; got != "ord_123" {
		t.Fatalf("Details() was not defensively copied: got %v", got)
	}

	wrapped := fmt.Errorf("place order: %w", withCause)
	if !apperr.IsCode(wrapped, apperr.CodeNotFound) {
		t.Fatal("IsCode failed on wrapped error")
	}
	if apperr.IsCode(wrapped, apperr.CodeConflict) {
		t.Fatal("IsCode matched wrong code")
	}
	if apperr.IsCode(nil, apperr.CodeInternal) {
		t.Fatal("IsCode(nil) should be false")
	}
}

func TestFromErrorAndToProblem(t *testing.T) {
	if got := apperr.FromError(nil); got != nil {
		t.Fatalf("FromError(nil) = %v, want nil", got)
	}

	raw := errors.New("postgres password invalid")
	converted := apperr.FromError(raw)
	if converted.Code() != apperr.CodeInternal {
		t.Fatalf("Code() = %q, want INTERNAL", converted.Code())
	}
	if converted.Message() != "internal server error" {
		t.Fatalf("Message() = %q, want safe message", converted.Message())
	}
	if !errors.Is(converted, raw) {
		t.Fatal("FromError did not preserve cause")
	}

	prob := apperr.ToProblem(raw, "/v1/orders", "req-1", "trace-1")
	if prob.Status != http.StatusInternalServerError {
		t.Fatalf("Status = %d, want 500", prob.Status)
	}
	if prob.Detail != "internal server error" {
		t.Fatalf("Detail leaked internal error: %q", prob.Detail)
	}
	if prob.Type != "urn:betx:error:internal" {
		t.Fatalf("Type = %q", prob.Type)
	}

	domainErr := apperr.InsufficientFunds("available balance too low").
		WithDetail("required", "100.00").
		WithDetail("currency", "USD")
	prob2 := apperr.ToProblem(fmt.Errorf("match: %w", domainErr), "/v1/orders", "req-2", "trace-2")

	data, err := json.Marshal(prob2)
	if err != nil {
		t.Fatalf("json.Marshal(Problem) failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if decoded["code"] != "INSUFFICIENT_FUNDS" {
		t.Fatalf("code = %v, want INSUFFICIENT_FUNDS", decoded["code"])
	}
	if decoded["status"] != float64(http.StatusUnprocessableEntity) {
		t.Fatalf("status = %v, want 422", decoded["status"])
	}
	if decoded["request_id"] != "req-2" || decoded["trace_id"] != "trace-2" || decoded["instance"] != "/v1/orders" {
		t.Fatalf("unexpected metadata fields: %v", decoded)
	}
	ext, ok := decoded["extensions"].(map[string]any)
	if !ok || ext["required"] != "100.00" || ext["currency"] != "USD" {
		t.Fatalf("unexpected extensions: %v", decoded["extensions"])
	}
}

func TestNilErrorSafety(t *testing.T) {
	var e *apperr.Error
	if e.Error() != "" || e.Unwrap() != nil || e.Code() != "" || e.Message() != "" || e.Details() != nil {
		t.Fatal("nil *Error methods did not return safe zero values")
	}
	if e.HTTPStatus() != http.StatusInternalServerError {
		t.Fatalf("nil *Error HTTPStatus = %d, want 500", e.HTTPStatus())
	}
	prob := apperr.ToProblem(nil, "", "", "")
	if prob.Code != apperr.CodeInternal || prob.Status != http.StatusInternalServerError {
		t.Fatalf("ToProblem(nil) = %+v", prob)
	}
}
