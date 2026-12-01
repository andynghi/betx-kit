// Package apperr provides canonical domain error types with HTTP status mapping
// and RFC 9457 Problem Details encoding.
package apperr

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
)

// Code identifies a canonical application error category.
type Code string

const (
	// CodeInvalidArgument indicates malformed input or failed validation.
	CodeInvalidArgument Code = "INVALID_ARGUMENT"
	// CodeNotFound indicates the requested resource does not exist.
	CodeNotFound Code = "NOT_FOUND"
	// CodeConflict indicates a state conflict with the current resource version.
	CodeConflict Code = "CONFLICT"
	// CodeUnauthorized indicates missing or invalid authentication credentials.
	CodeUnauthorized Code = "UNAUTHORIZED"
	// CodeForbidden indicates the caller lacks permission for the operation.
	CodeForbidden Code = "FORBIDDEN"
	// CodeInsufficientFunds indicates an account balance cannot cover the operation.
	CodeInsufficientFunds Code = "INSUFFICIENT_FUNDS"
	// CodeRiskLimitExceeded indicates an order or position breaches risk controls.
	CodeRiskLimitExceeded Code = "RISK_LIMIT_EXCEEDED"
	// CodeMarketSuspended indicates the target market is currently suspended.
	CodeMarketSuspended Code = "MARKET_SUSPENDED"
	// CodeIdempotencyConflict indicates an idempotency key was reused with a different payload.
	CodeIdempotencyConflict Code = "IDEMPOTENCY_CONFLICT"
	// CodeRateLimited indicates the caller exceeded the allowed request rate.
	CodeRateLimited Code = "RATE_LIMITED"
	// CodeUnavailable indicates a transient dependency or service outage.
	CodeUnavailable Code = "UNAVAILABLE"
	// CodeInternal indicates an unexpected server-side failure.
	CodeInternal Code = "INTERNAL"
)

const defaultInternalMessage = "internal server error"

// Error is a structured domain error carrying a canonical Code, safe client
// message, optional underlying cause, and optional structured details.
type Error struct {
	code    Code
	message string
	cause   error
	details map[string]any
}

// New constructs a new domain Error with the given code and message.
func New(code Code, message string) *Error {
	return &Error{
		code:    code,
		message: message,
	}
}

// Wrap constructs a new domain Error wrapping cause.
func Wrap(code Code, message string, cause error) *Error {
	return &Error{
		code:    code,
		message: message,
		cause:   cause,
	}
}

// InvalidArgument returns an Error with CodeInvalidArgument.
func InvalidArgument(message string) *Error { return New(CodeInvalidArgument, message) }

// NotFound returns an Error with CodeNotFound.
func NotFound(message string) *Error { return New(CodeNotFound, message) }

// Conflict returns an Error with CodeConflict.
func Conflict(message string) *Error { return New(CodeConflict, message) }

// Unauthorized returns an Error with CodeUnauthorized.
func Unauthorized(message string) *Error { return New(CodeUnauthorized, message) }

// Forbidden returns an Error with CodeForbidden.
func Forbidden(message string) *Error { return New(CodeForbidden, message) }

// InsufficientFunds returns an Error with CodeInsufficientFunds.
func InsufficientFunds(message string) *Error { return New(CodeInsufficientFunds, message) }

// RiskLimitExceeded returns an Error with CodeRiskLimitExceeded.
func RiskLimitExceeded(message string) *Error { return New(CodeRiskLimitExceeded, message) }

// MarketSuspended returns an Error with CodeMarketSuspended.
func MarketSuspended(message string) *Error { return New(CodeMarketSuspended, message) }

// IdempotencyConflict returns an Error with CodeIdempotencyConflict.
func IdempotencyConflict(message string) *Error { return New(CodeIdempotencyConflict, message) }

// RateLimited returns an Error with CodeRateLimited.
func RateLimited(message string) *Error { return New(CodeRateLimited, message) }

// Unavailable returns an Error with CodeUnavailable.
func Unavailable(message string) *Error { return New(CodeUnavailable, message) }

// Internal returns an Error with CodeInternal.
func Internal(message string) *Error { return New(CodeInternal, message) }

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.code, e.message, e.cause)
	}
	return fmt.Sprintf("%s: %s", e.code, e.message)
}

// Unwrap returns the wrapped cause error, if any.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Code returns the canonical error code.
func (e *Error) Code() Code {
	if e == nil {
		return ""
	}
	return e.code
}

// Message returns the client-safe error message.
func (e *Error) Message() string {
	if e == nil {
		return ""
	}
	return e.message
}

// HTTPStatus returns the HTTP status code corresponding to the error code.
func (e *Error) HTTPStatus() int {
	if e == nil {
		return http.StatusInternalServerError
	}
	return statusForCode(e.code)
}

// Details returns a defensive copy of the structured error details map.
func (e *Error) Details() map[string]any {
	if e == nil || len(e.details) == 0 {
		return nil
	}
	out := make(map[string]any, len(e.details))
	maps.Copy(out, e.details)
	return out
}

// WithCause returns a copy of e with its underlying cause set to err.
func (e *Error) WithCause(err error) *Error {
	cp := e.clone()
	cp.cause = err
	return cp
}

// WithDetail returns a copy of e with the given key-value pair added to Details.
func (e *Error) WithDetail(key string, val any) *Error {
	cp := e.clone()
	if cp.details == nil {
		cp.details = make(map[string]any, 1)
	}
	cp.details[key] = val
	return cp
}

func (e *Error) clone() *Error {
	if e == nil {
		return &Error{code: CodeInternal, message: defaultInternalMessage}
	}
	cp := &Error{
		code:    e.code,
		message: e.message,
		cause:   e.cause,
	}
	if len(e.details) > 0 {
		cp.details = make(map[string]any, len(e.details))
		maps.Copy(cp.details, e.details)
	}
	return cp
}

// FromError extracts an *Error from err using errors.As, or wraps err as an
// internal error with a safe generic message. Returns nil if err is nil.
func FromError(err error) *Error {
	if err == nil {
		return nil
	}
	var appErr *Error
	if errors.As(err, &appErr) {
		return appErr
	}
	return Wrap(CodeInternal, defaultInternalMessage, err)
}

// IsCode reports whether err or any error in its chain is an *Error with code.
func IsCode(err error, code Code) bool {
	if err == nil {
		return false
	}
	var appErr *Error
	if errors.As(err, &appErr) {
		return appErr.code == code
	}
	return false
}

func statusForCode(code Code) int {
	switch code {
	case CodeInvalidArgument:
		return http.StatusBadRequest
	case CodeUnauthorized:
		return http.StatusUnauthorized
	case CodeForbidden:
		return http.StatusForbidden
	case CodeNotFound:
		return http.StatusNotFound
	case CodeConflict, CodeIdempotencyConflict, CodeMarketSuspended:
		return http.StatusConflict
	case CodeInsufficientFunds, CodeRiskLimitExceeded:
		return http.StatusUnprocessableEntity
	case CodeRateLimited:
		return http.StatusTooManyRequests
	case CodeUnavailable:
		return http.StatusServiceUnavailable
	case CodeInternal:
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}
