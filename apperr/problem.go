package apperr

import (
	"net/http"
	"strings"
)

// ProblemContentType is the MIME media type for RFC 9457 Problem Details.
const ProblemContentType = "application/problem+json"

// Problem represents an RFC 9457 Problem Details HTTP error payload.
type Problem struct {
	Type       string         `json:"type"`
	Title      string         `json:"title"`
	Status     int            `json:"status"`
	Code       Code           `json:"code"`
	Detail     string         `json:"detail"`
	Instance   string         `json:"instance,omitempty"`
	RequestID  string         `json:"request_id,omitempty"`
	TraceID    string         `json:"trace_id,omitempty"`
	Extensions map[string]any `json:"extensions,omitempty"`
}

// ToProblem converts err into an RFC 9457 Problem payload without leaking
// underlying non-domain error messages.
func ToProblem(err error, instance, requestID, traceID string) Problem {
	appErr := FromError(err)
	if appErr == nil {
		appErr = Internal(defaultInternalMessage)
	}

	status := appErr.HTTPStatus()
	title := http.StatusText(status)
	if title == "" {
		title = "Error"
	}

	return Problem{
		Type:       "urn:betx:error:" + strings.ToLower(string(appErr.Code())),
		Title:      title,
		Status:     status,
		Code:       appErr.Code(),
		Detail:     appErr.Message(),
		Instance:   instance,
		RequestID:  requestID,
		TraceID:    traceID,
		Extensions: appErr.Details(),
	}
}
