// Package fealert provides a production-grade, zero-noise HTTP beacon handler
// for browser JavaScript exceptions across customer frontends, admin backoffices,
// and authentication/login surfaces.
//
// It implements cache-safe 12-hour rolling HMAC authentication, reverse-proxy-safe
// same-origin verification, bot User-Agent filtering, battle-tested browser/WebView/
// crypto-wallet noise suppression, URL/PII scrubbing, signature deduplication, and
// per-IP and global flood circuit-breakers with non-blocking alert dispatch.
package fealert

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Surface identifies the browser surface from which a JavaScript error beacon originated.
type Surface string

const (
	// SurfaceFrontend identifies customer-facing application or storefront pages.
	SurfaceFrontend Surface = "frontend"
	// SurfaceAdmin identifies staff backoffice and administrative portals.
	SurfaceAdmin Surface = "admin"
	// SurfaceLogin identifies authentication, sign-in, and 2FA screens.
	SurfaceLogin Surface = "login"
)

// Outcome classifies the final disposition of a beacon request for observability and metrics.
type Outcome string

const (
	// OutcomeAlerted indicates the error passed all filters and was queued for alert dispatch.
	OutcomeAlerted Outcome = "alerted"
	// OutcomeFiltered indicates the error was dropped by server-side noise filters.
	OutcomeFiltered Outcome = "filtered"
	// OutcomeBot indicates the request was dropped because of a bot or empty User-Agent.
	OutcomeBot Outcome = "bot"
	// OutcomeForbidden indicates the request failed rolling HMAC or same-origin verification.
	OutcomeForbidden Outcome = "forbidden"
	// OutcomeDeduped indicates the normalized error signature is still within its cooldown window.
	OutcomeDeduped Outcome = "deduped"
	// OutcomeRateLimited indicates the request tripped either the per-IP or global flood cap.
	OutcomeRateLimited Outcome = "rate_limited"
	// OutcomeInvalid indicates the request body was malformed, unreadable, or exceeded MaxBodyBytes.
	OutcomeInvalid Outcome = "invalid"
)

// Report is the browser exception payload sent via JSON or URL-encoded form beacon.
type Report struct {
	Token   string `json:"token"`
	Surface string `json:"surface"`
	Type    string `json:"type"`
	Message string `json:"message"`
	Source  string `json:"source"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	Page    string `json:"page"`
	Stack   string `json:"stack"`
}

var errPayloadTooLarge = errors.New("fealert: request body exceeds limit")

func normalizeSurface(raw string) Surface {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(SurfaceAdmin), "wp_admin":
		return SurfaceAdmin
	case string(SurfaceLogin), "wp_login":
		return SurfaceLogin
	default:
		return SurfaceFrontend
	}
}

func decodeReport(w http.ResponseWriter, r *http.Request, maxBodyBytes int64) (Report, error) {
	if r.Body == nil {
		return Report{}, errors.New("fealert: empty request body")
	}

	limited := http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return Report{}, errPayloadTooLarge
		}
		return Report{}, err
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return Report{}, errors.New("fealert: empty request body")
	}

	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType == "application/x-www-form-urlencoded" ||
		(mediaType != "application/json" && !strings.HasPrefix(trimmed, "{")) {
		return decodeFormReport(trimmed)
	}

	var rep Report
	if err := json.Unmarshal([]byte(trimmed), &rep); err != nil {
		return Report{}, err
	}
	return rep, nil
}

func decodeFormReport(raw string) (Report, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return Report{}, err
	}

	rep := Report{
		Token:   values.Get("token"),
		Surface: values.Get("surface"),
		Type:    values.Get("type"),
		Message: values.Get("message"),
		Source:  values.Get("source"),
		Line:    parseIntOrZero(values.Get("line")),
		Col:     parseIntOrZero(values.Get("col")),
		Page:    values.Get("page"),
		Stack:   values.Get("stack"),
	}
	return rep, nil
}

func parseIntOrZero(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 {
		return 0
	}
	return n
}
