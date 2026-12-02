package fealert

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const rollingBucketSeconds int64 = 43200 // 12 hours

// SignRollingToken computes a cache-safe 12-hour rolling HMAC-SHA256 token
// (first 32 lowercase hex characters) bound to app, surface, and the 43200-second UTC bucket.
// It returns an empty string when secret is empty.
func SignRollingToken(secret, app, surface string, now time.Time) string {
	if secret == "" {
		return ""
	}
	bucket := now.UTC().Unix() / rollingBucketSeconds
	return signRollingBucket(secret, app, surface, bucket)
}

// VerifyRollingToken performs a constant-time HMAC comparison of token against
// both the current and previous 12-hour UTC buckets (providing up to 24 hours
// of CDN/HTML cache-safe validity).
func VerifyRollingToken(secret, app, surface, token string, now time.Time) bool {
	if secret == "" || token == "" {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(token))
	if len(normalized) != 32 {
		return false
	}

	bucket := now.UTC().Unix() / rollingBucketSeconds
	cur := signRollingBucket(secret, app, surface, bucket)
	prev := signRollingBucket(secret, app, surface, bucket-1)

	tokBytes := []byte(normalized)
	okCur := hmac.Equal([]byte(cur), tokBytes)
	okPrev := hmac.Equal([]byte(prev), tokBytes)
	return okCur || okPrev
}

func signRollingBucket(secret, app, surface string, bucket int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	payload := app + "|" + surface + "|" + strconv.FormatInt(bucket, 10)
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// VerifyOrigin validates that an incoming browser beacon is same-origin in a
// reverse-proxy-safe manner.
//
// When Sec-Fetch-Site is present and is neither "same-origin" nor "same-site",
// it immediately rejects the request. When Origin or Referer is present, its
// normalized hostname is checked against allowedHosts (if non-empty) or against
// the first host in X-Forwarded-Host (falling back to r.Host only when
// allowedHosts is empty).
func VerifyOrigin(r *http.Request, allowedHosts []string) bool {
	if r == nil {
		return false
	}

	secFetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if secFetchSite != "" && secFetchSite != "same-origin" && secFetchSite != "same-site" {
		return false
	}

	allowed := buildHostSet(allowedHosts)
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	referer := strings.TrimSpace(r.Header.Get("Referer"))

	if origin == "" && referer == "" {
		if secFetchSite != "same-origin" {
			return false
		}
		if len(allowed) == 0 {
			return true
		}
		reqHost := effectiveRequestHost(r)
		return reqHost == "" || allowed[reqHost]
	}

	var srcHost string
	if origin != "" {
		if strings.EqualFold(origin, "null") {
			return false
		}
		srcHost = extractOriginHost(origin)
	} else {
		srcHost = extractOriginHost(referer)
	}
	if srcHost == "" {
		return false
	}

	if len(allowed) > 0 {
		return allowed[srcHost]
	}

	targetHost := effectiveRequestHost(r)
	return targetHost != "" && srcHost == targetHost
}

// ClientIP extracts the real client IP address from reverse-proxy headers
// in precedence order: CF-Connecting-IP, first entry of X-Forwarded-For,
// X-Real-IP, and finally r.RemoteAddr (with port stripped).
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); ip != "" {
		return stripIPPort(ip)
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return stripIPPort(ip)
		}
	}
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return stripIPPort(ip)
	}
	return stripIPPort(strings.TrimSpace(r.RemoteAddr))
}

func stripIPPort(raw string) string {
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.TrimSpace(host)
	}
	return strings.Trim(raw, "[]")
}

func buildHostSet(hosts []string) map[string]bool {
	if len(hosts) == 0 {
		return nil
	}
	set := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if norm := normalizeHost(h); norm != "" {
			set[norm] = true
		}
	}
	return set
}

func effectiveRequestHost(r *http.Request) string {
	if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
		first, _, _ := strings.Cut(xfh, ",")
		if norm := normalizeHost(first); norm != "" {
			return norm
		}
	}
	return normalizeHost(r.Host)
}

func extractOriginHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return normalizeHost(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(u.Hostname()))
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.ToLower(strings.TrimSpace(host))
	}
	return strings.ToLower(strings.Trim(s, "[]"))
}
