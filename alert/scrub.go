package alert

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	redactedPlaceholder = "[REDACTED]"
	maxURLScrubDepth    = 3
)

var (
	controlCharsRe = regexp.MustCompile(`[\x00-\x1f\x7f]+`)

	sensitiveKeyValueRe = regexp.MustCompile(
		`(?i)(^|[?&;\s,"'{])(pass|password|pwd|key|api_key|token|access_token|id_token|refresh_token|nonce|secret|code|otp|auth|jwt|session|state|challenge|email|mail|login|user_login|reauth|nric|fin|uinfin|ic|uen)\s*=\s*([^\s&;,)'"}]+)`,
	)

	jwtRe         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
	hexTokenRe    = regexp.MustCompile(`\b[0-9a-fA-F]{32,64}\b`)
	emailRe       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	singaporeIDRe = regexp.MustCompile(`(?i)\b[STFGM]\d{7}[A-Z]\b`)

	uuidRe      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	longDigitRe = regexp.MustCompile(`\b\d{4,}\b`)
)

var sensitiveQueryKeys = map[string]struct{}{
	"pass":          {},
	"password":      {},
	"pwd":           {},
	"key":           {},
	"api_key":       {},
	"token":         {},
	"access_token":  {},
	"id_token":      {},
	"refresh_token": {},
	"nonce":         {},
	"secret":        {},
	"code":          {},
	"otp":           {},
	"auth":          {},
	"jwt":           {},
	"session":       {},
	"state":         {},
	"challenge":     {},
	"email":         {},
	"mail":          {},
	"login":         {},
	"user_login":    {},
	"reauth":        {},
	"nric":          {},
	"fin":           {},
	"uinfin":        {},
	"ic":            {},
	"uen":           {},
}

var volatileFingerprintKeys = map[string]struct{}{
	"time":         {},
	"state":        {},
	"updated_at":   {},
	"current_time": {},
	"now":          {},
	"checked_at":   {},
}

// ScrubText removes control characters, redacts sensitive query key values,
// JWTs, 32-64 hex tokens, email addresses, and Singapore-style national IDs,
// and truncates the output to maxLen runes when maxLen > 0.
func ScrubText(raw string, maxLen int) string {
	s := controlCharsRe.ReplaceAllString(raw, " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	s = sensitiveKeyValueRe.ReplaceAllString(s, "${1}${2}="+redactedPlaceholder)
	s = jwtRe.ReplaceAllString(s, "[REDACTED_JWT]")
	s = hexTokenRe.ReplaceAllString(s, "[REDACTED_TOKEN]")
	s = emailRe.ReplaceAllString(s, "[REDACTED_EMAIL]")
	s = singaporeIDRe.ReplaceAllString(s, "[REDACTED_ID]")

	return truncateRunes(s, maxLen)
}

// ScrubURL parses raw as a URL, removes any fragment and userinfo credentials,
// redacts sensitive query parameters (case-insensitively) while recursively
// scrubbing redirect_to parameters, sorts remaining query keys deterministically,
// applies ScrubText, and truncates to maxLen runes when maxLen > 0.
func ScrubURL(raw string, maxLen int) string {
	return scrubURLDepth(raw, maxLen, 0)
}

func scrubURLDepth(raw string, maxLen, depth int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if depth >= maxURLScrubDepth {
		return ScrubText(trimmed, maxLen)
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ScrubText(trimmed, maxLen)
	}

	parsed.Fragment = ""
	parsed.RawFragment = ""
	if parsed.User != nil {
		parsed.User = nil
	}

	if parsed.RawQuery != "" {
		values, _ := url.ParseQuery(parsed.RawQuery)
		parsed.RawQuery = encodeScrubbedQuery(values, depth)
	}

	return ScrubText(parsed.String(), maxLen)
}

func encodeScrubbedQuery(values url.Values, depth int) string {
	if len(values) == 0 {
		return ""
	}

	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		lower := strings.ToLower(k)
		_, isSensitive := sensitiveQueryKeys[lower]
		escapedKey := url.QueryEscape(k)

		vals := values[k]
		for _, v := range vals {
			if b.Len() > 0 {
				b.WriteByte('&')
			}
			b.WriteString(escapedKey)
			b.WriteByte('=')
			switch {
			case isSensitive:
				b.WriteString(redactedPlaceholder)
			case lower == "redirect_to":
				b.WriteString(url.QueryEscape(scrubURLDepth(v, 0, depth+1)))
			default:
				b.WriteString(url.QueryEscape(ScrubText(v, 0)))
			}
		}
	}
	return b.String()
}

// NormalizeMessage replaces UUIDs and 4+ digit numbers with stable placeholders
// so structurally identical errors produce identical deduplication signatures.
func NormalizeMessage(msg string) string {
	s := strings.TrimSpace(msg)
	if s == "" {
		return ""
	}
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = longDigitRe.ReplaceAllString(s, "#")
	return s
}

// FingerprintIncident computes a stable 16-hex-character SHA-256 incident
// fingerprint after stripping volatile key-value lines (timestamps, states,
// delays, remaining/elapsed counters) and normalizing UUIDs and 4+ digit
// numbers. It returns "all" when no stable lines remain.
func FingerprintIncident(text string) string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	stable := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if isVolatileLine(trimmed) {
			continue
		}
		stable = append(stable, NormalizeMessage(trimmed))
	}

	if len(stable) == 0 {
		return "all"
	}

	sum := sha256.Sum256([]byte(strings.Join(stable, "\n")))
	return hex.EncodeToString(sum[:8])
}

func isVolatileLine(line string) bool {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(line[:idx]))
	if _, ok := volatileFingerprintKeys[key]; ok {
		return true
	}
	if strings.HasSuffix(key, "_updated_at") {
		return true
	}
	if strings.HasPrefix(key, "delay_") || strings.HasPrefix(key, "remain_") || strings.HasPrefix(key, "elapsed") {
		return true
	}
	return false
}

func truncateRunes(s string, maxLen int) string {
	if maxLen <= 0 {
		return s
	}
	count := 0
	for i := range s {
		if count == maxLen {
			return s[:i]
		}
		count++
	}
	return s
}
