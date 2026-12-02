package fealert

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/andynghi/betx-kit/alert"
)

var (
	reBotUA = regexp.MustCompile(
		`(?i)bot|crawl|spider|slurp|mediapartners|adsbot|meta-externalagent|meta-webindexer|facebookexternalhit|headlesschrome|phantomjs|lighthouse|pingdom|uptimerobot|bytespider|ahrefs|semrush|python-requests|curl|wget|go-http-client`,
	)

	reGenericNoise = regexp.MustCompile(
		`(?i)^(?:Script error\.?|ResizeObserver loop|Non-Error promise rejection captured with value: undefined)`,
	)

	reStorageSandbox = regexp.MustCompile(
		`(?i)SecurityError.*The operation is insecure|Failed to read the (?:'|&#0*39;|")?(?:localStorage|sessionStorage|cookie)(?:'|&#0*39;|")? property|Access is denied for this document`,
	)

	reBenignNetwork = regexp.MustCompile(
		`(?i)\bAbortError\b|The user aborted a request|Fetch is aborted|Failed to fetch|NetworkError when attempting to fetch|Load failed|The operation was aborted|Request aborted|rest_cookie_invalid_nonce|heartbeat`,
	)

	reInjectedGlobal = regexp.MustCompile(
		`(?i)_gCrWeb|__gCrWeb|__firefox__|instantSearchSDKJSBridgeClearHighlight|webkit\.messageHandlers|WeixinJSBridge|ToutiaoJSBridge|BytedanceWebview|fb_xd_fragment|ethereum|web3|solana|phantom|trustwallet|coinbase|metamask|tronlink|rabby`,
	)

	reExtensionOrSyntheticScheme = regexp.MustCompile(
		`(?i)(?:^|[\s(@])(?:chrome-extension:|moz-extension:|safari-extension:|safari-web-extension:|ms-browser-extension:|webkit-masked-url:|about:|blob:|data:)`,
	)

	reThirdPartyAnalytics = regexp.MustCompile(
		`(?i)(?:^|[\s/@.(])(?:googletagmanager\.com|google-analytics\.com|doubleclick\.net|facebook\.net)(?:[/:?)\s]|$)`,
	)

	reStackOverflow = regexp.MustCompile(`(?i)Maximum call stack size exceeded`)

	reBootstrapJQuery = regexp.MustCompile(`(?i)Bootstrap'?s JavaScript requires jQuery`)
	reJQueryUndefined = regexp.MustCompile(`(?i)\bjQuery is not defined\b|Can't find variable:\s*jQuery\b`)
	reVendorPath      = regexp.MustCompile(
		`(?i)(?:/vendor/|/vendors/|/lib/|/libs/|/node_modules/|/wp-includes/|/wp-content/plugins/|bootstrap|jquery|woocommerce|datatables|select2|slick)`,
	)
)

// IsBotUserAgent reports whether ua is empty or matches a known crawler,
// headless probe, uptime monitor, or CLI HTTP client User-Agent.
func IsBotUserAgent(ua string) bool {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return true
	}
	return reBotUA.MatchString(trimmed)
}

// ShouldDropNoise evaluates rep against the server-side noise suppression rules
// and returns (true, reason) when the exception should be silently dropped
// without alerting on-call.
func ShouldDropNoise(rep Report, firstPartyHosts []string) (bool, string) {
	msg := strings.TrimSpace(rep.Message)
	src := strings.TrimSpace(rep.Source)
	page := strings.TrimSpace(rep.Page)
	stack := strings.TrimSpace(rep.Stack)

	if msg == "" {
		return true, "empty_message"
	}
	if reGenericNoise.MatchString(msg) {
		return true, "generic_browser_noise"
	}
	if reStorageSandbox.MatchString(msg) {
		return true, "storage_sandbox_security_error"
	}
	if reBenignNetwork.MatchString(msg) {
		return true, "benign_network_abort"
	}
	if reInjectedGlobal.MatchString(msg) ||
		reInjectedGlobal.MatchString(src) ||
		reInjectedGlobal.MatchString(stack) {
		return true, "injected_webview_or_wallet"
	}
	if reExtensionOrSyntheticScheme.MatchString(src) ||
		reExtensionOrSyntheticScheme.MatchString(stack) ||
		reThirdPartyAnalytics.MatchString(src) ||
		reThirdPartyAnalytics.MatchString(stack) {
		return true, "extension_or_third_party"
	}

	if len(firstPartyHosts) > 0 {
		if srcHost := extractURLHost(src); srcHost != "" {
			allowed := buildHostSet(firstPartyHosts)
			if len(allowed) > 0 && !allowed[srcHost] {
				return true, "third_party_host"
			}
		}
	}

	srcBase := canonicalLocationBase(src)
	pageBase := canonicalLocationBase(page)

	if rep.Line == 1 && srcBase != "" && srcBase == pageBase {
		return true, "document_line_one_injection"
	}
	if (srcBase == "" || srcBase == pageBase) && rep.Line == 0 && rep.Col == 0 && stack == "" {
		return true, "empty_location"
	}
	if reStackOverflow.MatchString(msg) && rep.Line == 1 && rep.Col <= 2 {
		return true, "synthetic_stack_overflow_probe"
	}
	if reBootstrapJQuery.MatchString(msg) {
		return true, "vendor_script_cascade"
	}
	if reJQueryUndefined.MatchString(msg) &&
		(reVendorPath.MatchString(src) || reVendorPath.MatchString(stack)) {
		return true, "vendor_script_cascade"
	}

	return false, ""
}

// BuildDedupKey computes a stable SHA-256 fingerprint for deduplicating repeated
// browser exceptions. It normalizes dynamic tokens/IDs via alert.NormalizeMessage,
// strips query strings and fragments from source and page URLs, uses "inline|<col>"
// for inline page errors (because HTML line numbers shift across templates), and
// uses "<sourceBase>|<line>" for external JavaScript bundles.
func BuildDedupKey(app string, rep Report) string {
	normMsg := alert.NormalizeMessage(rep.Message)
	srcBase := canonicalLocationBase(rep.Source)
	pageBase := canonicalLocationBase(rep.Page)

	var locKey string
	if srcBase == "" || srcBase == pageBase {
		locKey = "inline|" + strconv.Itoa(rep.Col)
	} else {
		locKey = srcBase + "|" + strconv.Itoa(rep.Line)
	}

	surface := normalizeSurface(rep.Surface)
	errType := strings.TrimSpace(rep.Type)
	raw := strings.ToLower(strings.TrimSpace(app)) + "|" +
		string(surface) + "|" +
		errType + "|" +
		normMsg + "|" +
		locKey

	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func stripQueryAndFragment(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

func canonicalLocationBase(raw string) string {
	s := stripQueryAndFragment(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"):
		s = s[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		s = s[len("http://"):]
	case strings.HasPrefix(s, "//"):
		s = s[2:]
	}
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		hostPart := strings.ToLower(s[:slash])
		pathPart := s[slash:]
		return hostPart + pathPart
	}
	return s
}

func extractURLHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(u.Hostname()))
	}
	if strings.HasPrefix(s, "//") {
		u, err := url.Parse("https:" + s)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(u.Hostname()))
	}
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		candidate := s[:slash]
		if strings.Contains(candidate, ".") || strings.Contains(candidate, ":") {
			u, err := url.Parse("https://" + s)
			if err != nil {
				return ""
			}
			return strings.ToLower(strings.TrimSpace(u.Hostname()))
		}
	}
	return ""
}
