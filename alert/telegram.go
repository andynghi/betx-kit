package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	defaultTelegramAPIBaseURL = "https://api.telegram.org"
	defaultTransportTimeout   = 3 * time.Second
	maxTelegramTextRunes      = 4096
	maxResponseDrainBytes     = 4096
)

// TelegramConfig configures a TelegramNotifier.
type TelegramConfig struct {
	BotToken   string
	ChatID     string
	ThreadID   int64
	Enabled    bool
	APIBaseURL string
	Timeout    time.Duration
	HTTPClient *http.Client
	Logger     *slog.Logger
}

// TelegramNotifier delivers formatted HTML alerts via the Telegram Bot API, or
// logs a structured dry-run record when disabled or unconfigured.
type TelegramNotifier struct {
	cfg        TelegramConfig
	apiBaseURL string
	client     *http.Client
	logger     *slog.Logger
}

type telegramSendMessageRequest struct {
	ChatID                string `json:"chat_id"`
	MessageThreadID       int64  `json:"message_thread_id,omitempty"`
	ParseMode             string `json:"parse_mode"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
	Text                  string `json:"text"`
}

// NewTelegramNotifier constructs a TelegramNotifier with safe defaults.
func NewTelegramNotifier(cfg TelegramConfig) *TelegramNotifier {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultTelegramAPIBaseURL
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTransportTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &TelegramNotifier{
		cfg:        cfg,
		apiBaseURL: baseURL,
		client:     client,
		logger:     logger,
	}
}

// Send formats evt as Telegram HTML and posts it to the Telegram Bot API. When
// Telegram is disabled or missing credentials, Send emits a structured dry-run
// log and returns nil without performing any network call.
func (n *TelegramNotifier) Send(ctx context.Context, evt Event) error {
	if !n.cfg.Enabled || n.cfg.BotToken == "" || n.cfg.ChatID == "" {
		n.logger.InfoContext(ctx, "alert dry-run (telegram disabled)",
			slog.String("source", evt.Source),
			slog.String("surface", evt.Surface),
			slog.String("severity", string(evt.Severity)),
			slog.String("title", evt.Title),
			slog.String("fingerprint", eventCooldownKey(evt)),
		)
		return nil
	}

	payload := telegramSendMessageRequest{
		ChatID:                n.cfg.ChatID,
		MessageThreadID:       n.cfg.ThreadID,
		ParseMode:             "HTML",
		DisableWebPagePreview: true,
		Text:                  FormatTelegramHTML(evt),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("alert: marshal telegram payload: %w", err)
	}

	endpoint := n.apiBaseURL + "/bot" + n.cfg.BotToken + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("alert: build telegram request: %w", sanitizeURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")

	// #nosec G704 -- APIBaseURL is operator-configured, not attacker-controlled input.
	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("alert: telegram send failed: %w", sanitizeURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseDrainBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("alert: telegram returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return nil
}

// FormatTelegramHTML renders evt into safe, HTML-escaped Telegram message markup
// with severity emoji, bold metadata, sorted structured fields, and a code block
// for the message body.
func FormatTelegramHTML(evt Event) string {
	sev := evt.Severity
	if sev == "" {
		sev = SeverityError
	}
	title := evt.Title
	if title == "" {
		title = "Operational Alert"
	}

	var b strings.Builder
	b.WriteString(severityEmoji(sev))
	b.WriteString(" <b>[")
	b.WriteString(html.EscapeString(string(sev)))
	b.WriteString("] ")
	b.WriteString(html.EscapeString(title))
	b.WriteString("</b>")

	if evt.Source != "" {
		b.WriteString("\n<b>Source:</b> ")
		b.WriteString(html.EscapeString(evt.Source))
	}
	if evt.Surface != "" {
		b.WriteString("\n<b>Surface:</b> ")
		b.WriteString(html.EscapeString(evt.Surface))
	}
	if !evt.OccurredAt.IsZero() {
		b.WriteString("\n<b>Time:</b> ")
		b.WriteString(html.EscapeString(evt.OccurredAt.UTC().Format(time.RFC3339)))
	}

	if len(evt.Fields) > 0 {
		keys := make([]string, 0, len(evt.Fields))
		for k := range evt.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString("\n<b>")
			b.WriteString(html.EscapeString(k))
			b.WriteString(":</b> ")
			b.WriteString(html.EscapeString(evt.Fields[k]))
		}
	}

	if evt.Message != "" {
		header := b.String()
		const codeWrapper = "\n<code></code>"
		budget := maxTelegramTextRunes - runeCount(header) - runeCount(codeWrapper)
		if budget > 0 {
			escapedMsg := html.EscapeString(evt.Message)
			if runeCount(escapedMsg) > budget {
				escapedMsg = trimEscapedHTMLRunes(escapedMsg, budget)
			}
			b.WriteString("\n<code>")
			b.WriteString(escapedMsg)
			b.WriteString("</code>")
		}
	}

	return b.String()
}

func severityEmoji(sev Severity) string {
	switch sev {
	case SeverityCritical:
		return "🚨"
	case SeverityError:
		return "🔴"
	case SeverityWarn:
		return "⚠️"
	case SeverityInfo:
		return "ℹ️"
	default:
		return "🔔"
	}
}

func sanitizeURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

func runeCount(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

func trimEscapedHTMLRunes(escaped string, maxLen int) string {
	trimmed := truncateRunes(escaped, maxLen)
	// Avoid leaving a broken HTML entity like "&lt" or "&#34" at the boundary.
	if amp := strings.LastIndexByte(trimmed, '&'); amp >= 0 {
		if !strings.ContainsRune(trimmed[amp:], ';') {
			return trimmed[:amp]
		}
	}
	return trimmed
}
