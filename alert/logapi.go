package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// LogAPIConfig configures a LogAPINotifier.
type LogAPIConfig struct {
	URL        string
	APIKey     string
	Enabled    bool
	Timeout    time.Duration
	HTTPClient *http.Client
	Logger     *slog.Logger
}

// LogAPINotifier delivers alert events as JSON to a centralized Log API HTTP
// endpoint, falling back to structured dry-run logging when disabled.
type LogAPINotifier struct {
	cfg    LogAPIConfig
	url    string
	client *http.Client
	logger *slog.Logger
}

// NewLogAPINotifier constructs a LogAPINotifier with safe defaults.
func NewLogAPINotifier(cfg LogAPIConfig) *LogAPINotifier {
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

	return &LogAPINotifier{
		cfg:    cfg,
		url:    strings.TrimSpace(cfg.URL),
		client: client,
		logger: logger,
	}
}

// Send posts evt as JSON to the configured Log API URL using Bearer token
// authentication when APIKey is provided. When disabled or unconfigured, Send
// logs a structured dry-run record and returns nil without any network call.
func (n *LogAPINotifier) Send(ctx context.Context, evt Event) error {
	if !n.cfg.Enabled || n.url == "" {
		n.logger.InfoContext(ctx, "alert dry-run (logapi disabled)",
			slog.String("source", evt.Source),
			slog.String("surface", evt.Surface),
			slog.String("severity", string(evt.Severity)),
			slog.String("title", evt.Title),
			slog.String("fingerprint", eventCooldownKey(evt)),
		)
		return nil
	}

	if evt.Fingerprint == "" {
		evt.Fingerprint = FingerprintIncident(evt.Title + "\n" + evt.Message)
	}

	body, err := json.Marshal(evt)
	if err != nil {
		return fmt.Errorf("alert: marshal logapi payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("alert: build logapi request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if n.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+n.cfg.APIKey)
	}

	// #nosec G704 -- URL is operator-configured, not attacker-controlled input.
	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("alert: logapi send failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseDrainBytes))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("alert: logapi returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return nil
}
