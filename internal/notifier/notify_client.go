package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultNotifyBaseURL = "https://ntfy.wimotek.com"
	notifyClientTimeout  = 8 * time.Second
)

// NotifyPayload matches the wimotek/notify Push Key API contract.
// Target routing is handled automatically by wimotek/notify rules (defaults to all channels).
type NotifyPayload struct {
	Title    string `json:"title"`
	Content  string `json:"content"`
	Priority string `json:"priority"` // low | normal | high | critical
	Source   string `json:"source"`
}

// NotifyOptions allows overriding env defaults (NOTIFY_BASE_URL / NOTIFY_SENDKEY) per channel if configured.
type NotifyOptions struct {
	BaseURL string
	SendKey string
	Source  string
}

var defaultNotifyHTTPClient = &http.Client{
	Timeout: notifyClientTimeout,
}

// normalizeNotifyPriority maps internal event severities to wimotek/notify priority levels.
func normalizeNotifyPriority(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "critical"
	case "high", "error":
		return "high"
	case "low", "info", "success":
		return "low"
	default:
		return "normal"
	}
}

// ResolveNotifyBaseURL returns the configured base URL from override or NOTIFY_BASE_URL env var.
func ResolveNotifyBaseURL(override string) string {
	base := strings.TrimSpace(override)
	if base == "" {
		base = strings.TrimSpace(os.Getenv("NOTIFY_BASE_URL"))
	}
	if base == "" {
		base = defaultNotifyBaseURL
	}
	return strings.TrimRight(base, "/")
}

// ResolveNotifySendKey returns the push key from override or NOTIFY_SENDKEY env var (never hardcoded).
func ResolveNotifySendKey(override string) string {
	key := strings.TrimSpace(override)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("NOTIFY_SENDKEY"))
	}
	return key
}

// NotifyClient sends a notification via wimotek/notify Push Key with an 8-second timeout.
// On failure it logs the error so callers can decide whether to ignore it without blocking main flows.
func NotifyClient(ctx context.Context, payload NotifyPayload, opts NotifyOptions) (string, error) {
	baseURL := ResolveNotifyBaseURL(opts.BaseURL)
	sendKey := ResolveNotifySendKey(opts.SendKey)
	if sendKey == "" {
		err := errors.New("NOTIFY_SENDKEY is not configured")
		log.Printf("[notify] skipped push: %v", err)
		return "", err
	}

	if strings.TrimSpace(payload.Title) == "" {
		payload.Title = "NetPulse 通知"
	}
	if strings.TrimSpace(payload.Content) == "" {
		payload.Content = payload.Title
	}
	payload.Priority = normalizeNotifyPriority(payload.Priority)
	if strings.TrimSpace(payload.Source) == "" {
		if strings.TrimSpace(opts.Source) != "" {
			payload.Source = strings.TrimSpace(opts.Source)
		} else {
			payload.Source = "NetPulse"
		}
	}

	endpoint := fmt.Sprintf("%s/send/%s", baseURL, url.PathEscape(sendKey))
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		log.Printf("[notify] marshal payload failed: %v", err)
		return "", err
	}

	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, notifyClientTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		log.Printf("[notify] build request failed: %v", err)
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NetPulse-NotifyClient/1.0")

	resp, err := defaultNotifyHTTPClient.Do(req)
	if err != nil {
		log.Printf("[notify] push failed (%s): %v", baseURL, err)
		return "", err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		snippet := strings.TrimSpace(string(respBody))
		if len(snippet) > 180 {
			snippet = snippet[:180]
		}
		err = fmt.Errorf("notify HTTP %d: %s", resp.StatusCode, snippet)
		log.Printf("[notify] push rejected: %v", err)
		return "", err
	}
	return fmt.Sprintf("HTTP %d OK", resp.StatusCode), nil
}

// NotifyClientAsync dispatches a notification in the background without blocking the main business flow.
func NotifyClientAsync(payload NotifyPayload, opts NotifyOptions) {
	go func() {
		_, _ = NotifyClient(context.Background(), payload, opts)
	}()
}

// notifyClient is an alias matching the requested standalone function name.
func notifyClient(ctx context.Context, payload NotifyPayload, opts NotifyOptions) (string, error) {
	return NotifyClient(ctx, payload, opts)
}
