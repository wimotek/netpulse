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
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

const (
	notifyClientTimeout = 8 * time.Second
)

// NotifyPayload matches the Wimotek/Notify API contract.
// Target routing is handled automatically by Wimotek/Notify rules (defaults to all channels).
type NotifyPayload struct {
	Title    string `json:"title"`
	Content  string `json:"content"`
	Priority string `json:"priority"` // low | normal | high | critical
	Source   string `json:"source"`
}

// NotifyOptions holds per-channel Wimotek/Notify configuration.
type NotifyOptions struct {
	BaseURL string
	SendKey string
	Source  string
}

var defaultNotifyHTTPClient = &http.Client{
	Timeout: notifyClientTimeout,
}

// normalizeNotifyPriority maps internal event severities to Wimotek/Notify priority levels.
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

// ResolveNotifyBaseURL returns the configured channel base URL (no environment variable fallback).
func ResolveNotifyBaseURL(override string) string {
	return strings.TrimRight(strings.TrimSpace(override), "/")
}

// ResolveNotifySendKey returns the configured channel send key (no environment variable fallback).
func ResolveNotifySendKey(override string) string {
	return strings.TrimSpace(override)
}

// NotifyClient sends a notification via Wimotek/Notify with an 8-second timeout.
// On failure it logs the error so callers can decide whether to ignore it without blocking main flows.
func NotifyClient(ctx context.Context, payload NotifyPayload, opts NotifyOptions) (string, error) {
	baseURL := ResolveNotifyBaseURL(opts.BaseURL)
	sendKey := ResolveNotifySendKey(opts.SendKey)
	if baseURL == "" {
		err := errors.New("Wimotek/Notify Base URL 未配置")
		log.Printf("[notify] skipped push: %v", err)
		return "", err
	}
	if err := crypto.ValidateSafeExternalURL(baseURL); err != nil {
		wrapped := fmt.Errorf("Wimotek/Notify Base URL 无效: %w", err)
		log.Printf("[notify] skipped push: %v", wrapped)
		return "", wrapped
	}
	if sendKey == "" {
		err := errors.New("Wimotek/Notify SendKey 未配置")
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
