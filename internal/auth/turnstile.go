package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TurnstileVerifyResponse models Cloudflare's siteverify JSON response.
type TurnstileVerifyResponse struct {
	Success     bool     `json:"success"`
	ChallengeTS string   `json:"challenge_ts,omitempty"`
	Hostname    string   `json:"hostname,omitempty"`
	ErrorCodes  []string `json:"error-codes,omitempty"`
}

// VerifyTurnstile validates a Cloudflare Turnstile token against siteverify.
// Never log or expose secretKey.
func VerifyTurnstile(ctx context.Context, secretKey, token, remoteIP string) error {
	secretKey = strings.TrimSpace(secretKey)
	token = strings.TrimSpace(token)
	if secretKey == "" {
		return nil
	}
	if token == "" {
		return errors.New("请先完成 Cloudflare Turnstile 人机验证")
	}

	form := url.Values{}
	form.Set("secret", secretKey)
	form.Set("response", token)
	if strings.TrimSpace(remoteIP) != "" {
		form.Set("remoteip", strings.TrimSpace(remoteIP))
	}

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodPost,
		"https://challenges.cloudflare.com/turnstile/v0/siteverify",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		return fmt.Errorf("failed to build turnstile request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("无法连接 Cloudflare Turnstile 校验服务，请稍后重试")
	}
	defer resp.Body.Close()

	var result TurnstileVerifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return errors.New("Cloudflare Turnstile 响应解析失败")
	}
	if !result.Success {
		if len(result.ErrorCodes) > 0 {
			return fmt.Errorf("Turnstile 人机验证未通过 (%s)", strings.Join(result.ErrorCodes, ", "))
		}
		return errors.New("Turnstile 人机验证未通过")
	}
	return nil
}
