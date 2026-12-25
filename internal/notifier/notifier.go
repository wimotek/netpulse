package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

// Payload describes a notification message dispatched to one or more channels.
type Payload struct {
	Event     string `json:"event"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Severity  string `json:"severity,omitempty"`
	Source    string `json:"source,omitempty"`
	Actor     string `json:"actor,omitempty"`
	IP        string `json:"ip,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

// ChannelDeliveryResult records the outcome for one notification channel.
type ChannelDeliveryResult struct {
	ChannelID   string `json:"channelId"`
	ChannelName string `json:"channelName"`
	ChannelType string `json:"type"`
	OK          bool   `json:"ok"`
	Message     string `json:"message"`
}

// Service delivers alerts across 9 channels and drives the Event Notification Center.
type Service struct {
	store      *store.Store
	httpClient *http.Client
}

// NewService constructs a notifier service with SSRF-protected outbound HTTP transport.
func NewService(st *store.Store) *Service {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("no DNS addresses resolved for notification endpoint")
			}
			for _, ipAddr := range ips {
				if crypto.IsBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("blocked private or loopback target address: %s", ipAddr.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
	}
	return &Service{
		store: st,
		httpClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("too many redirects")
				}
				return crypto.ValidateSafeExternalURL(req.URL.String())
			},
		},
	}
}

// TestChannel sends a diagnostic test alert through a single channel by ID.
func (s *Service) TestChannel(ctx context.Context, channelID, actor, ip string) ChannelDeliveryResult {
	ch, ok := s.store.GetNotificationChannel(channelID)
	if !ok {
		return ChannelDeliveryResult{ChannelID: channelID, OK: false, Message: "Notification channel not found"}
	}
	res := s.sendToChannel(ctx, ch, Payload{
		Event:     "monitor_recover",
		Title:     "NetPulse 通知通道测试",
		Message:   fmt.Sprintf("通道 \"%s\" (%s) 连通性测试成功。\n触发操作人：%s\n时间：%s", ch.Name, strings.ToUpper(ch.Type), actor, time.Now().UTC().Format(time.RFC3339)),
		Severity:  "info",
		Source:    "notification-test",
		Actor:     actor,
		IP:        ip,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	status := "error"
	if res.OK {
		status = "ok"
	}
	s.store.UpdateNotificationChannelStatus(ch.ID, status, res.Message)
	return res
}

// SendSystemEmail sends a one-off email using the global SMTP configuration from Settings.
func (s *Service) SendSystemEmail(to, subject, text string) (string, error) {
	ch := store.StoredNotificationChannel{
		EmailTo: strings.TrimSpace(to),
	}
	return s.sendEmail(ch, "", Payload{
		Event:     "system_smtp_test",
		Title:     subject,
		Message:   text,
		Severity:  "info",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

// DispatchToChannels sends payload to specific channels (or all enabled channels subscribed to payload.Event when channelIDs is empty).
func (s *Service) DispatchToChannels(ctx context.Context, payload Payload, channelIDs []string) []ChannelDeliveryResult {
	if payload.Timestamp == "" {
		payload.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	all := s.store.ListRawNotificationChannels()
	filter := make(map[string]bool, len(channelIDs))
	for _, id := range channelIDs {
		if strings.TrimSpace(id) != "" {
			filter[id] = true
		}
	}

	var targets []store.StoredNotificationChannel
	for _, ch := range all {
		if !ch.Enabled {
			continue
		}
		if len(filter) > 0 {
			if filter[ch.ID] {
				targets = append(targets, ch)
			}
			continue
		}
		if len(ch.Events) == 0 {
			continue
		}
		for _, ev := range ch.Events {
			if ev == payload.Event || ev == "*" {
				targets = append(targets, ch)
				break
			}
		}
	}

	results := make([]ChannelDeliveryResult, 0, len(targets))
	for _, ch := range targets {
		res := s.sendToChannel(ctx, ch, payload)
		status := "error"
		if res.OK {
			status = "ok"
		}
		s.store.UpdateNotificationChannelStatus(ch.ID, status, res.Message)
		results = append(results, res)
	}
	return results
}

func (s *Service) sendToChannel(ctx context.Context, ch store.StoredNotificationChannel, p Payload) ChannelDeliveryResult {
	secret := s.store.GetNotificationChannelSecret(ch.ID)
	var err error
	var detail string

	switch strings.ToLower(strings.TrimSpace(ch.Type)) {
	case "email":
		detail, err = s.sendEmail(ch, secret, p)
	case "notify":
		detail, err = s.sendWimotekNotify(ctx, ch, secret, p)
	case "telegram":
		detail, err = s.sendTelegram(ctx, ch, secret, p)
	case "bark":
		detail, err = s.sendBark(ctx, ch, secret, p)
	case "discord":
		detail, err = s.sendDiscord(ctx, ch, secret, p)
	case "dingtalk":
		detail, err = s.sendDingTalk(ctx, ch, secret, p)
	case "wecom":
		detail, err = s.sendWeCom(ctx, ch, secret, p)
	case "feishu":
		detail, err = s.sendFeishu(ctx, ch, secret, p)
	case "webhook":
		detail, err = s.sendWebhook(ctx, ch, secret, p)
	default:
		err = fmt.Errorf("unsupported notification channel type: %s", ch.Type)
	}

	if err != nil {
		return ChannelDeliveryResult{
			ChannelID:   ch.ID,
			ChannelName: ch.Name,
			ChannelType: ch.Type,
			OK:          false,
			Message:     err.Error(),
		}
	}
	if detail == "" {
		detail = "Delivered successfully"
	}
	return ChannelDeliveryResult{
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		ChannelType: ch.Type,
		OK:          true,
		Message:     detail,
	}
}

func sanitizeSMTPHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func (s *Service) sendEmail(ch store.StoredNotificationChannel, smtpPass string, p Payload) (string, error) {
	globalSMTP := s.store.GetSMTPConfig()
	if !globalSMTP.IsReady() {
		return "", errors.New("全局 SMTP 邮件服务尚未启用或配置不完整，请先在「系统与审计 → 设置 → SMTP 邮件」中完成配置")
	}
	host := strings.TrimSpace(globalSMTP.Host)
	if ip := net.ParseIP(host); ip != nil && crypto.IsBlockedIP(ip) {
		return "", errors.New("SMTP host cannot target loopback or private IP")
	}
	port := globalSMTP.Port
	if port <= 0 {
		if globalSMTP.Secure {
			port = 465
		} else {
			port = 587
		}
	}
	smtpUser := strings.TrimSpace(globalSMTP.Username)
	smtpPass = s.store.GetSMTPPassword()
	ch.SMTPSecure = globalSMTP.Secure
	ch.SMTPUser = smtpUser

	from := sanitizeSMTPHeader(globalSMTP.FromAddress)
	if from == "" {
		from = sanitizeSMTPHeader(smtpUser)
	}
	if from == "" {
		return "", errors.New("全局 SMTP 发件人地址未配置")
	}
	rawTo := strings.Split(ch.EmailTo, ",")
	recipients := make([]string, 0, len(rawTo))
	for _, r := range rawTo {
		if clean := sanitizeSMTPHeader(r); clean != "" {
			recipients = append(recipients, clean)
		}
	}
	if len(recipients) == 0 {
		return "", errors.New("至少需要填写一个收件人邮箱 (emailTo)")
	}

	subject := sanitizeSMTPHeader("[NetPulse] " + p.Title)
	body := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n\r\nEvent: %s\r\nTime: %s\r\n",
		from, strings.Join(recipients, ", "), subject, p.Message, p.Event, p.Timestamp)

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var client *smtp.Client
	var err error

	if ch.SMTPSecure || port == 465 {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		conn, dErr := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if dErr != nil {
			return "", fmt.Errorf("SMTP TLS dial failed: %w", dErr)
		}
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return "", fmt.Errorf("SMTP client init failed: %w", err)
		}
	} else {
		conn, dErr := net.DialTimeout("tcp", addr, 10*time.Second)
		if dErr != nil {
			return "", fmt.Errorf("SMTP dial failed: %w", dErr)
		}
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return "", fmt.Errorf("SMTP client init failed: %w", err)
		}
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err = client.StartTLS(tlsCfg); err != nil {
				_ = client.Close()
				return "", fmt.Errorf("SMTP STARTTLS failed: %w", err)
			}
		}
	}
	defer client.Close()

	if ch.SMTPUser != "" && smtpPass != "" {
		auth := smtp.PlainAuth("", ch.SMTPUser, smtpPass, host)
		if err = client.Auth(auth); err != nil {
			return "", fmt.Errorf("SMTP auth failed: %w", err)
		}
	}
	if err = client.Mail(from); err != nil {
		return "", err
	}
	for _, rcpt := range recipients {
		if err = client.Rcpt(rcpt); err != nil {
			return "", err
		}
	}
	w, err := client.Data()
	if err != nil {
		return "", err
	}
	if _, err = w.Write([]byte(body)); err != nil {
		_ = w.Close()
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	_ = client.Quit()
	return fmt.Sprintf("Email sent to %d recipient(s)", len(recipients)), nil
}

func (s *Service) sendTelegram(ctx context.Context, ch store.StoredNotificationChannel, botToken string, p Payload) (string, error) {
	if botToken == "" {
		return "", errors.New("Telegram bot token is required")
	}
	chatID := strings.TrimSpace(ch.Target)
	if chatID == "" {
		return "", errors.New("Telegram chat_id is required")
	}
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", url.PathEscape(botToken))
	text := fmt.Sprintf("🔔 %s\n\n%s\n\nEvent: %s\nTime: %s", p.Title, p.Message, p.Event, p.Timestamp)
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	return s.postJSON(ctx, endpoint, body, nil)
}

func (s *Service) sendWimotekNotify(ctx context.Context, ch store.StoredNotificationChannel, sendKey string, p Payload) (string, error) {
	source := strings.TrimSpace(p.Source)
	if source == "" {
		source = "NetPulse"
	}
	content := p.Message
	if p.Event != "" || p.Timestamp != "" {
		content = fmt.Sprintf("%s\n\n---\nEvent: `%s` | Time: `%s`", p.Message, p.Event, p.Timestamp)
	}
	return notifyClient(ctx, NotifyPayload{
		Title:    p.Title,
		Content:  content,
		Priority: p.Severity,
		Source:   source,
	}, NotifyOptions{
		BaseURL: ch.Target,
		SendKey: sendKey,
		Source:  source,
	})
}

func (s *Service) sendBark(ctx context.Context, ch store.StoredNotificationChannel, secret string, p Payload) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(ch.Target), "/")
	if base == "" && secret != "" {
		base = "https://api.day.app/" + url.PathEscape(secret)
	}
	if base == "" {
		return "", errors.New("Bark endpoint URL or device key is required")
	}
	if err := crypto.ValidateSafeExternalURL(base); err != nil {
		return "", fmt.Errorf("unsafe Bark URL: %w", err)
	}
	body, _ := json.Marshal(map[string]any{
		"title": p.Title,
		"body":  p.Message,
		"group": "NetPulse",
	})
	return s.postJSON(ctx, base, body, nil)
}

func (s *Service) sendDiscord(ctx context.Context, ch store.StoredNotificationChannel, secret string, p Payload) (string, error) {
	targetURL := strings.TrimSpace(ch.Target)
	if targetURL == "" {
		targetURL = strings.TrimSpace(secret)
	}
	if err := crypto.ValidateSafeExternalURL(targetURL); err != nil {
		return "", fmt.Errorf("unsafe Discord webhook URL: %w", err)
	}
	color := 0x3b82f6
	switch p.Severity {
	case "critical", "error":
		color = 0xef4444
	case "warning":
		color = 0xf59e0b
	case "success":
		color = 0x10b981
	}
	body, _ := json.Marshal(map[string]any{
		"username": "NetPulse Ops",
		"embeds": []map[string]any{{
			"title":       p.Title,
			"description": p.Message,
			"color":       color,
			"timestamp":   p.Timestamp,
			"footer":      map[string]string{"text": "Event: " + p.Event},
		}},
	})
	return s.postJSON(ctx, targetURL, body, nil)
}

func (s *Service) sendDingTalk(ctx context.Context, ch store.StoredNotificationChannel, signSecret string, p Payload) (string, error) {
	targetURL := strings.TrimSpace(ch.Target)
	if err := crypto.ValidateSafeExternalURL(targetURL); err != nil {
		return "", fmt.Errorf("unsafe DingTalk webhook URL: %w", err)
	}
	if signSecret != "" {
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		mac := hmac.New(sha256.New, []byte(signSecret))
		mac.Write([]byte(ts + "\n" + signSecret))
		sign := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		sep := "?"
		if strings.Contains(targetURL, "?") {
			sep = "&"
		}
		targetURL = fmt.Sprintf("%s%stimestamp=%s&sign=%s", targetURL, sep, ts, sign)
	}
	body, _ := json.Marshal(map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": p.Title,
			"text":  fmt.Sprintf("### %s\n\n%s\n\n> Event: `%s` · %s", p.Title, p.Message, p.Event, p.Timestamp),
		},
	})
	return s.postJSON(ctx, targetURL, body, nil)
}

func (s *Service) sendWeCom(ctx context.Context, ch store.StoredNotificationChannel, secret string, p Payload) (string, error) {
	targetURL := strings.TrimSpace(ch.Target)
	if targetURL == "" {
		targetURL = strings.TrimSpace(secret)
	}
	if err := crypto.ValidateSafeExternalURL(targetURL); err != nil {
		return "", fmt.Errorf("unsafe WeCom webhook URL: %w", err)
	}
	body, _ := json.Marshal(map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### %s\n%s\n> Event: `%s` | %s", p.Title, p.Message, p.Event, p.Timestamp),
		},
	})
	return s.postJSON(ctx, targetURL, body, nil)
}

func (s *Service) sendFeishu(ctx context.Context, ch store.StoredNotificationChannel, signSecret string, p Payload) (string, error) {
	targetURL := strings.TrimSpace(ch.Target)
	if err := crypto.ValidateSafeExternalURL(targetURL); err != nil {
		return "", fmt.Errorf("unsafe Feishu webhook URL: %w", err)
	}
	reqBody := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"header": map[string]any{
				"title": map[string]string{"tag": "plain_text", "content": p.Title},
			},
			"elements": []map[string]any{{
				"tag": "div",
				"text": map[string]string{
					"tag":     "lark_md",
					"content": fmt.Sprintf("%s\n\n**Event:** %s | **Time:** %s", p.Message, p.Event, p.Timestamp),
				},
			}},
		},
	}
	if signSecret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		key := ts + "\n" + signSecret
		mac := hmac.New(sha256.New, []byte(key))
		reqBody["timestamp"] = ts
		reqBody["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	body, _ := json.Marshal(reqBody)
	return s.postJSON(ctx, targetURL, body, nil)
}

func (s *Service) sendWebhook(ctx context.Context, ch store.StoredNotificationChannel, bearerOrSecret string, p Payload) (string, error) {
	targetURL := strings.TrimSpace(ch.Target)
	if err := crypto.ValidateSafeExternalURL(targetURL); err != nil {
		return "", fmt.Errorf("unsafe Webhook URL: %w", err)
	}
	body, _ := json.Marshal(map[string]any{
		"source":    "NetPulse",
		"event":     p.Event,
		"severity":  p.Severity,
		"title":     p.Title,
		"message":   p.Message,
		"actor":     p.Actor,
		"timestamp": p.Timestamp,
	})
	headers := map[string]string{}
	if bearerOrSecret != "" {
		headers["Authorization"] = "Bearer " + bearerOrSecret
		mac := hmac.New(sha256.New, []byte(bearerOrSecret))
		mac.Write(body)
		headers["X-NetPulse-Signature"] = "sha256=" + fmt.Sprintf("%x", mac.Sum(nil))
	}
	return s.postJSON(ctx, targetURL, body, headers)
}

func (s *Service) postJSON(ctx context.Context, endpoint string, body []byte, extraHeaders map[string]string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NetPulse-Go-Notifier/1.0")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		snippet := strings.TrimSpace(string(respBody))
		if len(snippet) > 180 {
			snippet = snippet[:180]
		}
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet)
	}
	return fmt.Sprintf("HTTP %d OK", resp.StatusCode), nil
}
