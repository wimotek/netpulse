package scheduler

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/store"
)

// MonitorService runs TCP, HTTP/HTTPS (+TLS cert expiry), and DNS availability probes.
type MonitorService struct {
	store    *store.Store
	notifier *notifier.Service
}

func NewMonitorService(st *store.Store, notif *notifier.Service) *MonitorService {
	return &MonitorService{store: st, notifier: notif}
}

type probeOutcome struct {
	status       string // "up" | "degraded" | "down"
	latencyMs    int64
	message      string
	tlsExpiry    string
	tlsDaysLeft  *int
	tlsIssuer    string
	tlsSubject   string
	tlsCheckedAt string
	tlsErr       string
}

// RunMonitorCheck executes a single monitor target probe, updates history/status, and emits alert/recovery events.
func (m *MonitorService) RunMonitorCheck(ctx context.Context, monitorID string) (store.MonitorTarget, error) {
	target, ok := m.store.GetMonitor(monitorID)
	if !ok {
		return store.MonitorTarget{}, errors.New("monitor not found")
	}

	timeout := time.Duration(target.TimeoutMs) * time.Millisecond
	if timeout < 1000*time.Millisecond {
		timeout = 5000 * time.Millisecond
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var out probeOutcome
	switch strings.ToLower(target.Type) {
	case "tcp":
		out = m.probeTCP(probeCtx, target, timeout)
	case "dns":
		out = m.probeDNS(probeCtx, target)
	default:
		out = m.probeHTTP(probeCtx, target, timeout)
	}

	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)
	prevStatus := target.Status

	target.LastCheckedAt = nowISO
	target.LastLatencyMs = out.latencyMs
	target.LastMessage = out.message
	if out.tlsCheckedAt != "" {
		target.TLSCertCheckedAt = out.tlsCheckedAt
		target.TLSCertExpiry = out.tlsExpiry
		target.TLSDaysRemaining = out.tlsDaysLeft
		target.TLSCertIssuer = out.tlsIssuer
		target.TLSCertSubject = out.tlsSubject
		target.TLSCertError = out.tlsErr
	}

	threshold := target.FailureThreshold
	if threshold < 1 {
		threshold = 1
	}

	if out.status == "down" {
		target.ConsecutiveFailures++
		if target.ConsecutiveFailures >= threshold {
			target.Status = "down"
		} else if target.Status == "pending" || target.Status == "up" {
			target.Status = "degraded"
		}
	} else {
		target.ConsecutiveFailures = 0
		target.Status = out.status
	}

	sample := store.MonitorCheckSample{
		Timestamp: nowISO,
		Status:    out.status,
		LatencyMs: out.latencyMs,
		Message:   out.message,
	}
	target.History = append(target.History, sample)
	if len(target.History) > 60 {
		target.History = target.History[len(target.History)-60:]
	}
	upCount := 0
	for _, s := range target.History {
		if s.Status == "up" {
			upCount++
		}
	}
	if len(target.History) > 0 {
		target.UptimePercent = math.Round((float64(upCount)/float64(len(target.History)))*1000) / 10
	}
	target.UpdatedAt = nowISO

	// Emit down / recover alerts when state transitions
	notifyDown := target.NotifyOnAlert && (target.NotifyOnDown == nil || *target.NotifyOnDown)
	notifyRecover := target.NotifyOnAlert && (target.NotifyOnRecover == nil || *target.NotifyOnRecover)

	if prevStatus != "down" && target.Status == "down" && notifyDown && m.notifier != nil {
		go m.notifier.EmitEvent(context.Background(), notifier.EmitInput{
			Event:      "monitor_down",
			Severity:   "critical",
			Title:      fmt.Sprintf("监控告警：%s 不可达", target.Name),
			Message:    fmt.Sprintf("目标：%s (%s)\n连续失败：%d 次\n详情：%s", target.Target, strings.ToUpper(target.Type), target.ConsecutiveFailures, out.message),
			Source:     "monitor:" + target.ID,
			Actor:      "monitor",
			ChannelIDs: target.NotifyChannelIDs,
		})
	} else if prevStatus == "down" && target.Status == "up" && notifyRecover && m.notifier != nil {
		go m.notifier.EmitEvent(context.Background(), notifier.EmitInput{
			Event:      "monitor_recover",
			Severity:   "success",
			Title:      fmt.Sprintf("监控恢复：%s 已恢复正常", target.Name),
			Message:    fmt.Sprintf("目标：%s (%s)\n当前延迟：%dms\n详情：%s", target.Target, strings.ToUpper(target.Type), out.latencyMs, out.message),
			Source:     "monitor:" + target.ID,
			Actor:      "monitor",
			ChannelIDs: target.NotifyChannelIDs,
		})
	}

	// 24h-throttled TLS expiry alert
	if target.NotifyOnAlert && out.tlsDaysLeft != nil && m.notifier != nil {
		warnDays := target.TLSCertWarningDays
		if warnDays <= 0 {
			warnDays = 14
		}
		if *out.tlsDaysLeft <= warnDays {
			shouldAlert := true
			if target.LastTLSAlertAt != "" {
				if prev, err := time.Parse(time.RFC3339, target.LastTLSAlertAt); err == nil && now.Sub(prev) < 24*time.Hour {
					shouldAlert = false
				}
			}
			if shouldAlert {
				target.LastTLSAlertAt = nowISO
				daysVal := *out.tlsDaysLeft
				go m.notifier.EmitEvent(context.Background(), notifier.EmitInput{
					Event:      "ssl_expiring",
					Severity:   "warning",
					Title:      fmt.Sprintf("SSL 证书即将过期：%s (剩余 %d 天)", target.Name, daysVal),
					Message:    fmt.Sprintf("站点：%s\n证书主体：%s\n颁发者：%s\n过期时间：%s", target.Target, out.tlsSubject, out.tlsIssuer, out.tlsExpiry),
					Source:     "monitor:" + target.ID,
					Actor:      "monitor",
					ChannelIDs: target.NotifyChannelIDs,
				})
			}
		}
	}

	_ = m.store.SaveMonitor(target)
	return target, nil
}

// RunAllChecks probes all enabled monitors concurrently with bounded worker pool.
func (m *MonitorService) RunAllChecks(ctx context.Context) []store.MonitorTarget {
	monitors := m.store.ListMonitors()
	results := make([]store.MonitorTarget, 0, len(monitors))
	sem := make(chan struct{}, 6)
	resCh := make(chan store.MonitorTarget, len(monitors))
	count := 0
	for _, mon := range monitors {
		if !mon.Enabled {
			continue
		}
		count++
		monID := mon.ID
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			updated, err := m.RunMonitorCheck(ctx, monID)
			if err == nil {
				resCh <- updated
			} else {
				resCh <- mon
			}
		}()
	}
	for i := 0; i < count; i++ {
		results = append(results, <-resCh)
	}
	return results
}

func (m *MonitorService) probeTCP(ctx context.Context, target store.MonitorTarget, timeout time.Duration) probeOutcome {
	start := time.Now()
	host := strings.TrimSpace(target.Target)
	port := target.Port
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if pn, pErr := strconv.Atoi(p); pErr == nil && pn > 0 {
			port = pn
		}
	}
	if port <= 0 {
		port = 80
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "" || lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".local") || strings.HasSuffix(lowerHost, ".internal") {
		return probeOutcome{status: "down", latencyMs: time.Since(start).Milliseconds(), message: "Blocked local/loopback TCP target"}
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return probeOutcome{status: "down", latencyMs: time.Since(start).Milliseconds(), message: fmt.Sprintf("DNS lookup failed: %v", err)}
	}
	for _, ipAddr := range ips {
		if crypto.IsBlockedIP(ipAddr.IP) {
			return probeOutcome{status: "down", latencyMs: time.Since(start).Milliseconds(), message: "Blocked private/loopback IP target: " + ipAddr.IP.String()}
		}
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].IP.String(), strconv.Itoa(port)))
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return probeOutcome{status: "down", latencyMs: lat, message: err.Error()}
	}
	_ = conn.Close()
	return probeOutcome{status: "up", latencyMs: lat, message: fmt.Sprintf("TCP %s:%d reachable (%dms)", host, port, lat)}
}

func (m *MonitorService) probeDNS(ctx context.Context, target store.MonitorTarget) probeOutcome {
	start := time.Now()
	host := strings.TrimSpace(target.Target)
	if host == "" {
		return probeOutcome{status: "down", latencyMs: 0, message: "DNS target hostname is empty"}
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	lat := time.Since(start).Milliseconds()
	if err != nil || len(ips) == 0 {
		return probeOutcome{status: "down", latencyMs: lat, message: fmt.Sprintf("DNS resolution failed: %v", err)}
	}
	addrs := make([]string, 0, len(ips))
	for _, a := range ips {
		addrs = append(addrs, a.IP.String())
	}
	expected := strings.TrimSpace(target.ExpectedIP)
	if expected != "" {
		matched := false
		for _, a := range addrs {
			if strings.EqualFold(a, expected) {
				matched = true
				break
			}
		}
		if !matched {
			return probeOutcome{
				status:    "down",
				latencyMs: lat,
				message:   fmt.Sprintf("DNS drift detected: expected %s, got [%s]", expected, strings.Join(addrs, ", ")),
			}
		}
	}
	return probeOutcome{status: "up", latencyMs: lat, message: fmt.Sprintf("Resolved [%s] (%dms)", strings.Join(addrs, ", "), lat)}
}

func (m *MonitorService) probeHTTP(ctx context.Context, target store.MonitorTarget, timeout time.Duration) probeOutcome {
	start := time.Now()
	rawURL := strings.TrimSpace(target.Target)
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		scheme := "https://"
		if strings.ToLower(target.Type) == "http" {
			scheme = "http://"
		}
		rawURL = scheme + rawURL
	}
	if err := crypto.ValidateSafeExternalURL(rawURL); err != nil {
		return probeOutcome{status: "down", latencyMs: time.Since(start).Milliseconds(), message: "Unsafe URL: " + err.Error()}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return probeOutcome{status: "down", latencyMs: time.Since(start).Milliseconds(), message: "Invalid URL: " + err.Error()}
	}
	// If target.Port is explicitly set and URL has no port, attach it cleanly
	if target.Port > 0 && target.Port <= 65535 && parsed.Port() == "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), strconv.Itoa(target.Port))
		rawURL = parsed.String()
	}

	dialer := &net.Dialer{Timeout: timeout, KeepAlive: -1}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(dCtx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("DNS lookup failed: %w", err)
			}
			for _, ipAddr := range ips {
				if crypto.IsBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("blocked private/loopback target IP: %s", ipAddr.IP.String())
				}
			}
			return dialer.DialContext(dCtx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         parsed.Hostname(),
			InsecureSkipVerify: target.IgnoreTLSErrors,
			MinVersion:         tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("exceeded maximum 5 redirects")
			}
			if err := crypto.ValidateSafeExternalURL(req.URL.String()); err != nil {
				return err
			}
			// Preserve explicit Host header with custom port across redirects when applicable
			req.Host = req.URL.Host
			return nil
		},
	}

	method := strings.ToUpper(strings.TrimSpace(target.HTTPMethod))
	if method != http.MethodHead && method != http.MethodGet {
		method = http.MethodGet
	}
	if strings.TrimSpace(target.HTTPKeyword) != "" {
		method = http.MethodGet
	}

	doReq := func(mth string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, mth, rawURL, nil)
		if err != nil {
			return nil, err
		}
		// Explicitly keep Host including custom port (e.g. jp3.wimotek.com:3443)
		req.Host = parsed.Host
		req.Header.Set("User-Agent", "NetPulse-Go-Monitor/1.0")
		req.Header.Set("Accept", "*/*")
		return client.Do(req)
	}

	usedMethod := method
	fallbackFromHead := false
	resp, err := doReq(method)
	if err == nil && method == http.MethodHead && (resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented) {
		// Drain and close cleanly before retrying with GET to avoid premature stream destruction races
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		usedMethod = http.MethodGet
		fallbackFromHead = true
		resp, err = doReq(http.MethodGet)
	}

	lat := time.Since(start).Milliseconds()
	if err != nil {
		return probeOutcome{status: "down", latencyMs: lat, message: err.Error()}
	}

	var bodySnippet string
	if kw := strings.TrimSpace(target.HTTPKeyword); kw != "" {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		bodySnippet = string(bodyBytes)
	} else {
		// Drain a small slice before closing so HTTP/1.1 & HTTP/2 streams terminate cleanly
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}
	_ = resp.Body.Close()

	out := probeOutcome{latencyMs: lat}

	// Inspect TLS certificate for HTTPS targets when enabled (default true)
	checkCert := target.CheckTLSCert == nil || *target.CheckTLSCert
	if checkCert && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		daysLeft := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24))
		out.tlsCheckedAt = time.Now().UTC().Format(time.RFC3339)
		out.tlsExpiry = leaf.NotAfter.UTC().Format(time.RFC3339)
		out.tlsDaysLeft = &daysLeft
		out.tlsIssuer = leaf.Issuer.CommonName
		out.tlsSubject = leaf.Subject.CommonName
	} else if checkCert && strings.HasPrefix(rawURL, "https://") {
		m.inspectTLSDirect(ctx, parsed, timeout, &out)
	}

	// Validate expected HTTP status codes (default 200-399)
	spec := strings.TrimSpace(target.ExpectedStatusCodes)
	if spec == "" {
		spec = "200-399"
	}
	methodTag := usedMethod
	if fallbackFromHead {
		methodTag = "HEAD→GET"
	}
	if !matchesStatusSpec(resp.StatusCode, spec) {
		out.status = "down"
		out.message = fmt.Sprintf("%s HTTP %d (期望 %s)", methodTag, resp.StatusCode, spec)
		return out
	}

	if kw := strings.TrimSpace(target.HTTPKeyword); kw != "" {
		if !strings.Contains(bodySnippet, kw) {
			out.status = "down"
			out.message = fmt.Sprintf("%s HTTP %d 但未匹配关键词 %q", methodTag, resp.StatusCode, kw)
			return out
		}
	}

	out.status = "up"
	out.message = fmt.Sprintf("%s HTTP %d OK (%dms)", methodTag, resp.StatusCode, lat)
	return out
}

func (m *MonitorService) inspectTLSDirect(ctx context.Context, parsed *url.URL, timeout time.Duration, out *probeOutcome) {
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	out.tlsCheckedAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil || len(ips) == 0 {
		out.tlsErr = fmt.Sprintf("DNS lookup failed: %v", err)
		return
	}
	for _, ipAddr := range ips {
		if crypto.IsBlockedIP(ipAddr.IP) {
			out.tlsErr = "blocked private/loopback IP"
			return
		}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ips[0].IP.String(), port), &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		out.tlsErr = err.Error()
		return
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) > 0 {
		leaf := certs[0]
		daysLeft := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24))
		out.tlsExpiry = leaf.NotAfter.UTC().Format(time.RFC3339)
		out.tlsDaysLeft = &daysLeft
		out.tlsIssuer = leaf.Issuer.CommonName
		out.tlsSubject = leaf.Subject.CommonName
	}
}

func matchesStatusSpec(code int, spec string) bool {
	for _, part := range strings.Split(spec, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			bounds := strings.SplitN(p, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 == nil && err2 == nil && code >= lo && code <= hi {
				return true
			}
		} else if exact, err := strconv.Atoi(p); err == nil && code == exact {
			return true
		}
	}
	return false
}
