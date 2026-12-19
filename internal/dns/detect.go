package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

// AllowedRecordTypes mirrors ALLOWED_DNS_RECORD_TYPES in server/services/dnsSync.ts.
var AllowedRecordTypes = []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "PTR"}

var (
	domainLabelRe    = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	domainTLDRe      = regexp.MustCompile(`(?i)^[a-z]{2,63}$`)
	subdomainRegex   = regexp.MustCompile(`(?i)^(?:@|\*|(?:\*\.)?[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*)$`)
	standardHTTPClt  = &http.Client{Timeout: 12 * time.Second}
	safeWebhookClt   = buildSafeWebhookClient()
)

// DetectedPublicIPs matches the /api/dns/detect-ip JSON response.
type DetectedPublicIPs struct {
	IPv4            *string  `json:"ipv4"`
	IPv6            *string  `json:"ipv6"`
	IPv6List        []string `json:"ipv6List"`
	IPv6Source      string   `json:"ipv6Source"` // interface_and_egress | egress | interface | cloud_host | none
	IPv6SourceLabel string   `json:"ipv6SourceLabel,omitempty"`
	IPv6Hint        string   `json:"ipv6Hint,omitempty"`
}

// NSCheckResult mirrors checkDomainNsDelegation response.
type NSCheckResult struct {
	OK       bool     `json:"ok"`
	LiveNS   []string `json:"liveNs"`
	Verified bool     `json:"verified"`
	Message  string   `json:"message"`
}

// ValidatedRecordInput holds normalized and validated DNS record fields.
type ValidatedRecordInput struct {
	Domain   string
	Name     string
	FQDN     string
	Type     string
	Content  string
	TTL      int
	Priority *int
}

// IsAllowedRecordType checks whether t is a supported DNS record type.
func IsAllowedRecordType(t string) bool {
	upper := strings.ToUpper(strings.TrimSpace(t))
	for _, a := range AllowedRecordTypes {
		if a == upper {
			return true
		}
	}
	return false
}

// IsValidDomain validates an FQDN / apex domain name without catastrophic regex backtracking.
func IsValidDomain(raw string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for i, lbl := range labels {
		if i == len(labels)-1 {
			if !domainTLDRe.MatchString(lbl) {
				return false
			}
		} else {
			if !domainLabelRe.MatchString(lbl) {
				return false
			}
		}
	}
	return true
}

// BuildFQDN combines a record name and base domain cleanly.
func BuildFQDN(recordName, domain string) string {
	cleanRec := strings.TrimSuffix(strings.TrimSpace(recordName), ".")
	cleanDom := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if cleanRec == "" || cleanRec == "@" {
		return cleanDom
	}
	lowerRec := strings.ToLower(cleanRec)
	lowerDom := strings.ToLower(cleanDom)
	if lowerRec == lowerDom || strings.HasSuffix(lowerRec, "."+lowerDom) {
		return cleanRec
	}
	return cleanRec + "." + cleanDom
}

// NormalizeRecordNameAndFQDN returns lowercase apex domain, relative record name ('@' for apex), and FQDN.
func NormalizeRecordNameAndFQDN(domain, rawName string) (cleanDomain, cleanName, fqdn string) {
	cleanDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	cleanName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawName), "."))
	if cleanName == "" || cleanName == "@" || cleanName == cleanDomain {
		cleanName = "@"
	} else if strings.HasSuffix(cleanName, "."+cleanDomain) {
		cleanName = strings.TrimSuffix(cleanName, "."+cleanDomain)
		if cleanName == "" {
			cleanName = "@"
		}
	}
	if cleanName == "@" {
		fqdn = cleanDomain
	} else {
		fqdn = cleanName + "." + cleanDomain
	}
	return cleanDomain, cleanName, fqdn
}

// ValidateDnsRecordInput validates domain, record name, type, value, TTL, and optional priority.
func ValidateDnsRecordInput(domain, name, recType, content string, ttl int, priority *int) (ValidatedRecordInput, error) {
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if !IsValidDomain(cleanDom) {
		return ValidatedRecordInput{}, errors.New("主域名格式无效（例如 example.com）")
	}
	typeUpper := strings.ToUpper(strings.TrimSpace(recType))
	if !IsAllowedRecordType(typeUpper) {
		return ValidatedRecordInput{}, fmt.Errorf("不支持的记录类型: %s", recType)
	}
	if strings.TrimSpace(name) == "" {
		name = "@"
	}
	normDom, normName, fqdn := NormalizeRecordNameAndFQDN(cleanDom, name)
	if !subdomainRegex.MatchString(normName) {
		return ValidatedRecordInput{}, errors.New("主机记录名格式无效（允许 @、*、子域名、下划线记录如 _acme-challenge）")
	}
	cleanContent := strings.TrimSpace(content)
	if cleanContent == "" || len(cleanContent) > 2048 {
		return ValidatedRecordInput{}, errors.New("记录值不能为空且长度不能超过 2048 字符")
	}
	if typeUpper == "A" {
		ip := net.ParseIP(cleanContent)
		if ip == nil || ip.To4() == nil {
			return ValidatedRecordInput{}, fmt.Errorf("A 记录必须填写合法 IPv4 地址（当前: %s）", cleanContent)
		}
	}
	if typeUpper == "AAAA" {
		ip := net.ParseIP(cleanContent)
		if ip == nil || ip.To4() != nil {
			return ValidatedRecordInput{}, fmt.Errorf("AAAA 记录必须填写合法 IPv6 地址（当前: %s）", cleanContent)
		}
	}
	if ttl <= 0 {
		ttl = 300
	}
	if ttl < 1 {
		ttl = 1
	} else if ttl > 86400 {
		ttl = 86400
	}

	var outPrio *int
	if typeUpper == "MX" || typeUpper == "SRV" {
		p := 10
		if priority != nil {
			p = *priority
		}
		if p < 0 {
			p = 0
		} else if p > 65535 {
			p = 65535
		}
		outPrio = &p
	}

	return ValidatedRecordInput{
		Domain:   normDom,
		Name:     normName,
		FQDN:     fqdn,
		Type:     typeUpper,
		Content:  cleanContent,
		TTL:      ttl,
		Priority: outPrio,
	}, nil
}

// IsGlobalUnicastIPv6 checks whether raw is a public global-unicast IPv6 (2000::/3, excluding docs/ULA/link-local/loopback).
func IsGlobalUnicastIPv6(raw string) bool {
	clean := strings.TrimSpace(strings.Split(raw, "%")[0])
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsPrivate() {
		return false
	}
	b := addr.As16()
	// Exclude documentation range 2001:db8::/32
	if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 {
		return false
	}
	// Global unicast 2000::/3
	return (b[0] & 0xe0) == 0x20
}

func getLocalGlobalIPv6s() []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagLoopback) != 0 || (iface.Flags&net.FlagUp) == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() != nil {
				continue
			}
			s := ip.String()
			if !IsGlobalUnicastIPv6(s) {
				continue
			}
			key := strings.ToLower(s)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func probeFirstValidIP(ctx context.Context, urls []string, validate func(string) bool) string {
	probeCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()

	resultCh := make(chan string, len(urls))
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 4500 * time.Millisecond}

	for _, u := range urls {
		target := u
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, nil)
			if err != nil {
				return
			}
			req.Header.Set("Accept", "text/plain")
			req.Header.Set("User-Agent", "NetPulse-Go/1.0")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
			if err != nil {
				return
			}
			candidate := strings.TrimSpace(string(body))
			if validate(candidate) {
				select {
				case resultCh <- candidate:
					cancel()
				default:
				}
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case hit := <-resultCh:
		return hit
	case <-done:
		select {
		case hit := <-resultCh:
			return hit
		default:
			return ""
		}
	case <-probeCtx.Done():
		select {
		case hit := <-resultCh:
			return hit
		default:
			return ""
		}
	}
}

// DetectPublicIPs probes public IPv4 & IPv6 concurrently, merges local interface global IPv6s, and falls back to matching CloudHost records.
func DetectPublicIPs(ctx context.Context, st *store.Store) DetectedPublicIPs {
	localV6s := getLocalGlobalIPv6s()

	var ipv4Str, egressV6Str string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ipv4Str = probeFirstValidIP(ctx, []string{
			"https://api4.ipify.org",
			"https://ipv4.icanhazip.com",
			"https://v4.ident.me",
			"https://4.ipw.cn",
		}, func(s string) bool {
			ip := net.ParseIP(s)
			return ip != nil && ip.To4() != nil
		})
	}()
	go func() {
		defer wg.Done()
		egressV6Str = probeFirstValidIP(ctx, []string{
			"https://api6.ipify.org",
			"https://ipv6.icanhazip.com",
			"https://v6.ident.me",
			"https://6.ipw.cn",
		}, IsGlobalUnicastIPv6)
	}()
	wg.Wait()

	seen := make(map[string]struct{})
	ipv6List := make([]string, 0)
	pushV6 := func(addr string) {
		clean := strings.TrimSpace(strings.Split(addr, "%")[0])
		if !IsGlobalUnicastIPv6(clean) {
			return
		}
		key := strings.ToLower(clean)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		ipv6List = append(ipv6List, clean)
	}

	pushV6(egressV6Str)
	for _, a := range localV6s {
		pushV6(a)
	}

	source := "none"
	sourceLabel := ""
	hint := ""

	switch {
	case egressV6Str != "" && len(localV6s) > 0:
		source = "interface_and_egress"
	case egressV6Str != "":
		source = "egress"
	case len(localV6s) > 0:
		source = "interface"
	case ipv4Str != "" && st != nil:
		for _, h := range st.ListCloudHosts() {
			if strings.TrimSpace(h.IPv4) == ipv4Str && len(h.IPv6List) > 0 {
				for _, a := range h.IPv6List {
					pushV6(a)
				}
				if len(ipv6List) > 0 {
					source = "cloud_host"
					sourceLabel = h.Name
				}
				break
			}
		}
	}

	if len(ipv6List) == 0 {
		hint = "未在当前运行环境探测到公网 IPv6（若运行在 Docker 默认 bridge 网络下，容器仅分配了 IPv4；如需直接探测宿主机全部 IPv6，可为容器启用 IPv6 / host 网络，或在「多云主机管理」同步本机云实例 IPv6 后自动关联）。"
	}

	var ipv4Ptr, ipv6Ptr *string
	if ipv4Str != "" {
		v := ipv4Str
		ipv4Ptr = &v
	}
	if len(ipv6List) > 0 {
		v := ipv6List[0]
		ipv6Ptr = &v
	}

	return DetectedPublicIPs{
		IPv4:            ipv4Ptr,
		IPv6:            ipv6Ptr,
		IPv6List:        ipv6List,
		IPv6Source:      source,
		IPv6SourceLabel: sourceLabel,
		IPv6Hint:        hint,
	}
}

// CheckDomainNSDelegation performs a live NS lookup to verify authoritative nameserver delegation.
func CheckDomainNSDelegation(ctx context.Context, domain string, expectedNS []string) NSCheckResult {
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	lookupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	records, err := net.DefaultResolver.LookupNS(lookupCtx, cleanDom)
	if err != nil {
		return NSCheckResult{
			OK:       false,
			LiveNS:   []string{},
			Verified: false,
			Message:  "NS 查询失败: " + err.Error(),
		}
	}

	liveSet := make(map[string]struct{}, len(records))
	liveNS := make([]string, 0, len(records))
	for _, r := range records {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if h == "" {
			continue
		}
		if _, dup := liveSet[h]; !dup {
			liveSet[h] = struct{}{}
			liveNS = append(liveNS, h)
		}
	}
	sort.Strings(liveNS)

	expectedClean := make([]string, 0, len(expectedNS))
	for _, ns := range expectedNS {
		c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns), "."))
		if c != "" {
			expectedClean = append(expectedClean, c)
		}
	}

	if len(expectedClean) == 0 {
		msg := "暂未查询到该域名的公开 NS 记录"
		if len(liveNS) > 0 {
			msg = "当前全网 NS: " + strings.Join(liveNS, ", ")
		}
		return NSCheckResult{
			OK:       true,
			LiveNS:   liveNS,
			Verified: len(liveNS) > 0,
			Message:  msg,
		}
	}

	matched := 0
	for _, exp := range expectedClean {
		if _, ok := liveSet[exp]; ok {
			matched++
		}
	}
	required := 2
	if len(expectedClean) < required {
		required = len(expectedClean)
	}
	verified := matched >= required
	var msg string
	if verified {
		msg = fmt.Sprintf("NS 已生效（已匹配 %d/%d 条权威 NS）", matched, len(expectedClean))
	} else {
		liveDesc := strings.Join(liveNS, ", ")
		if liveDesc == "" {
			liveDesc = "无"
		}
		msg = fmt.Sprintf("NS 尚未生效：当前全网解析为 [%s]，请修改为 [%s]", liveDesc, strings.Join(expectedClean, ", "))
	}
	return NSCheckResult{
		OK:       true,
		LiveNS:   liveNS,
		Verified: verified,
		Message:  msg,
	}
}

func isBlockedWebhookIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	// Block CGNAT 100.64.0.0/10
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}

// buildSafeWebhookClient constructs an HTTP client that resolves DNS and blocks private/loopback/metadata targets (prevents DNS rebinding SSRF).
func buildSafeWebhookClient() *http.Client {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	transport := &http.Transport{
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
				return nil, errors.New("webhook host resolved to no IP addresses")
			}
			for _, ipAddr := range ips {
				if isBlockedWebhookIP(ipAddr.IP) {
					return nil, errors.New("webhook resolved to blocked private, loopback, or metadata IP address")
				}
			}
			// Dial the validated first IP directly so no second DNS resolution can rebind
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   12 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return crypto.ValidateSafeExternalURL(req.URL.String())
		},
	}
}
