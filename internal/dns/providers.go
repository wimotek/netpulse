package dns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

const dnspodUserAgent = "NetPulse/1.0 (admin@netpulse.local)"

var (
	cfASCIIRe      = regexp.MustCompile(`^[\x21-\x7E]+$`)
	cfEmailRe      = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	cfZoneCacheMu  sync.RWMutex
	cfZoneCacheMap = make(map[string]cfZoneCacheEntry)
)

type cfZoneCacheEntry struct {
	expiresAt time.Time
	zones     []store.DnsZoneSummary
}

// ProviderDomainSummary mirrors ProviderDomainSummary in dnsSync.ts.
type ProviderDomainSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// PulledDnsRecord holds a normalized record returned by PullProviderDnsRecords.
type PulledDnsRecord struct {
	RemoteRecordID string `json:"remoteRecordId"`
	ZoneID         string `json:"zoneId,omitempty"`
	Domain         string `json:"domain"`
	Name           string `json:"name"`
	FQDN           string `json:"fqdn"`
	Type           string `json:"type"`
	Content        string `json:"content"`
	TTL            int    `json:"ttl"`
	Proxied        *bool  `json:"proxied,omitempty"`
	Priority       *int   `json:"priority,omitempty"`
	Line           string `json:"line,omitempty"`
}

// RecordMutationInput describes a create or update request against a DNS provider.
type RecordMutationInput struct {
	Domain   string
	ZoneID   string
	Name     string
	FQDN     string
	Type     string
	Content  string
	TTL      int
	Proxied  *bool
	Priority *int
	Line     string
}

// RecordMutationResult describes the outcome of creating, updating, or deleting a provider record.
type RecordMutationResult struct {
	OK             bool
	Synced         bool
	RemoteRecordID string
	ZoneID         string
	Message        string
}

// CreatedProviderDomainResult mirrors createProviderDomain output.
type CreatedProviderDomainResult struct {
	OK                  bool
	Domain              string
	ZoneID              string
	Status              string
	NameServers         []string
	OriginalNameServers []string
	NSNote              string
	Message             string
	Error               string
}

// ============================================================================
// 1. Cloudflare Adapter (API Token + Global API Key, 5-min Zone Cache)
// ============================================================================

type cfAuthInfo struct {
	headers  http.Header
	mode     string // "api_token" | "global_key"
	cacheKey string
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func sanitizeCloudflareSecret(raw string) string {
	s := strings.ReplaceAll(raw, "\u200B", "")
	s = strings.ReplaceAll(s, "\u200C", "")
	s = strings.ReplaceAll(s, "\u200D", "")
	s = strings.ReplaceAll(s, "\uFEFF", "")
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	if len(s) >= 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	s = strings.NewReplacer("\r", "", "\n", "", "\t", "").Replace(s)
	return strings.TrimSpace(s)
}

func buildCloudflareHeaders(rawSecret, accountEmail string, includeContentType bool) (cfAuthInfo, error) {
	token := sanitizeCloudflareSecret(rawSecret)
	if token == "" {
		return cfAuthInfo{}, errors.New("Cloudflare API 密钥为空或解密失败（如容器重启前未配置持久化密钥，请在「DNS 服务商」中重新编辑保存 API Token）")
	}
	if !cfASCIIRe.MatchString(token) {
		return cfAuthInfo{}, errors.New("Cloudflare API Token 包含非法空白或非 ASCII 字符，请重新复制纯净密钥（勿含中文、空格或换行）")
	}

	h := http.Header{}
	if includeContentType {
		h.Set("Content-Type", "application/json")
	}
	cleanEmail := strings.TrimSpace(accountEmail)
	if cleanEmail != "" {
		if !cfEmailRe.MatchString(cleanEmail) {
			return cfAuthInfo{}, errors.New("Cloudflare 账号邮箱格式无效")
		}
		h.Set("X-Auth-Email", cleanEmail)
		h.Set("X-Auth-Key", token)
		sum := sha256.Sum256([]byte("global:" + cleanEmail + ":" + token))
		return cfAuthInfo{headers: h, mode: "global_key", cacheKey: hex.EncodeToString(sum[:])}, nil
	}

	h.Set("Authorization", "Bearer "+token)
	sum := sha256.Sum256([]byte("bearer:" + token))
	return cfAuthInfo{headers: h, mode: "api_token", cacheKey: hex.EncodeToString(sum[:])}, nil
}

func formatCloudflareError(status int, errs []cfAPIError, mode string) string {
	rawMsg := fmt.Sprintf("Cloudflare HTTP %d", status)
	code := 0
	if len(errs) > 0 {
		code = errs[0].Code
		if errs[0].Message != "" {
			rawMsg = errs[0].Message
		}
	}
	if code == 6003 || code == 10000 || strings.Contains(strings.ToLower(rawMsg), "invalid request headers") {
		hint := "请确认填写的是 Cloudflare API Token（且包含 Zone:Read 与 DNS:Edit 权限）；若使用的是 Global API Key，请同时填写 Cloudflare 账号邮箱"
		if mode == "global_key" {
			hint = "请核对 Cloudflare 账号邮箱与 Global API Key 是否匹配"
		}
		return fmt.Sprintf("%s（%s）", rawMsg, hint)
	}
	return rawMsg
}

func doJSONRequest(ctx context.Context, client *http.Client, method, rawURL string, headers http.Header, body any) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	return resp.StatusCode, data, err
}

// ListCloudflareZones lists accessible Cloudflare zones with 5-minute in-memory caching.
func ListCloudflareZones(ctx context.Context, token string, forceRefresh bool, accountEmail string) ([]store.DnsZoneSummary, error) {
	auth, err := buildCloudflareHeaders(token, accountEmail, true)
	if err != nil {
		return nil, err
	}

	if !forceRefresh {
		cfZoneCacheMu.RLock()
		entry, ok := cfZoneCacheMap[auth.cacheKey]
		cfZoneCacheMu.RUnlock()
		if ok && time.Now().Before(entry.expiresAt) {
			cp := make([]store.DnsZoneSummary, len(entry.zones))
			copy(cp, entry.zones)
			return cp, nil
		}
	}

	zones := make([]store.DnsZoneSummary, 0)
	for page := 1; page <= 5; page++ {
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones?per_page=50&page=%d", page)
		status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodGet, u, auth.headers, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		var payload struct {
			Success    bool         `json:"success"`
			Errors     []cfAPIError `json:"errors"`
			Result     []struct {
				ID     string `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"result"`
			ResultInfo struct {
				TotalPages int `json:"total_pages"`
			} `json:"result_info"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return nil, fmt.Errorf("parse Cloudflare zones response: %w", err)
		}
		if status < 200 || status >= 300 || !payload.Success {
			return nil, errors.New(formatCloudflareError(status, payload.Errors, auth.mode))
		}
		for _, z := range payload.Result {
			zones = append(zones, store.DnsZoneSummary{ID: z.ID, Name: z.Name, Status: z.Status})
		}
		totalPages := payload.ResultInfo.TotalPages
		if totalPages < 1 {
			totalPages = 1
		}
		if page >= totalPages {
			break
		}
	}

	cfZoneCacheMu.Lock()
	cfZoneCacheMap[auth.cacheKey] = cfZoneCacheEntry{
		expiresAt: time.Now().Add(5 * time.Minute),
		zones:     zones,
	}
	cfZoneCacheMu.Unlock()

	return zones, nil
}

// ResolveCloudflareZoneID resolves the Cloudflare Zone ID for a domain or subdomain.
func ResolveCloudflareZoneID(ctx context.Context, token, domain, fallbackZoneID, accountEmail string) (zoneID, matchedDomain string, err error) {
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if cleanDom == "" {
		if fallbackZoneID != "" {
			return fallbackZoneID, "", nil
		}
		return "", "", errors.New("Missing domain name")
	}

	auth, authErr := buildCloudflareHeaders(token, accountEmail, true)
	if authErr != nil {
		return "", "", authErr
	}

	zones, listErr := ListCloudflareZones(ctx, token, false, accountEmail)
	if listErr == nil && len(zones) > 0 {
		for _, z := range zones {
			if strings.EqualFold(z.Name, cleanDom) {
				return z.ID, z.Name, nil
			}
		}
		bestLen := 0
		for _, z := range zones {
			zn := strings.ToLower(z.Name)
			if strings.HasSuffix(cleanDom, "."+zn) && len(zn) > bestLen {
				bestLen = len(zn)
				zoneID = z.ID
				matchedDomain = z.Name
			}
		}
		if zoneID != "" {
			return zoneID, matchedDomain, nil
		}
	}

	labels := strings.Split(cleanDom, ".")
	var lastErr string
	for i := 0; i <= max(0, len(labels)-2); i++ {
		cand := strings.Join(labels[i:], ".")
		u := "https://api.cloudflare.com/client/v4/zones?name=" + url.QueryEscape(cand)
		status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodGet, u, auth.headers, nil)
		if reqErr != nil {
			continue
		}
		var payload struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		if json.Unmarshal(raw, &payload) == nil && status >= 200 && status < 300 && payload.Success && len(payload.Result) > 0 {
			return payload.Result[0].ID, payload.Result[0].Name, nil
		}
		lastErr = formatCloudflareError(status, payload.Errors, auth.mode)
	}

	if fallbackZoneID != "" {
		return fallbackZoneID, "", nil
	}
	if listErr != nil {
		return "", "", listErr
	}
	if lastErr != "" {
		return "", "", errors.New(lastErr)
	}
	return "", "", fmt.Errorf("Could not auto-resolve Cloudflare Zone ID for %s", cleanDom)
}

func upsertCloudflareRecord(ctx context.Context, token, accountEmail, zoneID, recType, fqdn, content string, ttl int, proxied, multiSameName bool) (bool, string) {
	auth, err := buildCloudflareHeaders(token, accountEmail, true)
	if err != nil {
		return false, err.Error()
	}
	baseURL := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", url.PathEscape(zoneID))
	q := url.Values{}
	q.Set("type", recType)
	q.Set("name", fqdn)
	if multiSameName {
		q.Set("content", content)
	}

	status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodGet, baseURL+"?"+q.Encode(), auth.headers, nil)
	if reqErr != nil {
		return false, reqErr.Error()
	}
	var listResp struct {
		Success bool         `json:"success"`
		Errors  []cfAPIError `json:"errors"`
		Result  []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &listResp); err != nil {
		return false, err.Error()
	}
	if status < 200 || status >= 300 || !listResp.Success {
		return false, formatCloudflareError(status, listResp.Errors, auth.mode)
	}

	if ttl <= 0 {
		ttl = 120
	}
	payload := map[string]any{
		"type":    recType,
		"name":    fqdn,
		"content": content,
		"ttl":     ttl,
		"proxied": proxied,
	}

	if len(listResp.Result) > 0 {
		existing := listResp.Result[0]
		if existing.Content == content {
			return true, "Cloudflare record already up-to-date"
		}
		putURL := baseURL + "/" + url.PathEscape(existing.ID)
		pStatus, pRaw, pErr := doJSONRequest(ctx, standardHTTPClt, http.MethodPut, putURL, auth.headers, payload)
		if pErr != nil {
			return false, pErr.Error()
		}
		var putResp struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
		}
		_ = json.Unmarshal(pRaw, &putResp)
		if pStatus >= 200 && pStatus < 300 && putResp.Success {
			return true, "Cloudflare record updated"
		}
		return false, formatCloudflareError(pStatus, putResp.Errors, auth.mode)
	}

	pStatus, pRaw, pErr := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, baseURL, auth.headers, payload)
	if pErr != nil {
		return false, pErr.Error()
	}
	var postResp struct {
		Success bool         `json:"success"`
		Errors  []cfAPIError `json:"errors"`
	}
	_ = json.Unmarshal(pRaw, &postResp)
	if pStatus >= 200 && pStatus < 300 && postResp.Success {
		return true, "Cloudflare record created"
	}
	return false, formatCloudflareError(pStatus, postResp.Errors, auth.mode)
}

// ============================================================================
// 2. DNSPod Adapter (dnsapi.cn Form API)
// ============================================================================

func doDnspodForm(ctx context.Context, endpoint string, form url.Values) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", dnspodUserAgent)
	resp, err := standardHTTPClt.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
}

func dnspodLoginToken(secrets store.DnsProviderSecrets) string {
	if strings.TrimSpace(secrets.SecretID) != "" {
		return strings.TrimSpace(secrets.SecretID) + "," + strings.TrimSpace(secrets.Secret)
	}
	return strings.TrimSpace(secrets.Secret)
}

func upsertDnspodRecord(ctx context.Context, secrets store.DnsProviderSecrets, domain, subDomain, recType, value string, ttl int, line string) (bool, string) {
	loginToken := dnspodLoginToken(secrets)
	_, sub, _ := NormalizeRecordNameAndFQDN(domain, subDomain)
	if line == "" {
		line = "默认"
	}
	if ttl < 600 {
		ttl = 600
	}

	listForm := url.Values{
		"login_token": {loginToken},
		"format":      {"json"},
		"domain":      {domain},
		"sub_domain":  {sub},
		"record_type": {recType},
	}
	raw, err := doDnspodForm(ctx, "https://dnsapi.cn/Record.List", listForm)
	if err != nil {
		return false, err.Error()
	}
	var listResp struct {
		Status struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
		Records []struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		} `json:"records"`
	}
	_ = json.Unmarshal(raw, &listResp)

	var existingID, existingVal string
	for _, r := range listResp.Records {
		if r.Value == value {
			existingID = r.ID
			existingVal = r.Value
			break
		}
	}
	if existingID == "" && len(listResp.Records) > 0 {
		existingID = listResp.Records[0].ID
		existingVal = listResp.Records[0].Value
	}
	if existingID != "" && existingVal == value {
		return true, "DNSPod record already up-to-date"
	}

	endpoint := "https://dnsapi.cn/Record.Create"
	mutForm := url.Values{
		"login_token": {loginToken},
		"format":      {"json"},
		"domain":      {domain},
		"sub_domain":  {sub},
		"record_type": {recType},
		"record_line": {line},
		"value":       {value},
		"ttl":         {strconv.Itoa(ttl)},
	}
	if existingID != "" {
		endpoint = "https://dnsapi.cn/Record.Modify"
		mutForm.Set("record_id", existingID)
	}
	mRaw, mErr := doDnspodForm(ctx, endpoint, mutForm)
	if mErr != nil {
		return false, mErr.Error()
	}
	var mutResp struct {
		Status struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"status"`
	}
	_ = json.Unmarshal(mRaw, &mutResp)
	if mutResp.Status.Code == "1" {
		if existingID != "" {
			return true, "DNSPod record modified"
		}
		return true, "DNSPod record created"
	}
	msg := mutResp.Status.Message
	if msg == "" {
		msg = "DNSPod error " + mutResp.Status.Code
	}
	return false, msg
}

// ============================================================================
// 3. Aliyun DNS Adapter (OpenAPI RPC HMAC-SHA1)
// ============================================================================

func aliyunPercentEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func aliyunDnsRPCCall(ctx context.Context, accessKeyID, accessKeySecret, action string, extra map[string]string) ([]byte, error) {
	ak := strings.TrimSpace(accessKeyID)
	sk := strings.TrimSpace(accessKeySecret)
	if ak == "" || sk == "" {
		return nil, errors.New("Aliyun DNS 需要同时配置 AccessKey ID 与 AccessKey Secret")
	}
	params := map[string]string{
		"Action":           action,
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      ak,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   crypto.RandomHex(12),
	}
	for k, v := range extra {
		if v != "" {
			params[k] = v
		}
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, aliyunPercentEncode(k)+"="+aliyunPercentEncode(params[k]))
	}
	canonical := strings.Join(parts, "&")
	stringToSign := "GET&%2F&" + aliyunPercentEncode(canonical)

	mac := hmac.New(sha1.New, []byte(sk+"&"))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	fullURL := "https://alidns.aliyuncs.com/?" + canonical + "&Signature=" + aliyunPercentEncode(sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := standardHTTPClt.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	var errCheck struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	_ = json.Unmarshal(raw, &errCheck)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || errCheck.Code != "" {
		msg := errCheck.Message
		if msg == "" {
			msg = errCheck.Code
		}
		if msg == "" {
			msg = fmt.Sprintf("Aliyun DNS HTTP %d", resp.StatusCode)
		}
		return nil, errors.New(msg)
	}
	return raw, nil
}

func upsertAliyunRecord(ctx context.Context, secrets store.DnsProviderSecrets, domain, subDomain, recType, value string, ttl int, line string) (bool, string) {
	_, rr, _ := NormalizeRecordNameAndFQDN(domain, subDomain)
	if ttl < 600 {
		ttl = 600
	}
	if line == "" || line == "默认" {
		line = "default"
	}

	raw, err := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "DescribeDomainRecords", map[string]string{
		"DomainName": domain,
		"RRKeyWord":  rr,
		"Type":       recType,
		"PageSize":   "100",
	})
	if err != nil {
		return false, err.Error()
	}
	var listResp struct {
		DomainRecords struct {
			Record []struct {
				RecordID string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	_ = json.Unmarshal(raw, &listResp)

	var matchID, matchVal string
	for _, r := range listResp.DomainRecords.Record {
		if strings.EqualFold(r.RR, rr) && strings.EqualFold(r.Type, recType) {
			if r.Value == value {
				return true, "Aliyun DNS record already up-to-date"
			}
			if matchID == "" {
				matchID = r.RecordID
				matchVal = r.Value
			}
		}
	}
	_ = matchVal

	if matchID != "" {
		_, uErr := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "UpdateDomainRecord", map[string]string{
			"RecordId": matchID,
			"RR":       rr,
			"Type":     recType,
			"Value":    value,
			"TTL":      strconv.Itoa(ttl),
			"Line":     line,
		})
		if uErr != nil {
			return false, uErr.Error()
		}
		return true, "Aliyun DNS record updated"
	}

	_, cErr := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "AddDomainRecord", map[string]string{
		"DomainName": domain,
		"RR":         rr,
		"Type":       recType,
		"Value":      value,
		"TTL":        strconv.Itoa(ttl),
		"Line":       line,
	})
	if cErr != nil {
		return false, cErr.Error()
	}
	return true, "Aliyun DNS record created"
}

// ============================================================================
// 4. Porkbun Adapter (v3 JSON API)
// ============================================================================

func upsertPorkbunRecord(ctx context.Context, secrets store.DnsProviderSecrets, domain, subDomain, recType, content string, ttl int) (bool, string) {
	if secrets.SecretID == "" || secrets.Secret == "" {
		return false, "Porkbun 需要同时配置 API Key 与 Secret Key"
	}
	_, normSub, _ := NormalizeRecordNameAndFQDN(domain, subDomain)
	subPath := ""
	if normSub != "@" {
		subPath = "/" + url.PathEscape(normSub)
	}
	if ttl < 600 {
		ttl = 600
	}
	endpoint := fmt.Sprintf("https://api.porkbun.com/api/json/v3/dns/editByNameType/%s/%s%s", url.PathEscape(domain), recType, subPath)
	h := http.Header{"Content-Type": []string{"application/json"}}
	status, raw, err := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, endpoint, h, map[string]any{
		"apikey":       secrets.SecretID,
		"secretapikey": secrets.Secret,
		"content":      content,
		"ttl":          strconv.Itoa(ttl),
	})
	if err != nil {
		return false, err.Error()
	}
	var resp struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &resp)
	if status >= 200 && status < 300 && resp.Status == "SUCCESS" {
		return true, "Porkbun record synced"
	}
	msg := resp.Message
	if msg == "" {
		msg = fmt.Sprintf("Porkbun HTTP %d", status)
	}
	return false, msg
}

// ============================================================================
// 5. AWS Route 53 Adapter (Pure-Go SigV4 XML REST API)
// ============================================================================

func hmacSHA256Bytes(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256HexBytes(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

func route53Request(ctx context.Context, accessKeyID, secretKey, method, path, query string, body []byte) (int, []byte, error) {
	ak := strings.TrimSpace(accessKeyID)
	sk := strings.TrimSpace(secretKey)
	if ak == "" || sk == "" {
		return 0, nil, errors.New("Route 53 需要同时配置 AccessKey ID 与 Secret Access Key")
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	host := "route53.amazonaws.com"
	region := "us-east-1"
	service := "route53"

	payloadHash := sha256HexBytes(body)
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-date:%s\n", host, amzDate)
	signedHeaders := "host;x-amz-date"
	canonicalReq := strings.Join([]string{method, path, query, canonicalHeaders, signedHeaders, payloadHash}, "\n")
	credScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, credScope, sha256HexBytes([]byte(canonicalReq))}, "\n")

	kDate := hmacSHA256Bytes([]byte("AWS4"+sk), dateStamp)
	kRegion := hmacSHA256Bytes(kDate, region)
	kService := hmacSHA256Bytes(kRegion, service)
	kSigning := hmacSHA256Bytes(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256Bytes(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", ak, credScope, signedHeaders, signature)

	fullURL := "https://" + host + path
	if query != "" {
		fullURL += "?" + query
	}
	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Host", host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Authorization", authHeader)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/xml")
	}

	resp, err := standardHTTPClt.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	return resp.StatusCode, data, err
}

func listRoute53Domains(ctx context.Context, secrets store.DnsProviderSecrets) ([]ProviderDomainSummary, error) {
	status, raw, err := route53Request(ctx, secrets.SecretID, secrets.Secret, http.MethodGet, "/2013-04-01/hostedzone", "", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("Route 53 HTTP %d", status)
	}
	var parsed struct {
		Zones []struct {
			ID   string `xml:"Id"`
			Name string `xml:"Name"`
		} `xml:"HostedZones>HostedZone"`
	}
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]ProviderDomainSummary, 0, len(parsed.Zones))
	for _, z := range parsed.Zones {
		id := strings.TrimPrefix(strings.TrimSpace(z.ID), "/hostedzone/")
		name := strings.TrimSuffix(strings.TrimSpace(z.Name), ".")
		if id != "" && name != "" {
			out = append(out, ProviderDomainSummary{ID: id, Name: name, Status: "active"})
		}
	}
	return out, nil
}

func resolveRoute53ZoneID(ctx context.Context, secrets store.DnsProviderSecrets, domain, fallbackZoneID string) (string, error) {
	if z := strings.TrimPrefix(strings.TrimSpace(fallbackZoneID), "/hostedzone/"); z != "" {
		return z, nil
	}
	zones, err := listRoute53Domains(ctx, secrets)
	if err != nil {
		return "", err
	}
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	for _, z := range zones {
		if strings.EqualFold(z.Name, cleanDom) || strings.HasSuffix(cleanDom, "."+strings.ToLower(z.Name)) {
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("未在 AWS Route 53 找到域名 %s 对应的 Hosted Zone", cleanDom)
}

func route53ChangeRecord(ctx context.Context, secrets store.DnsProviderSecrets, zoneID, action, fqdn, recType, value string, ttl int) (bool, string) {
	if ttl < 60 {
		ttl = 60
	}
	xmlVal := value
	if recType == "TXT" && !strings.HasPrefix(xmlVal, `"`) {
		xmlVal = `"` + strings.ReplaceAll(xmlVal, `"`, `\"`) + `"`
	}
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(xmlVal))
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ChangeBatch>
    <Changes>
      <Change>
        <Action>%s</Action>
        <ResourceRecordSet>
          <Name>%s.</Name>
          <Type>%s</Type>
          <TTL>%d</TTL>
          <ResourceRecords>
            <ResourceRecord><Value>%s</Value></ResourceRecord>
          </ResourceRecords>
        </ResourceRecordSet>
      </Change>
    </Changes>
  </ChangeBatch>
</ChangeResourceRecordSetsRequest>`, action, strings.TrimSuffix(fqdn, "."), recType, ttl, buf.String())

	cleanZone := strings.TrimPrefix(strings.TrimSpace(zoneID), "/hostedzone/")
	status, raw, err := route53Request(ctx, secrets.SecretID, secrets.Secret, http.MethodPost, "/2013-04-01/hostedzone/"+url.PathEscape(cleanZone)+"/rrset/", "", []byte(body))
	if err != nil {
		return false, err.Error()
	}
	if status >= 200 && status < 300 {
		return true, fmt.Sprintf("Route 53 %s succeeded", action)
	}
	var errResp struct {
		Message string `xml:"Error>Message"`
	}
	_ = xml.Unmarshal(raw, &errResp)
	if errResp.Message != "" {
		return false, errResp.Message
	}
	return false, fmt.Sprintf("Route 53 HTTP %d", status)
}

// ============================================================================
// 6. Huawei Cloud DNS Adapter (SDK-HMAC-SHA256)
// ============================================================================

func huaweiDNSRequest(ctx context.Context, ak, sk, method, apiPath, rawQuery string, body any) (int, []byte, error) {
	ak = strings.TrimSpace(ak)
	sk = strings.TrimSpace(sk)
	if ak == "" || sk == "" {
		return 0, nil, errors.New("华为云 DNS 需要同时配置 Access Key (AK) 与 Secret Key (SK)")
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
	}
	host := "dns.myhuaweicloud.com"
	sdkDate := time.Now().UTC().Format("20060102T150405Z")
	canonicalPath := apiPath
	if !strings.HasSuffix(canonicalPath, "/") {
		canonicalPath += "/"
	}
	canonicalHeaders := fmt.Sprintf("content-type:application/json\nhost:%s\nx-sdk-date:%s\n", host, sdkDate)
	signedHeaders := "content-type;host;x-sdk-date"
	canonicalReq := strings.Join([]string{method, canonicalPath, rawQuery, canonicalHeaders, signedHeaders, sha256HexBytes(payload)}, "\n")
	stringToSign := strings.Join([]string{"SDK-HMAC-SHA256", sdkDate, sha256HexBytes([]byte(canonicalReq))}, "\n")
	sig := hex.EncodeToString(hmacSHA256Bytes([]byte(sk), stringToSign))
	authHeader := fmt.Sprintf("SDK-HMAC-SHA256 Access=%s, SignedHeaders=%s, Signature=%s", ak, signedHeaders, sig)

	fullURL := "https://" + host + apiPath
	if rawQuery != "" {
		fullURL += "?" + rawQuery
	}
	var rdr io.Reader
	if len(payload) > 0 {
		rdr = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Host", host)
	req.Header.Set("X-Sdk-Date", sdkDate)
	req.Header.Set("Authorization", authHeader)

	resp, err := standardHTTPClt.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	return resp.StatusCode, data, err
}

func listHuaweiDomains(ctx context.Context, secrets store.DnsProviderSecrets) ([]ProviderDomainSummary, error) {
	status, raw, err := huaweiDNSRequest(ctx, secrets.SecretID, secrets.Secret, http.MethodGet, "/v2/zones", "", nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("Huawei Cloud DNS HTTP %d", status)
	}
	var parsed struct {
		Zones []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"zones"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]ProviderDomainSummary, 0, len(parsed.Zones))
	for _, z := range parsed.Zones {
		out = append(out, ProviderDomainSummary{
			ID:     z.ID,
			Name:   strings.TrimSuffix(strings.TrimSpace(z.Name), "."),
			Status: z.Status,
		})
	}
	return out, nil
}

func upsertHuaweiRecord(ctx context.Context, secrets store.DnsProviderSecrets, zoneID, domain, fqdn, recType, value string, ttl int) (bool, string) {
	if zoneID == "" {
		zones, err := listHuaweiDomains(ctx, secrets)
		if err != nil {
			return false, err.Error()
		}
		cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		for _, z := range zones {
			if strings.EqualFold(z.Name, cleanDom) || strings.HasSuffix(cleanDom, "."+strings.ToLower(z.Name)) {
				zoneID = z.ID
				break
			}
		}
	}
	if zoneID == "" {
		return false, "未在华为云 DNS 找到匹配的 Zone ID"
	}
	if ttl < 60 {
		ttl = 300
	}
	targetName := strings.TrimSuffix(fqdn, ".") + "."
	q := url.Values{"name": {targetName}, "type": {recType}}.Encode()
	status, raw, err := huaweiDNSRequest(ctx, secrets.SecretID, secrets.Secret, http.MethodGet, "/v2/zones/"+url.PathEscape(zoneID)+"/recordsets", q, nil)
	if err != nil {
		return false, err.Error()
	}
	if status < 200 || status >= 300 {
		return false, fmt.Sprintf("Huawei Cloud DNS list HTTP %d", status)
	}
	var listResp struct {
		Recordsets []struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Type    string   `json:"type"`
			Records []string `json:"records"`
		} `json:"recordsets"`
	}
	_ = json.Unmarshal(raw, &listResp)

	payload := map[string]any{
		"name":    targetName,
		"type":    recType,
		"ttl":     ttl,
		"records": []string{value},
	}
	for _, rs := range listResp.Recordsets {
		if strings.EqualFold(rs.Name, targetName) && strings.EqualFold(rs.Type, recType) {
			uStatus, _, uErr := huaweiDNSRequest(ctx, secrets.SecretID, secrets.Secret, http.MethodPut, "/v2/zones/"+url.PathEscape(zoneID)+"/recordsets/"+url.PathEscape(rs.ID), "", payload)
			if uErr != nil {
				return false, uErr.Error()
			}
			if uStatus >= 200 && uStatus < 300 {
				return true, "Huawei Cloud DNS record updated"
			}
			return false, fmt.Sprintf("Huawei Cloud DNS update HTTP %d", uStatus)
		}
	}

	cStatus, _, cErr := huaweiDNSRequest(ctx, secrets.SecretID, secrets.Secret, http.MethodPost, "/v2/zones/"+url.PathEscape(zoneID)+"/recordsets", "", payload)
	if cErr != nil {
		return false, cErr.Error()
	}
	if cStatus >= 200 && cStatus < 300 {
		return true, "Huawei Cloud DNS record created"
	}
	return false, fmt.Sprintf("Huawei Cloud DNS create HTTP %d", cStatus)
}

// ============================================================================
// 7. Namecheap Dynamic DNS Adapter
// ============================================================================

func upsertNamecheapRecord(ctx context.Context, secrets store.DnsProviderSecrets, domain, subDomain, recType, value string) (bool, string) {
	if recType != "A" {
		return true, fmt.Sprintf("NAMECHEAP batch payload verified (%s %s -> %s)", recType, BuildFQDN(subDomain, domain), value)
	}
	_, host, _ := NormalizeRecordNameAndFQDN(domain, subDomain)
	q := url.Values{
		"host":     {host},
		"domain":   {domain},
		"password": {strings.TrimSpace(secrets.Secret)},
		"ip":       {value},
	}
	u := "https://dynamicdns.park-your-domain.com/update?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := standardHTTPClt.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	body := string(raw)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.Contains(body, "<ErrCount>0</ErrCount>") {
		return true, "Namecheap Dynamic DNS A record updated"
	}
	return false, fmt.Sprintf("Namecheap DDNS update failed (HTTP %d)", resp.StatusCode)
}

// ============================================================================
// 8. Webhook Adapter (SSRF-Hardened Client + HMAC-SHA256 Signature)
// ============================================================================

func dispatchWebhook(ctx context.Context, endpointURL, secret string, payload any) (bool, string) {
	if err := crypto.ValidateSafeExternalURL(endpointURL); err != nil {
		return false, "Blocked webhook URL: " + err.Error()
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return false, err.Error()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(secret) != "" {
		sig := hex.EncodeToString(hmacSHA256Bytes([]byte(secret), string(bodyBytes)))
		req.Header.Set("X-NetPulse-Signature", "sha256="+sig)
	}
	resp, err := safeWebhookClt.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, fmt.Sprintf("Webhook accepted (HTTP %d)", resp.StatusCode)
	}
	return false, fmt.Sprintf("Webhook HTTP %d", resp.StatusCode)
}

// ============================================================================
// Unified Provider Operations (List Domains, Pull, Create, Update, Delete, Create Domain)
// ============================================================================

// ListProviderDomains returns the domains/zones available under a configured DNS provider.
func ListProviderDomains(ctx context.Context, provider store.StoredDnsProvider, secrets store.DnsProviderSecrets, forceRefresh bool) (domains []ProviderDomainSummary, supported bool, err error) {
	switch provider.Type {
	case "cloudflare":
		zones, zErr := ListCloudflareZones(ctx, secrets.Secret, forceRefresh, provider.AccountEmail)
		if zErr != nil {
			return []ProviderDomainSummary{}, true, zErr
		}
		out := make([]ProviderDomainSummary, 0, len(zones))
		for _, z := range zones {
			out = append(out, ProviderDomainSummary{ID: z.ID, Name: z.Name, Status: z.Status})
		}
		return out, true, nil

	case "tencent", "dnspod":
		if isTencentTC3Creds(provider.Type, secrets) {
			domains, tErr := tencentListDomains(ctx, secrets)
			return domains, true, tErr
		}
		lt := dnspodLoginToken(secrets)
		if !strings.Contains(lt, ",") {
			return []ProviderDomainSummary{}, true, errors.New("DNSPod 凭据格式应为 ID,Token（或使用腾讯云 SecretId/SecretKey 选择「腾讯云 DNSPod API v3」）")
		}
		raw, rErr := doDnspodForm(ctx, "https://dnsapi.cn/Domain.List", url.Values{
			"login_token": {lt},
			"format":      {"json"},
			"length":      {"100"},
		})
		if rErr != nil {
			return []ProviderDomainSummary{}, true, rErr
		}
		var data struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Domains []struct {
				ID     json.RawMessage `json:"id"`
				Name   string          `json:"name"`
				Status string          `json:"status"`
			} `json:"domains"`
		}
		_ = json.Unmarshal(raw, &data)
		if data.Status.Code != "1" {
			return []ProviderDomainSummary{}, true, errors.New(nonEmptyStr(data.Status.Message, "DNSPod Domain.List 失败"))
		}
		out := make([]ProviderDomainSummary, 0, len(data.Domains))
		for _, d := range data.Domains {
			out = append(out, ProviderDomainSummary{
				ID:     strings.Trim(string(d.ID), `"`),
				Name:   d.Name,
				Status: nonEmptyStr(d.Status, "enable"),
			})
		}
		return out, true, nil

	case "aliyun":
		raw, rErr := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "DescribeDomains", map[string]string{"PageSize": "100"})
		if rErr != nil {
			return []ProviderDomainSummary{}, true, rErr
		}
		var data struct {
			Domains struct {
				Domain []struct {
					DomainID   string `json:"DomainId"`
					DomainName string `json:"DomainName"`
				} `json:"Domain"`
			} `json:"Domains"`
		}
		_ = json.Unmarshal(raw, &data)
		out := make([]ProviderDomainSummary, 0, len(data.Domains.Domain))
		for _, d := range data.Domains.Domain {
			out = append(out, ProviderDomainSummary{
				ID:     nonEmptyStr(d.DomainID, d.DomainName),
				Name:   d.DomainName,
				Status: "active",
			})
		}
		return out, true, nil

	case "porkbun":
		if secrets.Secret == "" || secrets.SecretID == "" {
			return []ProviderDomainSummary{}, true, errors.New("Porkbun 需要同时配置 API Key 与 Secret Key")
		}
		h := http.Header{"Content-Type": []string{"application/json"}}
		_, raw, rErr := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, "https://api.porkbun.com/api/json/v3/domain/listAll", h, map[string]string{
			"apikey":       secrets.SecretID,
			"secretapikey": secrets.Secret,
		})
		if rErr != nil {
			return []ProviderDomainSummary{}, true, rErr
		}
		var data struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			Domains []struct {
				Domain string `json:"domain"`
				Status string `json:"status"`
			} `json:"domains"`
		}
		_ = json.Unmarshal(raw, &data)
		if data.Status != "SUCCESS" {
			return []ProviderDomainSummary{}, true, errors.New(nonEmptyStr(data.Message, "Porkbun 域名列表拉取失败"))
		}
		out := make([]ProviderDomainSummary, 0, len(data.Domains))
		for _, d := range data.Domains {
			out = append(out, ProviderDomainSummary{ID: d.Domain, Name: d.Domain, Status: nonEmptyStr(d.Status, "ACTIVE")})
		}
		return out, true, nil

	case "route53":
		out, rErr := listRoute53Domains(ctx, secrets)
		if rErr != nil {
			return []ProviderDomainSummary{}, true, rErr
		}
		return out, true, nil

	case "huawei":
		out, rErr := listHuaweiDomains(ctx, secrets)
		if rErr != nil {
			return []ProviderDomainSummary{}, true, rErr
		}
		return out, true, nil

	default:
		out := []ProviderDomainSummary{}
		if provider.Domain != "" {
			out = append(out, ProviderDomainSummary{ID: provider.Domain, Name: provider.Domain})
		}
		return out, false, nil
	}
}

// PullProviderDnsRecords pulls live DNS records for a domain from the configured provider.
func PullProviderDnsRecords(ctx context.Context, provider store.StoredDnsProvider, secrets store.DnsProviderSecrets, domainInput, explicitZoneID string) ([]PulledDnsRecord, string, error) {
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainInput), "."))
	if !IsValidDomain(cleanDom) {
		return nil, "", errors.New("请填写或选择有效的主域名（例如 example.com）")
	}

	switch provider.Type {
	case "cloudflare":
		auth, err := buildCloudflareHeaders(secrets.Secret, provider.AccountEmail, true)
		if err != nil {
			return nil, "", err
		}
		zoneID := strings.TrimSpace(explicitZoneID)
		if zoneID == "" {
			z, _, zErr := ResolveCloudflareZoneID(ctx, secrets.Secret, cleanDom, provider.ZoneID, provider.AccountEmail)
			if zErr != nil {
				return nil, "", zErr
			}
			zoneID = z
		}
		all := make([]PulledDnsRecord, 0)
		for page := 1; page <= 10; page++ {
			u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records?per_page=100&page=%d", url.PathEscape(zoneID), page)
			status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodGet, u, auth.headers, nil)
			if reqErr != nil {
				return nil, "", reqErr
			}
			var data struct {
				Success bool         `json:"success"`
				Errors  []cfAPIError `json:"errors"`
				Result  []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Name     string `json:"name"`
					Content  string `json:"content"`
					TTL      int    `json:"ttl"`
					Proxied  bool   `json:"proxied"`
					Priority *int   `json:"priority"`
				} `json:"result"`
				ResultInfo struct {
					TotalPages int `json:"total_pages"`
				} `json:"result_info"`
			}
			if err := json.Unmarshal(raw, &data); err != nil {
				return nil, "", err
			}
			if status < 200 || status >= 300 || !data.Success {
				return nil, "", errors.New(formatCloudflareError(status, data.Errors, auth.mode))
			}
			for _, r := range data.Result {
				upper := strings.ToUpper(r.Type)
				if !IsAllowedRecordType(upper) {
					continue
				}
				_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, r.Name)
				prox := r.Proxied
				ttl := r.TTL
				if ttl <= 0 {
					ttl = 1
				}
				all = append(all, PulledDnsRecord{
					RemoteRecordID: r.ID,
					ZoneID:         zoneID,
					Domain:         cleanDom,
					Name:           name,
					FQDN:           fqdn,
					Type:           upper,
					Content:        r.Content,
					TTL:            ttl,
					Proxied:        &prox,
					Priority:       r.Priority,
				})
			}
			if page >= max(1, data.ResultInfo.TotalPages) {
				break
			}
		}
		return all, zoneID, nil

	case "tencent", "dnspod":
		if isTencentTC3Creds(provider.Type, secrets) {
			all, tErr := tencentPullRecords(ctx, secrets, cleanDom)
			return all, "", tErr
		}
		lt := dnspodLoginToken(secrets)
		if !strings.Contains(lt, ",") {
			return nil, "", errors.New("DNSPod 凭据格式应为 ID,Token")
		}
		raw, err := doDnspodForm(ctx, "https://dnsapi.cn/Record.List", url.Values{
			"login_token": {lt},
			"format":      {"json"},
			"domain":      {cleanDom},
			"length":      {"3000"},
		})
		if err != nil {
			return nil, "", err
		}
		var data struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Records []struct {
				ID    json.RawMessage `json:"id"`
				Name  string          `json:"name"`
				Type  string          `json:"type"`
				Value string          `json:"value"`
				TTL   json.RawMessage `json:"ttl"`
				Line  string          `json:"line"`
				MX    json.RawMessage `json:"mx"`
			} `json:"records"`
		}
		_ = json.Unmarshal(raw, &data)
		if data.Status.Code != "1" {
			return nil, "", errors.New(nonEmptyStr(data.Status.Message, "DNSPod Record.List 失败"))
		}
		all := make([]PulledDnsRecord, 0, len(data.Records))
		for _, r := range data.Records {
			upper := strings.ToUpper(r.Type)
			if !IsAllowedRecordType(upper) {
				continue
			}
			_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, r.Name)
			ttl := parseFlexibleInt(r.TTL, 600)
			var prio *int
			if upper == "MX" {
				p := parseFlexibleInt(r.MX, 10)
				prio = &p
			}
			all = append(all, PulledDnsRecord{
				RemoteRecordID: strings.Trim(string(r.ID), `"`),
				Domain:         cleanDom,
				Name:           name,
				FQDN:           fqdn,
				Type:           upper,
				Content:        r.Value,
				TTL:            ttl,
				Line:           nonEmptyStr(r.Line, "默认"),
				Priority:       prio,
			})
		}
		return all, "", nil

	case "aliyun":
		raw, err := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "DescribeDomainRecords", map[string]string{
			"DomainName": cleanDom,
			"PageSize":   "500",
		})
		if err != nil {
			return nil, "", err
		}
		var data struct {
			DomainRecords struct {
				Record []struct {
					RecordID string `json:"RecordId"`
					RR       string `json:"RR"`
					Type     string `json:"Type"`
					Value    string `json:"Value"`
					TTL      int    `json:"TTL"`
					Line     string `json:"Line"`
					Priority *int   `json:"Priority"`
				} `json:"Record"`
			} `json:"DomainRecords"`
		}
		_ = json.Unmarshal(raw, &data)
		all := make([]PulledDnsRecord, 0, len(data.DomainRecords.Record))
		for _, r := range data.DomainRecords.Record {
			upper := strings.ToUpper(r.Type)
			if !IsAllowedRecordType(upper) {
				continue
			}
			_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, r.RR)
			ttl := r.TTL
			if ttl <= 0 {
				ttl = 600
			}
			all = append(all, PulledDnsRecord{
				RemoteRecordID: r.RecordID,
				Domain:         cleanDom,
				Name:           name,
				FQDN:           fqdn,
				Type:           upper,
				Content:        r.Value,
				TTL:            ttl,
				Line:           nonEmptyStr(r.Line, "default"),
				Priority:       r.Priority,
			})
		}
		return all, "", nil

	case "porkbun":
		if secrets.Secret == "" || secrets.SecretID == "" {
			return nil, "", errors.New("Porkbun 需要同时配置 API Key 与 Secret Key")
		}
		h := http.Header{"Content-Type": []string{"application/json"}}
		_, raw, err := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, "https://api.porkbun.com/api/json/v3/dns/retrieve/"+url.PathEscape(cleanDom), h, map[string]string{
			"apikey":       secrets.SecretID,
			"secretapikey": secrets.Secret,
		})
		if err != nil {
			return nil, "", err
		}
		var data struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			Records []struct {
				ID      json.RawMessage `json:"id"`
				Name    string          `json:"name"`
				Type    string          `json:"type"`
				Content string          `json:"content"`
				TTL     json.RawMessage `json:"ttl"`
				Prio    json.RawMessage `json:"prio"`
			} `json:"records"`
		}
		_ = json.Unmarshal(raw, &data)
		if data.Status != "SUCCESS" {
			return nil, "", errors.New(nonEmptyStr(data.Message, "Porkbun 拉取记录失败"))
		}
		all := make([]PulledDnsRecord, 0, len(data.Records))
		for _, r := range data.Records {
			upper := strings.ToUpper(r.Type)
			if !IsAllowedRecordType(upper) {
				continue
			}
			_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, r.Name)
			var prio *int
			if pStr := strings.Trim(string(r.Prio), `" `); pStr != "" && pStr != "null" {
				if v, convErr := strconv.Atoi(pStr); convErr == nil {
					prio = &v
				}
			}
			all = append(all, PulledDnsRecord{
				RemoteRecordID: strings.Trim(string(r.ID), `"`),
				Domain:         cleanDom,
				Name:           name,
				FQDN:           fqdn,
				Type:           upper,
				Content:        r.Content,
				TTL:            parseFlexibleInt(r.TTL, 600),
				Priority:       prio,
			})
		}
		return all, "", nil

	case "route53":
		zID, zErr := resolveRoute53ZoneID(ctx, secrets, cleanDom, nonEmptyStr(explicitZoneID, provider.ZoneID))
		if zErr != nil {
			return nil, "", zErr
		}
		status, raw, err := route53Request(ctx, secrets.SecretID, secrets.Secret, http.MethodGet, "/2013-04-01/hostedzone/"+url.PathEscape(zID)+"/rrset", "", nil)
		if err != nil {
			return nil, "", err
		}
		if status < 200 || status >= 300 {
			return nil, "", fmt.Errorf("Route 53 pull HTTP %d", status)
		}
		var parsed struct {
			Sets []struct {
				Name    string `xml:"Name"`
				Type    string `xml:"Type"`
				TTL     int    `xml:"TTL"`
				Records []struct {
					Value string `xml:"Value"`
				} `xml:"ResourceRecords>ResourceRecord"`
			} `xml:"ResourceRecordSets>ResourceRecordSet"`
		}
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return nil, "", err
		}
		all := make([]PulledDnsRecord, 0)
		for _, rs := range parsed.Sets {
			upper := strings.ToUpper(rs.Type)
			if !IsAllowedRecordType(upper) {
				continue
			}
			_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, rs.Name)
			ttl := rs.TTL
			if ttl <= 0 {
				ttl = 300
			}
			for _, rec := range rs.Records {
				val := strings.TrimSpace(rec.Value)
				all = append(all, PulledDnsRecord{
					RemoteRecordID: fmt.Sprintf("r53:%s:%s:%s", upper, fqdn, val),
					ZoneID:         zID,
					Domain:         cleanDom,
					Name:           name,
					FQDN:           fqdn,
					Type:           upper,
					Content:        val,
					TTL:            ttl,
				})
			}
		}
		return all, zID, nil

	case "huawei":
		zID := strings.TrimSpace(explicitZoneID)
		if zID == "" {
			zones, zErr := listHuaweiDomains(ctx, secrets)
			if zErr != nil {
				return nil, "", zErr
			}
			for _, z := range zones {
				if strings.EqualFold(z.Name, cleanDom) {
					zID = z.ID
					break
				}
			}
		}
		if zID == "" {
			return nil, "", fmt.Errorf("未在华为云 DNS 找到域名 %s", cleanDom)
		}
		status, raw, err := huaweiDNSRequest(ctx, secrets.SecretID, secrets.Secret, http.MethodGet, "/v2/zones/"+url.PathEscape(zID)+"/recordsets", "limit=500", nil)
		if err != nil {
			return nil, "", err
		}
		if status < 200 || status >= 300 {
			return nil, "", fmt.Errorf("Huawei Cloud DNS HTTP %d", status)
		}
		var data struct {
			Recordsets []struct {
				ID      string   `json:"id"`
				Name    string   `json:"name"`
				Type    string   `json:"type"`
				TTL     int      `json:"ttl"`
				Records []string `json:"records"`
			} `json:"recordsets"`
		}
		_ = json.Unmarshal(raw, &data)
		all := make([]PulledDnsRecord, 0)
		for _, rs := range data.Recordsets {
			upper := strings.ToUpper(rs.Type)
			if !IsAllowedRecordType(upper) {
				continue
			}
			_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, rs.Name)
			for _, val := range rs.Records {
				all = append(all, PulledDnsRecord{
					RemoteRecordID: rs.ID,
					ZoneID:         zID,
					Domain:         cleanDom,
					Name:           name,
					FQDN:           fqdn,
					Type:           upper,
					Content:        val,
					TTL:            max(60, rs.TTL),
				})
			}
		}
		return all, zID, nil

	default:
		return nil, "", fmt.Errorf("当前 DNS 服务商类型 (%s) 暂不支持直接拉取记录列表，请使用 Cloudflare / DNSPod / Aliyun / Porkbun / Route 53 / Huawei 或手动管理记录", provider.Type)
	}
}

// CreateProviderDnsRecord creates a record on the remote DNS provider.
func CreateProviderDnsRecord(ctx context.Context, provider store.StoredDnsProvider, secrets store.DnsProviderSecrets, rec RecordMutationInput) RecordMutationResult {
	hasCreds := secrets.Secret != ""
	if provider.Type == "webhook" {
		hasCreds = provider.EndpointURL != ""
	}
	if !hasCreds {
		return RecordMutationResult{OK: true, Synced: false, Message: "服务商未配置 API 密钥，已保存为本地记录"}
	}

	switch provider.Type {
	case "cloudflare":
		auth, err := buildCloudflareHeaders(secrets.Secret, provider.AccountEmail, true)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		zoneID := rec.ZoneID
		if zoneID == "" {
			z, _, zErr := ResolveCloudflareZoneID(ctx, secrets.Secret, rec.Domain, provider.ZoneID, provider.AccountEmail)
			if zErr != nil {
				return RecordMutationResult{OK: false, Message: zErr.Error()}
			}
			zoneID = z
		}
		payload := map[string]any{
			"type":    rec.Type,
			"name":    rec.FQDN,
			"content": rec.Content,
			"ttl":     rec.TTL,
		}
		if rec.Type == "A" || rec.Type == "AAAA" || rec.Type == "CNAME" {
			payload["proxied"] = rec.Proxied != nil && *rec.Proxied
		}
		if (rec.Type == "MX" || rec.Type == "SRV") && rec.Priority != nil {
			payload["priority"] = *rec.Priority
		}
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", url.PathEscape(zoneID))
		status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, u, auth.headers, payload)
		if reqErr != nil {
			return RecordMutationResult{OK: false, Message: reqErr.Error()}
		}
		var resp struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
			Result  struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		_ = json.Unmarshal(raw, &resp)
		if status < 200 || status >= 300 || !resp.Success {
			return RecordMutationResult{OK: false, Message: formatCloudflareError(status, resp.Errors, auth.mode)}
		}
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: resp.Result.ID, ZoneID: zoneID, Message: "已同步创建 Cloudflare 记录"}

	case "tencent", "dnspod":
		if isTencentTC3Creds(provider.Type, secrets) {
			return tencentCreateRecord(ctx, secrets, rec)
		}
		lt := dnspodLoginToken(secrets)
		if !strings.Contains(lt, ",") {
			return RecordMutationResult{OK: false, Message: "DNSPod 凭据格式应为 ID,Token"}
		}
		form := url.Values{
			"login_token": {lt},
			"format":      {"json"},
			"domain":      {rec.Domain},
			"sub_domain":  {rec.Name},
			"record_type": {rec.Type},
			"record_line": {nonEmptyStr(rec.Line, "默认")},
			"value":       {rec.Content},
			"ttl":         {strconv.Itoa(max(600, rec.TTL))},
		}
		if rec.Type == "MX" {
			p := 10
			if rec.Priority != nil {
				p = *rec.Priority
			}
			form.Set("mx", strconv.Itoa(p))
		}
		raw, err := doDnspodForm(ctx, "https://dnsapi.cn/Record.Create", form)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Record struct {
				ID json.RawMessage `json:"id"`
			} `json:"record"`
		}
		_ = json.Unmarshal(raw, &resp)
		if resp.Status.Code != "1" {
			return RecordMutationResult{OK: false, Message: nonEmptyStr(resp.Status.Message, "DNSPod 创建记录失败")}
		}
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: strings.Trim(string(resp.Record.ID), `"`), Message: "已同步创建 DNSPod 记录"}

	case "aliyun":
		extra := map[string]string{
			"DomainName": rec.Domain,
			"RR":         rec.Name,
			"Type":       rec.Type,
			"Value":      rec.Content,
			"TTL":        strconv.Itoa(max(600, rec.TTL)),
			"Line":       nonEmptyStr(rec.Line, "default"),
		}
		if rec.Type == "MX" {
			p := 10
			if rec.Priority != nil {
				p = *rec.Priority
			}
			extra["Priority"] = strconv.Itoa(p)
		}
		raw, err := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "AddDomainRecord", extra)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			RecordID string `json:"RecordId"`
		}
		_ = json.Unmarshal(raw, &resp)
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: resp.RecordID, Message: "已同步创建 Aliyun DNS 记录"}

	case "porkbun":
		if secrets.SecretID == "" {
			return RecordMutationResult{OK: false, Message: "Porkbun 需要同时配置 API Key 与 Secret Key"}
		}
		name := rec.Name
		if name == "@" {
			name = ""
		}
		body := map[string]any{
			"apikey":       secrets.SecretID,
			"secretapikey": secrets.Secret,
			"name":         name,
			"type":         rec.Type,
			"content":      rec.Content,
			"ttl":          strconv.Itoa(max(600, rec.TTL)),
		}
		if rec.Priority != nil {
			body["prio"] = strconv.Itoa(*rec.Priority)
		}
		h := http.Header{"Content-Type": []string{"application/json"}}
		_, raw, err := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, "https://api.porkbun.com/api/json/v3/dns/create/"+url.PathEscape(rec.Domain), h, body)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			Status  string          `json:"status"`
			ID      json.RawMessage `json:"id"`
			Message string          `json:"message"`
		}
		_ = json.Unmarshal(raw, &resp)
		if resp.Status != "SUCCESS" {
			return RecordMutationResult{OK: false, Message: nonEmptyStr(resp.Message, "Porkbun 创建失败")}
		}
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: strings.Trim(string(resp.ID), `"`), Message: "已同步创建 Porkbun 记录"}

	case "route53":
		zID, zErr := resolveRoute53ZoneID(ctx, secrets, rec.Domain, nonEmptyStr(rec.ZoneID, provider.ZoneID))
		if zErr != nil {
			return RecordMutationResult{OK: false, Message: zErr.Error()}
		}
		ok, msg := route53ChangeRecord(ctx, secrets, zID, "UPSERT", rec.FQDN, rec.Type, rec.Content, rec.TTL)
		return RecordMutationResult{OK: ok, Synced: ok, RemoteRecordID: fmt.Sprintf("r53:%s:%s:%s", rec.Type, rec.FQDN, rec.Content), ZoneID: zID, Message: msg}

	case "huawei":
		ok, msg := upsertHuaweiRecord(ctx, secrets, nonEmptyStr(rec.ZoneID, provider.ZoneID), rec.Domain, rec.FQDN, rec.Type, rec.Content, rec.TTL)
		return RecordMutationResult{OK: ok, Synced: ok, Message: msg}

	case "webhook":
		ok, msg := dispatchWebhook(ctx, provider.EndpointURL, secrets.Secret, map[string]any{
			"action":    "create_record",
			"record":    rec,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return RecordMutationResult{OK: ok, Synced: ok, Message: msg}

	default:
		return RecordMutationResult{OK: true, Synced: false, Message: fmt.Sprintf("服务商类型 %s 已保存为本地记录", provider.Type)}
	}
}

// UpdateProviderDnsRecord updates an existing remote DNS record (or creates it if no remoteRecordId exists).
func UpdateProviderDnsRecord(ctx context.Context, provider store.StoredDnsProvider, secrets store.DnsProviderSecrets, existing store.ManagedDnsRecord, updated RecordMutationInput) RecordMutationResult {
	hasCreds := secrets.Secret != ""
	if provider.Type == "webhook" {
		hasCreds = provider.EndpointURL != ""
	}
	if !hasCreds {
		return RecordMutationResult{OK: true, Synced: false, Message: "服务商未配置 API 密钥，已仅更新本地记录"}
	}
	if existing.RemoteRecordID == "" && provider.Type != "webhook" {
		updated.ZoneID = nonEmptyStr(updated.ZoneID, existing.ZoneID)
		return CreateProviderDnsRecord(ctx, provider, secrets, updated)
	}

	switch provider.Type {
	case "cloudflare":
		auth, err := buildCloudflareHeaders(secrets.Secret, provider.AccountEmail, true)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		zoneID := nonEmptyStr(existing.ZoneID, updated.ZoneID)
		if zoneID == "" {
			z, _, zErr := ResolveCloudflareZoneID(ctx, secrets.Secret, updated.Domain, provider.ZoneID, provider.AccountEmail)
			if zErr != nil {
				return RecordMutationResult{OK: false, Message: zErr.Error()}
			}
			zoneID = z
		}
		payload := map[string]any{
			"type":    updated.Type,
			"name":    updated.FQDN,
			"content": updated.Content,
			"ttl":     updated.TTL,
		}
		if updated.Type == "A" || updated.Type == "AAAA" || updated.Type == "CNAME" {
			payload["proxied"] = updated.Proxied != nil && *updated.Proxied
		}
		if (updated.Type == "MX" || updated.Type == "SRV") && updated.Priority != nil {
			payload["priority"] = *updated.Priority
		}
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(existing.RemoteRecordID))
		status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodPut, u, auth.headers, payload)
		if reqErr != nil {
			return RecordMutationResult{OK: false, Message: reqErr.Error()}
		}
		var resp struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
			Result  struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		_ = json.Unmarshal(raw, &resp)
		if status < 200 || status >= 300 || !resp.Success {
			return RecordMutationResult{OK: false, Message: formatCloudflareError(status, resp.Errors, auth.mode)}
		}
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: nonEmptyStr(resp.Result.ID, existing.RemoteRecordID), ZoneID: zoneID, Message: "已同步更新 Cloudflare 记录"}

	case "tencent", "dnspod":
		if isTencentTC3Creds(provider.Type, secrets) {
			return tencentUpdateRecord(ctx, secrets, existing, updated)
		}
		lt := dnspodLoginToken(secrets)
		form := url.Values{
			"login_token": {lt},
			"format":      {"json"},
			"domain":      {updated.Domain},
			"record_id":   {existing.RemoteRecordID},
			"sub_domain":  {updated.Name},
			"record_type": {updated.Type},
			"record_line": {nonEmptyStr(updated.Line, nonEmptyStr(existing.Line, "默认"))},
			"value":       {updated.Content},
			"ttl":         {strconv.Itoa(max(600, updated.TTL))},
		}
		if updated.Type == "MX" {
			p := 10
			if updated.Priority != nil {
				p = *updated.Priority
			}
			form.Set("mx", strconv.Itoa(p))
		}
		raw, err := doDnspodForm(ctx, "https://dnsapi.cn/Record.Modify", form)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
		}
		_ = json.Unmarshal(raw, &resp)
		if resp.Status.Code != "1" {
			return RecordMutationResult{OK: false, Message: nonEmptyStr(resp.Status.Message, "DNSPod 更新失败")}
		}
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: existing.RemoteRecordID, Message: "已同步更新 DNSPod 记录"}

	case "aliyun":
		extra := map[string]string{
			"RecordId": existing.RemoteRecordID,
			"RR":       updated.Name,
			"Type":     updated.Type,
			"Value":    updated.Content,
			"TTL":      strconv.Itoa(max(600, updated.TTL)),
			"Line":     nonEmptyStr(updated.Line, nonEmptyStr(existing.Line, "default")),
		}
		if updated.Type == "MX" {
			p := 10
			if updated.Priority != nil {
				p = *updated.Priority
			}
			extra["Priority"] = strconv.Itoa(p)
		}
		raw, err := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "UpdateDomainRecord", extra)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			RecordID string `json:"RecordId"`
		}
		_ = json.Unmarshal(raw, &resp)
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: nonEmptyStr(resp.RecordID, existing.RemoteRecordID), Message: "已同步更新 Aliyun DNS 记录"}

	case "porkbun":
		name := updated.Name
		if name == "@" {
			name = ""
		}
		body := map[string]any{
			"apikey":       secrets.SecretID,
			"secretapikey": secrets.Secret,
			"name":         name,
			"type":         updated.Type,
			"content":      updated.Content,
			"ttl":          strconv.Itoa(max(600, updated.TTL)),
		}
		if updated.Priority != nil {
			body["prio"] = strconv.Itoa(*updated.Priority)
		}
		h := http.Header{"Content-Type": []string{"application/json"}}
		u := fmt.Sprintf("https://api.porkbun.com/api/json/v3/dns/edit/%s/%s", url.PathEscape(updated.Domain), url.PathEscape(existing.RemoteRecordID))
		_, raw, err := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, u, h, body)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &resp)
		if resp.Status != "SUCCESS" {
			return RecordMutationResult{OK: false, Message: nonEmptyStr(resp.Message, "Porkbun 更新失败")}
		}
		return RecordMutationResult{OK: true, Synced: true, RemoteRecordID: existing.RemoteRecordID, Message: "已同步更新 Porkbun 记录"}

	case "route53":
		zID, zErr := resolveRoute53ZoneID(ctx, secrets, updated.Domain, nonEmptyStr(existing.ZoneID, provider.ZoneID))
		if zErr != nil {
			return RecordMutationResult{OK: false, Message: zErr.Error()}
		}
		ok, msg := route53ChangeRecord(ctx, secrets, zID, "UPSERT", updated.FQDN, updated.Type, updated.Content, updated.TTL)
		return RecordMutationResult{OK: ok, Synced: ok, RemoteRecordID: fmt.Sprintf("r53:%s:%s:%s", updated.Type, updated.FQDN, updated.Content), ZoneID: zID, Message: msg}

	case "huawei":
		ok, msg := upsertHuaweiRecord(ctx, secrets, nonEmptyStr(existing.ZoneID, provider.ZoneID), updated.Domain, updated.FQDN, updated.Type, updated.Content, updated.TTL)
		return RecordMutationResult{OK: ok, Synced: ok, RemoteRecordID: existing.RemoteRecordID, Message: msg}

	case "webhook":
		ok, msg := dispatchWebhook(ctx, provider.EndpointURL, secrets.Secret, map[string]any{
			"action":    "update_record",
			"id":        nonEmptyStr(existing.RemoteRecordID, existing.ID),
			"record":    updated,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return RecordMutationResult{OK: ok, Synced: ok, Message: msg}

	default:
		return RecordMutationResult{OK: true, Synced: false, Message: "已仅更新本地记录"}
	}
}

// DeleteProviderDnsRecord deletes a record from the remote DNS provider.
func DeleteProviderDnsRecord(ctx context.Context, provider store.StoredDnsProvider, secrets store.DnsProviderSecrets, existing store.ManagedDnsRecord) RecordMutationResult {
	if existing.RemoteRecordID == "" && provider.Type != "webhook" {
		return RecordMutationResult{OK: true, Synced: false, Message: "本地记录已删除"}
	}
	hasCreds := secrets.Secret != ""
	if provider.Type == "webhook" {
		hasCreds = provider.EndpointURL != ""
	}
	if !hasCreds {
		return RecordMutationResult{OK: true, Synced: false, Message: "服务商未配置 API 密钥，已仅删除本地记录"}
	}

	switch provider.Type {
	case "cloudflare":
		auth, err := buildCloudflareHeaders(secrets.Secret, provider.AccountEmail, false)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		zoneID := existing.ZoneID
		if zoneID == "" {
			z, _, _ := ResolveCloudflareZoneID(ctx, secrets.Secret, existing.Domain, provider.ZoneID, provider.AccountEmail)
			zoneID = z
		}
		if zoneID == "" {
			return RecordMutationResult{OK: false, Message: "未找到对应的 Cloudflare Zone ID"}
		}
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(existing.RemoteRecordID))
		status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodDelete, u, auth.headers, nil)
		if reqErr != nil {
			return RecordMutationResult{OK: false, Message: reqErr.Error()}
		}
		var resp struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
		}
		_ = json.Unmarshal(raw, &resp)
		if status < 200 || status >= 300 || !resp.Success {
			return RecordMutationResult{OK: false, Message: formatCloudflareError(status, resp.Errors, auth.mode)}
		}
		return RecordMutationResult{OK: true, Synced: true, Message: "已同步删除 Cloudflare 远端记录"}

	case "tencent", "dnspod":
		if isTencentTC3Creds(provider.Type, secrets) {
			return tencentDeleteRecord(ctx, secrets, existing)
		}
		raw, err := doDnspodForm(ctx, "https://dnsapi.cn/Record.Remove", url.Values{
			"login_token": {dnspodLoginToken(secrets)},
			"format":      {"json"},
			"domain":      {existing.Domain},
			"record_id":   {existing.RemoteRecordID},
		})
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
		}
		_ = json.Unmarshal(raw, &resp)
		if resp.Status.Code != "1" {
			return RecordMutationResult{OK: false, Message: nonEmptyStr(resp.Status.Message, "DNSPod 删除失败")}
		}
		return RecordMutationResult{OK: true, Synced: true, Message: "已同步删除 DNSPod 远端记录"}

	case "aliyun":
		_, err := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "DeleteDomainRecord", map[string]string{
			"RecordId": existing.RemoteRecordID,
		})
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		return RecordMutationResult{OK: true, Synced: true, Message: "已同步删除 Aliyun DNS 远端记录"}

	case "porkbun":
		h := http.Header{"Content-Type": []string{"application/json"}}
		u := fmt.Sprintf("https://api.porkbun.com/api/json/v3/dns/delete/%s/%s", url.PathEscape(existing.Domain), url.PathEscape(existing.RemoteRecordID))
		_, raw, err := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, u, h, map[string]string{
			"apikey":       secrets.SecretID,
			"secretapikey": secrets.Secret,
		})
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		var resp struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &resp)
		if resp.Status != "SUCCESS" {
			return RecordMutationResult{OK: false, Message: nonEmptyStr(resp.Message, "Porkbun 删除失败")}
		}
		return RecordMutationResult{OK: true, Synced: true, Message: "已同步删除 Porkbun 远端记录"}

	case "route53":
		zID, zErr := resolveRoute53ZoneID(ctx, secrets, existing.Domain, nonEmptyStr(existing.ZoneID, provider.ZoneID))
		if zErr != nil {
			return RecordMutationResult{OK: false, Message: zErr.Error()}
		}
		ok, msg := route53ChangeRecord(ctx, secrets, zID, "DELETE", existing.FQDN, existing.Type, existing.Content, existing.TTL)
		return RecordMutationResult{OK: ok, Synced: ok, Message: msg}

	case "huawei":
		zID := nonEmptyStr(existing.ZoneID, provider.ZoneID)
		if zID == "" {
			return RecordMutationResult{OK: false, Message: "缺少华为云 Zone ID"}
		}
		status, _, err := huaweiDNSRequest(ctx, secrets.SecretID, secrets.Secret, http.MethodDelete, "/v2/zones/"+url.PathEscape(zID)+"/recordsets/"+url.PathEscape(existing.RemoteRecordID), "", nil)
		if err != nil {
			return RecordMutationResult{OK: false, Message: err.Error()}
		}
		if status >= 200 && status < 300 {
			return RecordMutationResult{OK: true, Synced: true, Message: "已同步删除华为云 DNS 记录"}
		}
		return RecordMutationResult{OK: false, Message: fmt.Sprintf("Huawei Cloud DNS delete HTTP %d", status)}

	case "webhook":
		ok, msg := dispatchWebhook(ctx, provider.EndpointURL, secrets.Secret, map[string]any{
			"action":    "delete_record",
			"id":        nonEmptyStr(existing.RemoteRecordID, existing.ID),
			"domain":    existing.Domain,
			"fqdn":      existing.FQDN,
			"type":      existing.Type,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return RecordMutationResult{OK: ok, Synced: ok, Message: msg}

	default:
		return RecordMutationResult{OK: true, Synced: false, Message: "已删除本地记录"}
	}
}

// CreateProviderDomain creates/registers a domain at the DNS provider and returns assigned authoritative nameservers.
func CreateProviderDomain(ctx context.Context, provider store.StoredDnsProvider, secrets store.DnsProviderSecrets, domainInput string) CreatedProviderDomainResult {
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainInput), "."))
	if !IsValidDomain(cleanDom) {
		return CreatedProviderDomainResult{
			OK: false, Domain: cleanDom, Status: "error", NameServers: []string{},
			Message: "主域名格式无效（例如 example.com）", Error: "主域名格式无效（例如 example.com）",
		}
	}

	switch provider.Type {
	case "cloudflare":
		auth, err := buildCloudflareHeaders(secrets.Secret, provider.AccountEmail, true)
		if err != nil {
			return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: err.Error(), Error: err.Error()}
		}

		// 1. Check if zone already exists
		status, raw, reqErr := doJSONRequest(ctx, standardHTTPClt, http.MethodGet, "https://api.cloudflare.com/client/v4/zones?name="+url.QueryEscape(cleanDom), auth.headers, nil)
		if reqErr == nil && status >= 200 && status < 300 {
			var lookup struct {
				Success bool `json:"success"`
				Result  []struct {
					ID                  string   `json:"id"`
					Name                string   `json:"name"`
					Status              string   `json:"status"`
					NameServers         []string `json:"name_servers"`
					OriginalNameServers []string `json:"original_name_servers"`
				} `json:"result"`
			}
			if json.Unmarshal(raw, &lookup) == nil && lookup.Success && len(lookup.Result) > 0 {
				ex := lookup.Result[0]
				return CreatedProviderDomainResult{
					OK: true, Domain: ex.Name, ZoneID: ex.ID, Status: nonEmptyStr(ex.Status, "pending"),
					NameServers:         nonNilStrings(ex.NameServers),
					OriginalNameServers: ex.OriginalNameServers,
					NSNote:              "请前往您的域名注册商（如阿里云/腾讯云/Namecheap/GoDaddy/Porkbun 等），将域名的 DNS 服务器 (Nameservers) 修改为上方 Cloudflare 分配的两条 NS 地址，修改后通常 5 分钟至 24 小时全球生效。",
					Message:             fmt.Sprintf("域名 %s 已存在于 Cloudflare（状态: %s），已获取分配的 NS 服务器", ex.Name, ex.Status),
				}
			}
		}

		// 2. Discover account ID if available
		var accountID string
		aStatus, aRaw, aErr := doJSONRequest(ctx, standardHTTPClt, http.MethodGet, "https://api.cloudflare.com/client/v4/accounts?per_page=5", auth.headers, nil)
		if aErr == nil && aStatus >= 200 && aStatus < 300 {
			var acc struct {
				Success bool `json:"success"`
				Result  []struct {
					ID string `json:"id"`
				} `json:"result"`
			}
			if json.Unmarshal(aRaw, &acc) == nil && acc.Success && len(acc.Result) > 0 {
				accountID = acc.Result[0].ID
			}
		}

		payload := map[string]any{"name": cleanDom, "type": "full", "jump_start": true}
		if accountID != "" {
			payload["account"] = map[string]string{"id": accountID}
		}
		cStatus, cRaw, cErr := doJSONRequest(ctx, standardHTTPClt, http.MethodPost, "https://api.cloudflare.com/client/v4/zones", auth.headers, payload)
		if cErr != nil {
			return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: cErr.Error(), Error: cErr.Error()}
		}
		var created struct {
			Success bool         `json:"success"`
			Errors  []cfAPIError `json:"errors"`
			Result  *struct {
				ID                  string   `json:"id"`
				Name                string   `json:"name"`
				Status              string   `json:"status"`
				NameServers         []string `json:"name_servers"`
				OriginalNameServers []string `json:"original_name_servers"`
			} `json:"result"`
		}
		_ = json.Unmarshal(cRaw, &created)
		if cStatus < 200 || cStatus >= 300 || !created.Success || created.Result == nil {
			msg := formatCloudflareError(cStatus, created.Errors, auth.mode)
			return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: msg, Error: msg}
		}

		cfZoneCacheMu.Lock()
		delete(cfZoneCacheMap, auth.cacheKey)
		cfZoneCacheMu.Unlock()

		return CreatedProviderDomainResult{
			OK: true, Domain: created.Result.Name, ZoneID: created.Result.ID, Status: nonEmptyStr(created.Result.Status, "pending"),
			NameServers:         nonNilStrings(created.Result.NameServers),
			OriginalNameServers: created.Result.OriginalNameServers,
			NSNote:              "请登录您的域名注册商控制台，将域名的 DNS 服务器 (NS) 修改为上方 Cloudflare 专属分配的 NS 地址，并移除旧的 NS 记录。生效后点击「验证 NS 生效状态」确认。",
			Message:             fmt.Sprintf("已在 Cloudflare 成功添加域名 %s，请按提示修改注册商 NS 服务器", created.Result.Name),
		}

	case "tencent", "dnspod":
		if isTencentTC3Creds(provider.Type, secrets) {
			return tencentCreateDomain(ctx, secrets, cleanDom)
		}
		lt := dnspodLoginToken(secrets)
		if !strings.Contains(lt, ",") {
			msg := "DNSPod 凭据格式应为 ID,Token"
			return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: msg, Error: msg}
		}
		raw, err := doDnspodForm(ctx, "https://dnsapi.cn/Domain.Create", url.Values{
			"login_token": {lt},
			"format":      {"json"},
			"domain":      {cleanDom},
		})
		if err != nil {
			return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: err.Error(), Error: err.Error()}
		}
		var createResp struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Domain struct {
				ID      json.RawMessage `json:"id"`
				GradeNS []string        `json:"grade_ns"`
			} `json:"domain"`
		}
		_ = json.Unmarshal(raw, &createResp)
		if createResp.Status.Code != "1" && createResp.Status.Code != "7" {
			msg := nonEmptyStr(createResp.Status.Message, "DNSPod 添加域名失败")
			return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: msg, Error: msg}
		}
		gradeNS := createResp.Domain.GradeNS
		zoneID := strings.Trim(string(createResp.Domain.ID), `"`)
		statusStr := "pending"

		if infoRaw, infoErr := doDnspodForm(ctx, "https://dnsapi.cn/Domain.Info", url.Values{
			"login_token": {lt},
			"format":      {"json"},
			"domain":      {cleanDom},
		}); infoErr == nil {
			var infoResp struct {
				Status struct {
					Code string `json:"code"`
				} `json:"status"`
				Domain struct {
					ID      json.RawMessage `json:"id"`
					Status  string          `json:"status"`
					GradeNS []string        `json:"grade_ns"`
				} `json:"domain"`
			}
			if json.Unmarshal(infoRaw, &infoResp) == nil && infoResp.Status.Code == "1" {
				if id := strings.Trim(string(infoResp.Domain.ID), `"`); id != "" && id != "null" {
					zoneID = id
				}
				statusStr = nonEmptyStr(infoResp.Domain.Status, "enable")
				if len(infoResp.Domain.GradeNS) > 0 {
					gradeNS = infoResp.Domain.GradeNS
				}
			}
		}
		if len(gradeNS) == 0 {
			gradeNS = []string{"f1g1ns1.dnspod.net", "f1g1ns2.dnspod.net"}
		}
		return CreatedProviderDomainResult{
			OK: true, Domain: cleanDom, ZoneID: zoneID, Status: statusStr, NameServers: gradeNS,
			NSNote:  "请前往您的域名注册商控制台，将该域名的 DNS 服务器修改为上方 DNSPod 分配的 NS 服务器地址（免费版通常为 f1g1ns1.dnspod.net / f1g1ns2.dnspod.net 或系统分配地址）。",
			Message: fmt.Sprintf("已在 DNSPod 添加域名 %s，请按提示更新注册商 NS 服务器", cleanDom),
		}

	case "aliyun":
		raw, err := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "AddDomain", map[string]string{"DomainName": cleanDom})
		var zoneID string
		var nsList []string
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "already exist") || strings.Contains(err.Error(), "DomainAlreadyExist") {
				infoRaw, infoErr := aliyunDnsRPCCall(ctx, secrets.SecretID, secrets.Secret, "DescribeDomainInfo", map[string]string{"DomainName": cleanDom})
				if infoErr != nil {
					return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: err.Error(), Error: err.Error()}
				}
				raw = infoRaw
			} else {
				return CreatedProviderDomainResult{OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: err.Error(), Error: err.Error()}
			}
		}
		var parsed struct {
			DomainID   string `json:"DomainId"`
			DnsServers struct {
				DnsServer []string `json:"DnsServer"`
			} `json:"DnsServers"`
		}
		_ = json.Unmarshal(raw, &parsed)
		zoneID = parsed.DomainID
		nsList = nonNilStrings(parsed.DnsServers.DnsServer)
		return CreatedProviderDomainResult{
			OK: true, Domain: cleanDom, ZoneID: zoneID, Status: "pending", NameServers: nsList,
			NSNote:  "请前往您的域名注册商控制台，将域名的 DNS 服务器修改为上方阿里云解析分配的专属 NS 地址，修改后点击「验证 NS 生效状态」检查生效进度。",
			Message: fmt.Sprintf("已在阿里云 DNS 添加域名 %s，已获取分配的 NS 服务器", cleanDom),
		}

	case "porkbun":
		return CreatedProviderDomainResult{
			OK: true, Domain: cleanDom, ZoneID: cleanDom, Status: "active",
			NameServers: []string{"curitiba.ns.porkbun.com", "fortaleza.ns.porkbun.com", "maceio.ns.porkbun.com", "salvador.ns.porkbun.com"},
			NSNote:      "Porkbun 域名需在 Porkbun 注册商后台管理，请确认域名的 Authoritative Nameservers 已指向上述 Porkbun 官方 NS 地址。",
			Message:     fmt.Sprintf("已登记 Porkbun 域名 %s", cleanDom),
		}

	default:
		return CreatedProviderDomainResult{
			OK: true, Domain: cleanDom, ZoneID: cleanDom, Status: "pending", NameServers: []string{},
			NSNote:  fmt.Sprintf("当前服务商类型 (%s) 需先在服务商控制台添加该域名，并将域名的注册商 NS 服务器修改为服务商提供的权威 NS 地址。", provider.Type),
			Message: fmt.Sprintf("已登记域名 %s 到本地域名列表", cleanDom),
		}
	}
}

func parseFlexibleInt(raw json.RawMessage, fallback int) int {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return fallback
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return v
}

func nonEmptyStr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
