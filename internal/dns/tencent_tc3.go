package dns

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

const (
	tencentDNSPodHost    = "dnspod.tencentcloudapi.com"
	tencentDNSPodService = "dnspod"
	tencentDNSPodVersion = "2021-03-23"
)

// isTencentTC3Creds detects whether a DNS provider entry is using Tencent Cloud CAM API v3 SecretId/SecretKey.
func isTencentTC3Creds(providerType string, secrets store.DnsProviderSecrets) bool {
	if strings.EqualFold(strings.TrimSpace(providerType), "tencent") {
		return true
	}
	return strings.HasPrefix(strings.TrimSpace(secrets.SecretID), "AKID")
}

func tencentDNSPodTC3Call(ctx context.Context, secretID, secretKey, action string, payloadObj any) ([]byte, error) {
	cleanID := strings.TrimSpace(secretID)
	cleanKey := strings.TrimSpace(secretKey)
	if cleanID == "" || cleanKey == "" {
		return nil, errors.New("腾讯云 DNSPod SecretId / SecretKey 未配置")
	}

	if payloadObj == nil {
		payloadObj = map[string]any{}
	}
	payloadBytes, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, err
	}
	hashedPayload := sha256HexBytes(payloadBytes)

	now := time.Now().UTC()
	tsStr := strconv.FormatInt(now.Unix(), 10)
	date := now.Format("2006-01-02")
	contentType := "application/json; charset=utf-8"

	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n", contentType, tencentDNSPodHost, strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := strings.Join([]string{
		"POST",
		"/",
		"",
		canonicalHeaders,
		signedHeaders,
		hashedPayload,
	}, "\n")

	credScope := fmt.Sprintf("%s/%s/tc3_request", date, tencentDNSPodService)
	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		tsStr,
		credScope,
		sha256HexBytes([]byte(canonicalRequest)),
	}, "\n")

	secretDate := hmacSHA256Bytes([]byte("TC3"+cleanKey), date)
	secretService := hmacSHA256Bytes(secretDate, tencentDNSPodService)
	secretSigning := hmacSHA256Bytes(secretService, "tc3_request")
	sig := hex.EncodeToString(hmacSHA256Bytes(secretSigning, stringToSign))

	auth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cleanID, credScope, signedHeaders, sig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tencentDNSPodHost+"/", bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, err
	}
	req.Host = tencentDNSPodHost
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Host", tencentDNSPodHost)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", tencentDNSPodVersion)
	req.Header.Set("X-TC-Timestamp", tsStr)
	req.Header.Set("X-TC-Language", "zh-CN")

	resp, err := standardHTTPClt.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}

	var env struct {
		Response struct {
			RequestID string `json:"RequestId"`
			Error     *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("腾讯云 DNSPod HTTP %d: 响应解析失败", resp.StatusCode)
	}
	if env.Response.Error != nil && env.Response.Error.Code != "" {
		return nil, fmt.Errorf("腾讯云 DNSPod [%s] %s", env.Response.Error.Code, env.Response.Error.Message)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("腾讯云 DNSPod HTTP %d", resp.StatusCode)
	}
	return raw, nil
}

func tencentListDomains(ctx context.Context, secrets store.DnsProviderSecrets) ([]ProviderDomainSummary, error) {
	raw, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "DescribeDomainList", map[string]any{
		"Offset": 0,
		"Limit":  100,
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Response struct {
			DomainList []struct {
				DomainID uint64 `json:"DomainId"`
				Name     string `json:"Name"`
				Status   string `json:"Status"`
			} `json:"DomainList"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	out := make([]ProviderDomainSummary, 0, len(resp.Response.DomainList))
	for _, d := range resp.Response.DomainList {
		out = append(out, ProviderDomainSummary{
			ID:     strconv.FormatUint(d.DomainID, 10),
			Name:   d.Name,
			Status: nonEmptyStr(strings.ToLower(d.Status), "enable"),
		})
	}
	return out, nil
}

func tencentPullRecords(ctx context.Context, secrets store.DnsProviderSecrets, cleanDom string) ([]PulledDnsRecord, error) {
	raw, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "DescribeRecordList", map[string]any{
		"Domain": cleanDom,
		"Offset": 0,
		"Limit":  3000,
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Response struct {
			RecordList []struct {
				RecordID uint64 `json:"RecordId"`
				Name     string `json:"Name"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
				TTL      int    `json:"TTL"`
				Line     string `json:"Line"`
				MX       int    `json:"MX"`
			} `json:"RecordList"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	all := make([]PulledDnsRecord, 0, len(resp.Response.RecordList))
	for _, r := range resp.Response.RecordList {
		upper := strings.ToUpper(r.Type)
		if !IsAllowedRecordType(upper) {
			continue
		}
		_, name, fqdn := NormalizeRecordNameAndFQDN(cleanDom, r.Name)
		ttl := r.TTL
		if ttl <= 0 {
			ttl = 600
		}
		var prio *int
		if upper == "MX" {
			p := r.MX
			if p <= 0 {
				p = 10
			}
			prio = &p
		}
		all = append(all, PulledDnsRecord{
			RemoteRecordID: strconv.FormatUint(r.RecordID, 10),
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
	return all, nil
}

func upsertTencentRecord(ctx context.Context, secrets store.DnsProviderSecrets, domain, subDomain, recType, value string, ttl int, line string) (bool, string) {
	_, sub, _ := NormalizeRecordNameAndFQDN(domain, subDomain)
	if line == "" {
		line = "默认"
	}
	if ttl < 600 {
		ttl = 600
	}

	raw, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "DescribeRecordList", map[string]any{
		"Domain":     domain,
		"Subdomain":  sub,
		"RecordType": recType,
		"Limit":      100,
	})
	if err != nil && !strings.Contains(err.Error(), "NoDataOfRecord") {
		return false, err.Error()
	}

	var listResp struct {
		Response struct {
			RecordList []struct {
				RecordID uint64 `json:"RecordId"`
				Value    string `json:"Value"`
			} `json:"RecordList"`
		} `json:"Response"`
	}
	if err == nil {
		_ = json.Unmarshal(raw, &listResp)
	}

	var existingID uint64
	var existingVal string
	for _, r := range listResp.Response.RecordList {
		if r.Value == value {
			existingID = r.RecordID
			existingVal = r.Value
			break
		}
	}
	if existingID == 0 && len(listResp.Response.RecordList) > 0 {
		existingID = listResp.Response.RecordList[0].RecordID
		existingVal = listResp.Response.RecordList[0].Value
	}
	if existingID != 0 && existingVal == value {
		return true, "腾讯云 DNSPod 记录已是最新"
	}

	payload := map[string]any{
		"Domain":     domain,
		"SubDomain":  sub,
		"RecordType": recType,
		"RecordLine": line,
		"Value":      value,
		"TTL":        ttl,
	}
	action := "CreateRecord"
	if existingID != 0 {
		action = "ModifyRecord"
		payload["RecordId"] = existingID
	}
	if _, mErr := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, action, payload); mErr != nil {
		return false, mErr.Error()
	}
	if existingID != 0 {
		return true, "已通过腾讯云 API v3 更新记录"
	}
	return true, "已通过腾讯云 API v3 创建记录"
}

func tencentCreateRecord(ctx context.Context, secrets store.DnsProviderSecrets, rec RecordMutationInput) RecordMutationResult {
	payload := map[string]any{
		"Domain":     rec.Domain,
		"SubDomain":  rec.Name,
		"RecordType": rec.Type,
		"RecordLine": nonEmptyStr(rec.Line, "默认"),
		"Value":      rec.Content,
		"TTL":        max(600, rec.TTL),
	}
	if rec.Type == "MX" {
		p := 10
		if rec.Priority != nil {
			p = *rec.Priority
		}
		payload["MX"] = p
	}
	raw, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "CreateRecord", payload)
	if err != nil {
		return RecordMutationResult{OK: false, Message: err.Error()}
	}
	var resp struct {
		Response struct {
			RecordID uint64 `json:"RecordId"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(raw, &resp)
	return RecordMutationResult{
		OK:             true,
		Synced:         true,
		RemoteRecordID: strconv.FormatUint(resp.Response.RecordID, 10),
		Message:        "已同步创建腾讯云 DNSPod (API v3) 记录",
	}
}

func tencentUpdateRecord(ctx context.Context, secrets store.DnsProviderSecrets, existing store.ManagedDnsRecord, updated RecordMutationInput) RecordMutationResult {
	recID, err := strconv.ParseUint(strings.TrimSpace(existing.RemoteRecordID), 10, 64)
	if err != nil || recID == 0 {
		return RecordMutationResult{OK: false, Message: "无效的腾讯云 RecordId"}
	}
	payload := map[string]any{
		"Domain":     updated.Domain,
		"RecordId":   recID,
		"SubDomain":  updated.Name,
		"RecordType": updated.Type,
		"RecordLine": nonEmptyStr(updated.Line, nonEmptyStr(existing.Line, "默认")),
		"Value":      updated.Content,
		"TTL":        max(600, updated.TTL),
	}
	if updated.Type == "MX" {
		p := 10
		if updated.Priority != nil {
			p = *updated.Priority
		}
		payload["MX"] = p
	}
	if _, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "ModifyRecord", payload); err != nil {
		return RecordMutationResult{OK: false, Message: err.Error()}
	}
	return RecordMutationResult{
		OK:             true,
		Synced:         true,
		RemoteRecordID: existing.RemoteRecordID,
		Message:        "已同步更新腾讯云 DNSPod (API v3) 记录",
	}
}

func tencentDeleteRecord(ctx context.Context, secrets store.DnsProviderSecrets, existing store.ManagedDnsRecord) RecordMutationResult {
	recID, err := strconv.ParseUint(strings.TrimSpace(existing.RemoteRecordID), 10, 64)
	if err != nil || recID == 0 {
		return RecordMutationResult{OK: false, Message: "无效的腾讯云 RecordId"}
	}
	if _, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "DeleteRecord", map[string]any{
		"Domain":   existing.Domain,
		"RecordId": recID,
	}); err != nil {
		return RecordMutationResult{OK: false, Message: err.Error()}
	}
	return RecordMutationResult{OK: true, Synced: true, Message: "已同步删除腾讯云 DNSPod (API v3) 远端记录"}
}

func tencentCreateDomain(ctx context.Context, secrets store.DnsProviderSecrets, cleanDom string) CreatedProviderDomainResult {
	raw, err := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "CreateDomain", map[string]any{
		"Domain": cleanDom,
	})
	if err != nil && !strings.Contains(err.Error(), "DomainExists") {
		return CreatedProviderDomainResult{
			OK: false, Domain: cleanDom, Status: "error", NameServers: []string{}, Message: err.Error(), Error: err.Error(),
		}
	}
	var createResp struct {
		Response struct {
			DomainInfo struct {
				ID          uint64   `json:"Id"`
				GradeNsList []string `json:"GradeNsList"`
			} `json:"DomainInfo"`
		} `json:"Response"`
	}
	if err == nil {
		_ = json.Unmarshal(raw, &createResp)
	}
	zoneID := ""
	if createResp.Response.DomainInfo.ID > 0 {
		zoneID = strconv.FormatUint(createResp.Response.DomainInfo.ID, 10)
	}
	nsList := createResp.Response.DomainInfo.GradeNsList
	statusStr := "pending"

	if infoRaw, iErr := tencentDNSPodTC3Call(ctx, secrets.SecretID, secrets.Secret, "DescribeDomain", map[string]any{
		"Domain": cleanDom,
	}); iErr == nil {
		var infoResp struct {
			Response struct {
				DomainInfo struct {
					DomainID    uint64   `json:"DomainId"`
					Status      string   `json:"Status"`
					GradeNsList []string `json:"GradeNsList"`
				} `json:"DomainInfo"`
			} `json:"Response"`
		}
		if json.Unmarshal(infoRaw, &infoResp) == nil {
			if infoResp.Response.DomainInfo.DomainID > 0 {
				zoneID = strconv.FormatUint(infoResp.Response.DomainInfo.DomainID, 10)
			}
			statusStr = nonEmptyStr(strings.ToLower(infoResp.Response.DomainInfo.Status), "enable")
			if len(infoResp.Response.DomainInfo.GradeNsList) > 0 {
				nsList = infoResp.Response.DomainInfo.GradeNsList
			}
		}
	}
	if len(nsList) == 0 {
		nsList = []string{"f1g1ns1.dnspod.net", "f1g1ns2.dnspod.net"}
	}
	return CreatedProviderDomainResult{
		OK:          true,
		Domain:      cleanDom,
		ZoneID:      zoneID,
		Status:      statusStr,
		NameServers: nsList,
		NSNote:      "请前往您的域名注册商控制台，将该域名的 DNS 服务器修改为上方腾讯云 DNSPod 分配的 NS 服务器地址。",
		Message:     fmt.Sprintf("已在腾讯云 DNSPod (API v3) 添加域名 %s，请按提示更新注册商 NS 服务器", cleanDom),
	}
}
