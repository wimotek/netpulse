package cloud

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var (
	tencentRegionRegex = regexp.MustCompile(`^(ap|na|eu|sa|me)-[a-z0-9-]+$`)
	tencentArmShapeRe  = regexp.MustCompile(`(?i)^(sr1|arm)`)
)

type tencentAPIError struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

type tencentEnvelope struct {
	Response struct {
		RequestID string           `json:"RequestId"`
		Error     *tencentAPIError `json:"Error"`
	} `json:"Response"`
}

func isTencentLighthouseID(instanceID string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(instanceID)), "lhins-")
}

func tencentServiceMeta(service string) (host, version string, err error) {
	switch service {
	case "cvm":
		return "cvm.tencentcloudapi.com", "2017-03-12", nil
	case "vpc":
		return "vpc.tencentcloudapi.com", "2017-03-12", nil
	case "lighthouse":
		return "lighthouse.tencentcloudapi.com", "2020-03-24", nil
	default:
		return "", "", fmt.Errorf("unsupported Tencent Cloud service: %s", service)
	}
}

func tencentTC3Request(ctx context.Context, service, region, secretID, secretKey, action string, payloadObj any) ([]byte, error) {
	host, version, err := tencentServiceMeta(service)
	if err != nil {
		return nil, err
	}
	cleanRegion := strings.ToLower(strings.TrimSpace(region))
	if !tencentRegionRegex.MatchString(cleanRegion) || len(cleanRegion) > 32 {
		return nil, fmt.Errorf("无效的腾讯云区域格式: %s", region)
	}
	cleanID := strings.TrimSpace(secretID)
	cleanKey := strings.TrimSpace(secretKey)
	if cleanID == "" || cleanKey == "" {
		return nil, errors.New("腾讯云 SecretId / SecretKey 未配置")
	}

	if payloadObj == nil {
		payloadObj = map[string]any{}
	}
	payloadBytes, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, err
	}
	payloadStr := string(payloadBytes)
	hashedPayload := sha256HexStr(payloadStr)

	const maxAttempts = 2
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(650 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}

		now := time.Now().UTC()
		ts := now.Unix()
		tsStr := strconv.FormatInt(ts, 10)
		date := now.Format("2006-01-02")
		contentType := "application/json; charset=utf-8"

		canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n", contentType, host, strings.ToLower(action))
		signedHeaders := "content-type;host;x-tc-action"
		canonicalRequest := strings.Join([]string{
			"POST",
			"/",
			"",
			canonicalHeaders,
			signedHeaders,
			hashedPayload,
		}, "\n")

		credScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
		stringToSign := strings.Join([]string{
			"TC3-HMAC-SHA256",
			tsStr,
			credScope,
			sha256HexStr(canonicalRequest),
		}, "\n")

		secretDate := hmacSHA256Bytes([]byte("TC3"+cleanKey), date)
		secretService := hmacSHA256Bytes(secretDate, service)
		secretSigning := hmacSHA256Bytes(secretService, "tc3_request")
		sig := hex.EncodeToString(hmacSHA256Bytes(secretSigning, stringToSign))

		auth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			cleanID, credScope, signedHeaders, sig)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", bytes.NewReader(payloadBytes))
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("Authorization", auth)
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Host", host)
		req.Header.Set("X-TC-Action", action)
		req.Header.Set("X-TC-Version", version)
		req.Header.Set("X-TC-Timestamp", tsStr)
		req.Header.Set("X-TC-Region", cleanRegion)
		req.Header.Set("X-TC-Language", "zh-CN")

		resp, err := multiCloudHTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}

		var env tencentEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
				lastErr = fmt.Errorf("Tencent Cloud HTTP %d", resp.StatusCode)
				continue
			}
			return nil, fmt.Errorf("腾讯云 API HTTP %d: 响应格式异常", resp.StatusCode)
		}

		if env.Response.Error != nil && env.Response.Error.Code != "" {
			code := env.Response.Error.Code
			msg := env.Response.Error.Message
			if (strings.Contains(code, "RequestLimitExceeded") || strings.Contains(code, "InternalError")) && attempt+1 < maxAttempts {
				lastErr = fmt.Errorf("[%s] %s", code, msg)
				continue
			}
			if env.Response.RequestID != "" {
				return nil, fmt.Errorf("腾讯云 [%s] %s (RequestId: %s)", code, msg, env.Response.RequestID)
			}
			return nil, fmt.Errorf("腾讯云 [%s] %s", code, msg)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt+1 < maxAttempts {
				lastErr = fmt.Errorf("腾讯云 HTTP %d", resp.StatusCode)
				continue
			}
			return nil, fmt.Errorf("腾讯云 HTTP %d", resp.StatusCode)
		}
		return raw, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("腾讯云 API 请求失败")
}

// ---------------- CVM Models & Helpers ----------------

type tencentCVMInstanceRaw struct {
	Placement struct {
		Zone string `json:"Zone"`
	} `json:"Placement"`
	InstanceID         string   `json:"InstanceId"`
	InstanceType       string   `json:"InstanceType"`
	CPU                int      `json:"CPU"`
	Memory             int      `json:"Memory"` // GiB
	InstanceName       string   `json:"InstanceName"`
	InstanceState      string   `json:"InstanceState"`
	PrivateIPAddresses []string `json:"PrivateIpAddresses"`
	PublicIPAddresses  []string `json:"PublicIpAddresses"`
	IPv6Addresses      []string `json:"IPv6Addresses"`
}

func mapTencentCVMInstance(raw tencentCVMInstanceRaw, region string) CloudDiscoveredInstance {
	var privIP, pubIP string
	if len(raw.PrivateIPAddresses) > 0 {
		privIP = strings.TrimSpace(raw.PrivateIPAddresses[0])
	}
	if len(raw.PublicIPAddresses) > 0 {
		pubIP = strings.TrimSpace(raw.PublicIPAddresses[0])
	}

	ipv6List := make([]string, 0, len(raw.IPv6Addresses))
	seenV6 := make(map[string]bool)
	for _, addr := range raw.IPv6Addresses {
		clean := strings.TrimSpace(addr)
		if parsed, err := netip.ParseAddr(clean); err == nil && parsed.Is6() && !parsed.Is4In6() {
			if !seenV6[clean] {
				seenV6[clean] = true
				ipv6List = append(ipv6List, clean)
			}
		}
	}

	shape := nonEmptyStr(raw.InstanceType, "cvm")
	specs := shape
	if raw.CPU > 0 && raw.Memory > 0 {
		specs = fmt.Sprintf("%s · %dC / %dG", shape, raw.CPU, raw.Memory)
	}
	arch := "x86_64"
	if tencentArmShapeRe.MatchString(shape) {
		arch = "arm64"
	}

	displayName := strings.TrimSpace(raw.InstanceName)
	if displayName == "" {
		displayName = raw.InstanceID
	}

	return CloudDiscoveredInstance{
		Provider:       "tencent",
		InstanceID:     raw.InstanceID,
		DisplayName:    displayName,
		Region:         region,
		Zone:           raw.Placement.Zone,
		Shape:          shape,
		Architecture:   arch,
		Specs:          specs,
		LifecycleState: strings.ToUpper(nonEmptyStr(raw.InstanceState, "UNKNOWN")),
		PrivateIP:      privIP,
		PublicIP:       pubIP,
		IPv6List:       ipv6List,
	}
}

// ---------------- Lighthouse Models & Helpers ----------------

type tencentLighthouseInstanceRaw struct {
	InstanceID         string   `json:"InstanceId"`
	InstanceName       string   `json:"InstanceName"`
	Zone               string   `json:"Zone"`
	CPU                int      `json:"CPU"`
	Memory             int      `json:"Memory"` // GiB
	BundleID           string   `json:"BundleId"`
	InstanceState      string   `json:"InstanceState"`
	PrivateAddresses   []string `json:"PrivateAddresses"`
	PublicAddresses    []string `json:"PublicAddresses"`
}

func mapTencentLighthouseInstance(raw tencentLighthouseInstanceRaw, region string) CloudDiscoveredInstance {
	var privIP, pubIP string
	if len(raw.PrivateAddresses) > 0 {
		privIP = strings.TrimSpace(raw.PrivateAddresses[0])
	}
	if len(raw.PublicAddresses) > 0 {
		pubIP = strings.TrimSpace(raw.PublicAddresses[0])
	}

	shape := nonEmptyStr(raw.BundleID, "lighthouse")
	specs := "LIGHTHOUSE"
	if raw.CPU > 0 && raw.Memory > 0 {
		specs = fmt.Sprintf("LIGHTHOUSE · %dC / %dG", raw.CPU, raw.Memory)
	}
	displayName := strings.TrimSpace(raw.InstanceName)
	if displayName == "" {
		displayName = raw.InstanceID
	}

	return CloudDiscoveredInstance{
		Provider:       "tencent",
		InstanceID:     raw.InstanceID,
		DisplayName:    displayName,
		Region:         region,
		Zone:           raw.Zone,
		Shape:          shape,
		Architecture:   "x86_64",
		Specs:          specs,
		LifecycleState: strings.ToUpper(nonEmptyStr(raw.InstanceState, "UNKNOWN")),
		PrivateIP:      privIP,
		PublicIP:       pubIP,
		IPv6List:       []string{},
	}
}

// ---------------- EIP & ENI Lookup Helpers ----------------

type tencentEIPItem struct {
	AddressID  string `json:"AddressId"`
	AddressIP  string `json:"AddressIp"`
	InstanceID string `json:"InstanceId"`
}

func tencentDescribeEIPsByInstance(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceIDs []string) (map[string]tencentEIPItem, error) {
	result := make(map[string]tencentEIPItem)
	if len(instanceIDs) == 0 {
		return result, nil
	}
	raw, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeAddresses", map[string]any{
		"Filters": []map[string]any{
			{
				"Name":   "instance-id",
				"Values": instanceIDs,
			},
		},
		"Limit": 100,
	})
	if err != nil {
		return result, err
	}
	var resp struct {
		Response struct {
			AddressSet []tencentEIPItem `json:"AddressSet"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return result, err
	}
	for _, item := range resp.Response.AddressSet {
		if item.InstanceID != "" {
			result[item.InstanceID] = item
		}
	}
	return result, nil
}

func tencentDescribePrimaryENI(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID string) (string, []string, error) {
	raw, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeNetworkInterfaces", map[string]any{
		"Filters": []map[string]any{
			{
				"Name":   "attachment.instance-id",
				"Values": []string{instanceID},
			},
		},
		"Limit": 20,
	})
	if err != nil {
		return "", nil, err
	}
	var resp struct {
		Response struct {
			NetworkInterfaceSet []struct {
				NetworkInterfaceID string `json:"NetworkInterfaceId"`
				Primary            bool   `json:"Primary"`
				IPv6AddressSet     []struct {
					Address string `json:"Address"`
				} `json:"Ipv6AddressSet"`
			} `json:"NetworkInterfaceSet"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", nil, err
	}
	if len(resp.Response.NetworkInterfaceSet) == 0 {
		return "", nil, nil
	}
	selected := resp.Response.NetworkInterfaceSet[0]
	for _, eni := range resp.Response.NetworkInterfaceSet {
		if eni.Primary {
			selected = eni
			break
		}
	}
	v6List := make([]string, 0, len(selected.IPv6AddressSet))
	for _, item := range selected.IPv6AddressSet {
		clean := strings.TrimSpace(item.Address)
		if parsed, err := netip.ParseAddr(clean); err == nil && parsed.Is6() && !parsed.Is4In6() {
			v6List = append(v6List, clean)
		}
	}
	return selected.NetworkInterfaceID, v6List, nil
}

// ---------------- Unified Discovery (CVM + Lighthouse) ----------------

func listTencentCVMInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	const pageSize = 100
	const maxPages = 10
	out := make([]CloudDiscoveredInstance, 0)
	var instanceIDs []string

	for page := 0; page < maxPages; page++ {
		raw, err := tencentTC3Request(ctx, "cvm", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeInstances", map[string]any{
			"Offset": page * pageSize,
			"Limit":  pageSize,
		})
		if err != nil {
			return nil, err
		}
		var resp struct {
			Response struct {
				TotalCount  int                     `json:"TotalCount"`
				InstanceSet []tencentCVMInstanceRaw `json:"InstanceSet"`
			} `json:"Response"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, err
		}
		for _, it := range resp.Response.InstanceSet {
			mapped := mapTencentCVMInstance(it, account.Region)
			out = append(out, mapped)
			instanceIDs = append(instanceIDs, mapped.InstanceID)
		}
		if len(out) >= resp.Response.TotalCount || len(resp.Response.InstanceSet) < pageSize {
			break
		}
	}

	// Best-effort enrich EIP allocation IDs in a single VPC batch query.
	if len(instanceIDs) > 0 {
		batchEnd := len(instanceIDs)
		if batchEnd > 100 {
			batchEnd = 100
		}
		if eipMap, err := tencentDescribeEIPsByInstance(ctx, account, secrets, instanceIDs[:batchEnd]); err == nil {
			for i := range out {
				if eip, ok := eipMap[out[i].InstanceID]; ok {
					out[i].EipAllocationID = eip.AddressID
					if out[i].PublicIP == "" && eip.AddressIP != "" {
						out[i].PublicIP = eip.AddressIP
					}
				}
			}
		}
	}
	return out, nil
}

func listTencentLighthouseInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	const pageSize = 100
	const maxPages = 5
	out := make([]CloudDiscoveredInstance, 0)

	for page := 0; page < maxPages; page++ {
		raw, err := tencentTC3Request(ctx, "lighthouse", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeInstances", map[string]any{
			"Offset": page * pageSize,
			"Limit":  pageSize,
		})
		if err != nil {
			return nil, err
		}
		var resp struct {
			Response struct {
				TotalCount  int                            `json:"TotalCount"`
				InstanceSet []tencentLighthouseInstanceRaw `json:"InstanceSet"`
			} `json:"Response"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, err
		}
		for _, it := range resp.Response.InstanceSet {
			out = append(out, mapTencentLighthouseInstance(it, account.Region))
		}
		if len(out) >= resp.Response.TotalCount || len(resp.Response.InstanceSet) < pageSize {
			break
		}
	}
	return out, nil
}

func listTencentInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	cvmList, cvmErr := listTencentCVMInstances(ctx, account, secrets)
	lhList, lhErr := listTencentLighthouseInstances(ctx, account, secrets)

	// If both failed, return the primary CVM error.
	if cvmErr != nil && lhErr != nil {
		return nil, cvmErr
	}
	out := make([]CloudDiscoveredInstance, 0, len(cvmList)+len(lhList))
	if cvmErr == nil {
		out = append(out, cvmList...)
	}
	if lhErr == nil {
		out = append(out, lhList...)
	}
	return out, nil
}

// ---------------- Detail Refresh ----------------

func getTencentInstanceDetail(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID string) (*CloudInstanceDetailResult, error) {
	if isTencentLighthouseID(instanceID) {
		raw, err := tencentTC3Request(ctx, "lighthouse", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeInstances", map[string]any{
			"InstanceIds": []string{instanceID},
		})
		if err != nil {
			return nil, err
		}
		var resp struct {
			Response struct {
				InstanceSet []tencentLighthouseInstanceRaw `json:"InstanceSet"`
			} `json:"Response"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, err
		}
		if len(resp.Response.InstanceSet) == 0 {
			return nil, fmt.Errorf("腾讯云轻量应用服务器 %s 不存在", instanceID)
		}
		m := mapTencentLighthouseInstance(resp.Response.InstanceSet[0], account.Region)
		return &CloudInstanceDetailResult{
			LifecycleState:  m.LifecycleState,
			Specs:           m.Specs,
			Zone:            m.Zone,
			PublicIP:        m.PublicIP,
			PublicIPPresent: true,
			IPv6List:        m.IPv6List,
		}, nil
	}

	raw, err := tencentTC3Request(ctx, "cvm", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeInstances", map[string]any{
		"InstanceIds": []string{instanceID},
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Response struct {
			InstanceSet []tencentCVMInstanceRaw `json:"InstanceSet"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if len(resp.Response.InstanceSet) == 0 {
		return nil, fmt.Errorf("腾讯云 CVM 实例 %s 不存在", instanceID)
	}
	m := mapTencentCVMInstance(resp.Response.InstanceSet[0], account.Region)

	// Enrich primary ENI + IPv6 + EIP metadata.
	if eniID, v6FromENI, eniErr := tencentDescribePrimaryENI(ctx, account, secrets, instanceID); eniErr == nil {
		if eniID != "" {
			m.NetworkInterfaceID = eniID
		}
		if len(v6FromENI) > 0 && len(m.IPv6List) == 0 {
			m.IPv6List = v6FromENI
		}
	}
	if eipMap, eipErr := tencentDescribeEIPsByInstance(ctx, account, secrets, []string{instanceID}); eipErr == nil {
		if eip, ok := eipMap[instanceID]; ok {
			m.EipAllocationID = eip.AddressID
			if m.PublicIP == "" && eip.AddressIP != "" {
				m.PublicIP = eip.AddressIP
			}
		}
	}

	return &CloudInstanceDetailResult{
		LifecycleState:     m.LifecycleState,
		Specs:              m.Specs,
		Zone:               m.Zone,
		NetworkInterfaceID: m.NetworkInterfaceID,
		PublicIP:           m.PublicIP,
		PublicIPPresent:    true,
		EipAllocationID:    m.EipAllocationID,
		IPv6List:           m.IPv6List,
	}, nil
}

// ---------------- Power Actions (CVM + Lighthouse) ----------------

func tencentPowerAction(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, action string) (string, error) {
	service := "cvm"
	if isTencentLighthouseID(instanceID) {
		service = "lighthouse"
	}

	switch action {
	case "SOFTRESET", "RESET":
		payload := map[string]any{
			"InstanceIds": []string{instanceID},
		}
		if service == "cvm" {
			if action == "RESET" {
				payload["StopType"] = "HARD"
			} else {
				payload["StopType"] = "SOFT_FIRST"
			}
		}
		if _, err := tencentTC3Request(ctx, service, account.Region, secrets.AccessKeyID, secrets.SecretKey, "RebootInstances", payload); err != nil {
			return "", err
		}
		return "REBOOTING", nil
	case "START":
		if _, err := tencentTC3Request(ctx, service, account.Region, secrets.AccessKeyID, secrets.SecretKey, "StartInstances", map[string]any{
			"InstanceIds": []string{instanceID},
		}); err != nil {
			return "", err
		}
		return "STARTING", nil
	default:
		payload := map[string]any{
			"InstanceIds": []string{instanceID},
		}
		if service == "cvm" {
			if action == "STOP" {
				payload["StopType"] = "HARD"
			} else {
				payload["StopType"] = "SOFT_FIRST"
			}
			payload["StoppedMode"] = "KEEP_CHARGING"
		}
		if _, err := tencentTC3Request(ctx, service, account.Region, secrets.AccessKeyID, secrets.SecretKey, "StopInstances", payload); err != nil {
			return "", err
		}
		return "STOPPING", nil
	}
}

// ---------------- Elastic IPv4 Lifecycle (CVM VPC EIP) ----------------

func tencentAllocateAndBindIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, oldAllocID string) (newAddr, allocID string, err error) {
	if isTencentLighthouseID(instanceID) {
		return "", "", errors.New("腾讯云轻量应用服务器不支持通过 VPC EIP API 换绑公网 IP，请在腾讯云控制台操作。")
	}

	if oldAllocID != "" {
		if _, err = tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DisassociateAddress", map[string]any{
			"AddressId": oldAllocID,
		}); err != nil {
			return "", "", fmt.Errorf("解绑旧腾讯云 EIP 失败：%w", err)
		}
	}

	rawAlloc, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "AllocateAddresses", map[string]any{
		"AddressCount":       1,
		"InternetChargeType": "TRAFFIC_POSTPAID_BY_HOUR",
	})
	if err != nil {
		return "", "", err
	}
	var allocResp struct {
		Response struct {
			AddressSet []string `json:"AddressSet"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(rawAlloc, &allocResp); err != nil || len(allocResp.Response.AddressSet) == 0 {
		return "", "", errors.New("腾讯云申请 EIP 失败，未返回 AddressId")
	}
	newID := allocResp.Response.AddressSet[0]

	// Resolve allocated IP address string.
	var newIP string
	if rawDesc, dErr := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeAddresses", map[string]any{
		"AddressIds": []string{newID},
	}); dErr == nil {
		var descResp struct {
			Response struct {
				AddressSet []tencentEIPItem `json:"AddressSet"`
			} `json:"Response"`
		}
		if json.Unmarshal(rawDesc, &descResp) == nil && len(descResp.Response.AddressSet) > 0 {
			newIP = descResp.Response.AddressSet[0].AddressIP
		}
	}

	if _, err = tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "AssociateAddress", map[string]any{
		"AddressId":  newID,
		"InstanceId": instanceID,
	}); err != nil {
		// Roll back newly allocated EIP to avoid orphan billing.
		_, _ = tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "ReleaseAddresses", map[string]any{
			"AddressIds": []string{newID},
		})
		return "", "", err
	}

	if oldAllocID != "" {
		_, _ = tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "ReleaseAddresses", map[string]any{
			"AddressIds": []string{oldAllocID},
		})
	}

	if newIP == "" {
		if det, dErr := getTencentInstanceDetail(ctx, account, secrets, instanceID); dErr == nil && det != nil {
			newIP = det.PublicIP
		}
	}
	return newIP, newID, nil
}

func tencentDeletePublicIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, allocID string) error {
	if isTencentLighthouseID(instanceID) {
		return errors.New("腾讯云轻量应用服务器不支持通过 VPC EIP API 解绑或释放公网 IP。")
	}
	if allocID == "" {
		if eipMap, err := tencentDescribeEIPsByInstance(ctx, account, secrets, []string{instanceID}); err == nil {
			if eip, ok := eipMap[instanceID]; ok {
				allocID = eip.AddressID
			}
		}
	}
	if allocID == "" {
		return errors.New("该腾讯云 CVM 实例绑定的是普通公网 IP（非弹性公网 EIP），请先在控制台转为 EIP 后再执行删除/更换。")
	}
	if _, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DisassociateAddress", map[string]any{
		"AddressId": allocID,
	}); err != nil {
		return err
	}
	_, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "ReleaseAddresses", map[string]any{
		"AddressIds": []string{allocID},
	})
	return err
}

// ---------------- IPv6 Lifecycle (CVM ENI) ----------------

func tencentAddIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, nicID, requestedAddr string) (string, error) {
	payload := map[string]any{
		"NetworkInterfaceId": nicID,
	}
	if parsed, err := netip.ParseAddr(strings.TrimSpace(requestedAddr)); err == nil && parsed.Is6() && !parsed.Is4In6() {
		payload["Ipv6Addresses"] = []map[string]any{
			{"Address": strings.TrimSpace(requestedAddr)},
		}
	} else {
		payload["Ipv6AddressCount"] = 1
	}

	raw, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "AssignIpv6Addresses", payload)
	if err != nil {
		return "", err
	}
	var resp struct {
		Response struct {
			IPv6AddressSet []struct {
				Address string `json:"Address"`
			} `json:"Ipv6AddressSet"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(raw, &resp)
	ip := ""
	if len(resp.Response.IPv6AddressSet) > 0 {
		ip = resp.Response.IPv6AddressSet[0].Address
	} else {
		ip = strings.TrimSpace(requestedAddr)
	}
	if ip == "" {
		return "", errors.New("腾讯云未返回新增的 IPv6 地址（请确认 VPC 与子网已开启 IPv6 网段）")
	}
	return ip, nil
}

func tencentDeleteIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, nicID, address string) error {
	_, err := tencentTC3Request(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "UnassignIpv6Addresses", map[string]any{
		"NetworkInterfaceId": nicID,
		"Ipv6Addresses":      []string{strings.TrimSpace(address)},
	})
	return err
}
