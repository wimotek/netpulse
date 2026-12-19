package cloud

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

type gcpCachedToken struct {
	token     string
	expiresAt time.Time
}

var (
	gcpTokenMu    sync.RWMutex
	gcpTokenCache = make(map[string]gcpCachedToken)
	gcpZoneTrimRe = regexp.MustCompile(`-[a-z]$`)
	gcpArmTypeRe  = regexp.MustCompile(`(?i)^t2a|^c4a`)
)

func getGCPAccessToken(ctx context.Context, sa GCPServiceAccountParsed) (string, error) {
	cacheKey := sa.ProjectID + ":" + sa.ClientEmail
	gcpTokenMu.RLock()
	if cached, ok := gcpTokenCache[cacheKey]; ok && time.Until(cached.expiresAt) > time.Minute {
		gcpTokenMu.RUnlock()
		return cached.token, nil
	}
	gcpTokenMu.RUnlock()

	priv, err := parseRSAPrivateKey(sa.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("GCP JWT 私钥解析失败: %w", err)
	}

	now := time.Now().Unix()
	headerJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claimJSON, _ := json.Marshal(map[string]any{
		"iss":   sa.ClientEmail,
		"scope": "https://www.googleapis.com/auth/compute",
		"aud":   "https://oauth2.googleapis.com/token",
		"iat":   now,
		"exp":   now + 3600,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, priv, stdcrypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("GCP JWT 签名失败: %w", err)
	}
	assertion := signingInput + "." + base64.RawURLEncoding.EncodeToString(sigBytes)

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://oauth2.googleapis.com/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := multiCloudHTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))

	var tokResp struct {
		AccessToken      string `json:"access_token"`
		ExpiresIn        int    `json:"expires_in"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &tokResp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tokResp.AccessToken == "" {
		msg := nonEmptyStr(tokResp.ErrorDescription, tokResp.Error)
		if msg == "" {
			msg = fmt.Sprintf("GCP OAuth HTTP %d", resp.StatusCode)
		}
		return "", errors.New(msg)
	}

	ttl := max(300, tokResp.ExpiresIn-120)
	if tokResp.ExpiresIn == 0 {
		ttl = 3480
	}
	gcpTokenMu.Lock()
	gcpTokenCache[cacheKey] = gcpCachedToken{
		token:     tokResp.AccessToken,
		expiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
	}
	gcpTokenMu.Unlock()
	return tokResp.AccessToken, nil
}

func gcpComputeRequest(ctx context.Context, sa GCPServiceAccountParsed, method, apiPath string, body any) ([]byte, error) {
	token, err := getGCPAccessToken(ctx, sa)
	if err != nil {
		return nil, err
	}
	endpoint := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(sa.ProjectID) + apiPath
	var reqBody io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reqBody = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reqBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := multiCloudHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &errObj)
		msg := errObj.Error.Message
		if msg == "" {
			msg = fmt.Sprintf("GCP Compute HTTP %d", resp.StatusCode)
		}
		return nil, errors.New(msg)
	}
	return raw, nil
}

type gcpInstanceRaw struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Zone              string `json:"zone"`
	MachineType       string `json:"machineType"`
	Status            string `json:"status"`
	NetworkInterfaces []struct {
		Name          string `json:"name"`
		NetworkIP     string `json:"networkIP"`
		IPv6Address   string `json:"ipv6Address"`
		StackType     string `json:"stackType"`
		Fingerprint   string `json:"fingerprint"`
		AccessConfigs []struct {
			Name  string `json:"name"`
			NatIP string `json:"natIP"`
			Type  string `json:"type"`
		} `json:"accessConfigs"`
		IPv6AccessConfigs []struct {
			Name         string `json:"name"`
			ExternalIPv6 string `json:"externalIpv6"`
			Type         string `json:"type"`
		} `json:"ipv6AccessConfigs"`
	} `json:"networkInterfaces"`
}

func lastPathSegment(s string) string {
	parts := strings.Split(s, "/")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

func mapGCPInstance(raw gcpInstanceRaw, fallbackRegion string) CloudDiscoveredInstance {
	zone := lastPathSegment(raw.Zone)
	region := fallbackRegion
	if zone != "" {
		region = gcpZoneTrimRe.ReplaceAllString(zone, "")
	}
	machineType := nonEmptyStr(lastPathSegment(raw.MachineType), "compute")

	var nicName, privateIP, publicIP string
	ipv6List := []string{}
	seenV6 := make(map[string]bool)
	if len(raw.NetworkInterfaces) > 0 {
		nic := raw.NetworkInterfaces[0]
		nicName = nonEmptyStr(nic.Name, "nic0")
		privateIP = nic.NetworkIP
		if len(nic.AccessConfigs) > 0 {
			publicIP = nic.AccessConfigs[0].NatIP
		}
		addV6 := func(addr string) {
			if parsed, err := netip.ParseAddr(addr); err == nil && parsed.Is6() && !parsed.Is4In6() {
				if !seenV6[addr] {
					seenV6[addr] = true
					ipv6List = append(ipv6List, addr)
				}
			}
		}
		if nic.IPv6Address != "" {
			addV6(nic.IPv6Address)
		}
		for _, ac := range nic.IPv6AccessConfigs {
			if ac.ExternalIPv6 != "" {
				addV6(ac.ExternalIPv6)
			}
		}
	} else {
		nicName = "nic0"
	}

	arch := "x86_64"
	if gcpArmTypeRe.MatchString(machineType) {
		arch = "arm64"
	}

	return CloudDiscoveredInstance{
		Provider:           "gcp",
		InstanceID:         raw.Name,
		DisplayName:        raw.Name,
		Region:             region,
		Zone:               zone,
		Shape:              machineType,
		Architecture:       arch,
		Specs:              fmt.Sprintf("%s (%s)", machineType, arch),
		LifecycleState:     strings.ToUpper(nonEmptyStr(raw.Status, "UNKNOWN")),
		NetworkInterfaceID: nicName,
		PrivateIP:          privateIP,
		PublicIP:           publicIP,
		IPv6List:           ipv6List,
	}
}

func listGcpInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	sa, err := ParseGCPServiceAccountJSON(secrets.ServiceAccountJSON)
	if err != nil {
		return nil, err
	}
	targetZone := strings.ToLower(strings.TrimSpace(account.Zone))
	if targetZone != "" && gcpZoneRegex.MatchString(targetZone) {
		raw, err := gcpComputeRequest(ctx, sa, http.MethodGet, "/zones/"+url.PathEscape(targetZone)+"/instances", nil)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Items []gcpInstanceRaw `json:"items"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, err
		}
		out := make([]CloudDiscoveredInstance, 0, len(resp.Items))
		for _, it := range resp.Items {
			out = append(out, mapGCPInstance(it, account.Region))
		}
		return out, nil
	}

	raw, err := gcpComputeRequest(ctx, sa, http.MethodGet, "/aggregated/instances", nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Items map[string]struct {
			Instances []gcpInstanceRaw `json:"instances"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	filterRegion := ""
	if account.Region != "" && strings.ToLower(account.Region) != "all" {
		filterRegion = strings.ToLower(account.Region)
	}
	out := make([]CloudDiscoveredInstance, 0)
	for _, entry := range resp.Items {
		for _, inst := range entry.Instances {
			m := mapGCPInstance(inst, account.Region)
			if filterRegion != "" && strings.ToLower(m.Region) != filterRegion && strings.ToLower(m.Zone) != filterRegion {
				continue
			}
			out = append(out, m)
		}
	}
	return out, nil
}

func getGcpInstanceDetail(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceName, zone string) (*CloudInstanceDetailResult, error) {
	sa, err := ParseGCPServiceAccountJSON(secrets.ServiceAccountJSON)
	if err != nil {
		return nil, err
	}
	cleanZone := strings.ToLower(strings.TrimSpace(nonEmptyStr(zone, account.Zone)))
	if !gcpZoneRegex.MatchString(cleanZone) {
		return nil, errors.New("GCP 实例缺少有效的 Zone（例如 asia-east1-b），请先重新同步实例清单")
	}
	rawBytes, err := gcpComputeRequest(ctx, sa, http.MethodGet, "/zones/"+url.PathEscape(cleanZone)+"/instances/"+url.PathEscape(instanceName), nil)
	if err != nil {
		return nil, err
	}
	var raw gcpInstanceRaw
	if err := json.Unmarshal(rawBytes, &raw); err != nil {
		return nil, err
	}
	m := mapGCPInstance(raw, account.Region)
	return &CloudInstanceDetailResult{
		LifecycleState:     m.LifecycleState,
		Specs:              m.Specs,
		Zone:               m.Zone,
		NetworkInterfaceID: m.NetworkInterfaceID,
		PublicIP:           m.PublicIP,
		PublicIPPresent:    true,
		IPv6List:           m.IPv6List,
		rawGCP:             &raw,
	}, nil
}

func gcpPowerAction(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceName, zone, action string) (string, error) {
	sa, err := ParseGCPServiceAccountJSON(secrets.ServiceAccountJSON)
	if err != nil {
		return "", err
	}
	cleanZone := strings.ToLower(strings.TrimSpace(nonEmptyStr(zone, account.Zone)))
	if !gcpZoneRegex.MatchString(cleanZone) {
		return "", errors.New("GCP 实例缺少有效 Zone")
	}
	op := "reset"
	nextState := "RESETTING"
	switch action {
	case "START":
		op = "start"
		nextState = "STAGING"
	case "STOP", "SOFTSTOP":
		op = "stop"
		nextState = "STOPPING"
	}
	if _, err := gcpComputeRequest(ctx, sa, http.MethodPost, "/zones/"+url.PathEscape(cleanZone)+"/instances/"+url.PathEscape(instanceName)+"/"+op, nil); err != nil {
		return "", err
	}
	return nextState, nil
}

func gcpWaitZoneOp(ctx context.Context, sa GCPServiceAccountParsed, zone, opName string) {
	if opName == "" {
		return
	}
	for i := 0; i < 10; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(1200 * time.Millisecond):
		}
		raw, err := gcpComputeRequest(ctx, sa, http.MethodGet, "/zones/"+url.PathEscape(zone)+"/operations/"+url.PathEscape(opName), nil)
		if err != nil {
			return
		}
		var op struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(raw, &op) == nil && op.Status == "DONE" {
			return
		}
	}
}

func gcpAllocateOrSwapIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceName, zone string, replaceExisting bool) (string, error) {
	sa, err := ParseGCPServiceAccountJSON(secrets.ServiceAccountJSON)
	if err != nil {
		return "", err
	}
	detail, err := getGcpInstanceDetail(ctx, account, secrets, instanceName, zone)
	if err != nil || detail.rawGCP == nil {
		return "", fmt.Errorf("无法读取 GCP 实例: %w", err)
	}
	nicName := "nic0"
	var existingAccessName, existingNatIP string
	hasAccess := false
	if len(detail.rawGCP.NetworkInterfaces) > 0 {
		nic := detail.rawGCP.NetworkInterfaces[0]
		nicName = nonEmptyStr(nic.Name, "nic0")
		if len(nic.AccessConfigs) > 0 {
			hasAccess = true
			existingAccessName = nonEmptyStr(nic.AccessConfigs[0].Name, "External NAT")
			existingNatIP = nic.AccessConfigs[0].NatIP
		}
	}
	if hasAccess && !replaceExisting {
		return "", fmt.Errorf("该 GCP 实例已有公网 IPv4 (%s)，请点击更换 IPv4", existingNatIP)
	}
	if hasAccess && replaceExisting {
		delBytes, err := gcpComputeRequest(ctx, sa, http.MethodPost,
			fmt.Sprintf("/zones/%s/instances/%s/deleteAccessConfig?accessConfig=%s&networkInterface=%s",
				url.PathEscape(detail.Zone), url.PathEscape(instanceName), url.QueryEscape(existingAccessName), url.QueryEscape(nicName)), nil)
		if err != nil {
			return "", fmt.Errorf("删除旧 GCP AccessConfig 失败：%w", err)
		}
		var op struct{ Name string `json:"name"` }
		_ = json.Unmarshal(delBytes, &op)
		gcpWaitZoneOp(ctx, sa, detail.Zone, op.Name)
	}

	addBytes, err := gcpComputeRequest(ctx, sa, http.MethodPost,
		fmt.Sprintf("/zones/%s/instances/%s/addAccessConfig?networkInterface=%s",
			url.PathEscape(detail.Zone), url.PathEscape(instanceName), url.QueryEscape(nicName)),
		map[string]any{
			"kind":        "compute#accessConfig",
			"type":        "ONE_TO_ONE_NAT",
			"name":        "External NAT",
			"networkTier": "PREMIUM",
		})
	if err != nil {
		return "", fmt.Errorf("GCP 申请新公网 IPv4 失败：%w", err)
	}
	var addOp struct{ Name string `json:"name"` }
	_ = json.Unmarshal(addBytes, &addOp)
	gcpWaitZoneOp(ctx, sa, detail.Zone, addOp.Name)

	refreshed, err := getGcpInstanceDetail(ctx, account, secrets, instanceName, detail.Zone)
	if err != nil || refreshed.PublicIP == "" {
		return "", errors.New("GCP 已下发分配请求，但尚未读取到新 IPv4，请稍后点击检测刷新")
	}
	return refreshed.PublicIP, nil
}

func gcpDeletePublicIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceName, zone string) error {
	sa, err := ParseGCPServiceAccountJSON(secrets.ServiceAccountJSON)
	if err != nil {
		return err
	}
	detail, err := getGcpInstanceDetail(ctx, account, secrets, instanceName, zone)
	if err != nil || detail.rawGCP == nil {
		return err
	}
	if len(detail.rawGCP.NetworkInterfaces) == 0 || len(detail.rawGCP.NetworkInterfaces[0].AccessConfigs) == 0 {
		return errors.New("该 GCP 实例当前没有绑定公网 IPv4 AccessConfig")
	}
	nic := detail.rawGCP.NetworkInterfaces[0]
	nicName := nonEmptyStr(nic.Name, "nic0")
	accessName := nonEmptyStr(nic.AccessConfigs[0].Name, "External NAT")

	delBytes, err := gcpComputeRequest(ctx, sa, http.MethodPost,
		fmt.Sprintf("/zones/%s/instances/%s/deleteAccessConfig?accessConfig=%s&networkInterface=%s",
			url.PathEscape(detail.Zone), url.PathEscape(instanceName), url.QueryEscape(accessName), url.QueryEscape(nicName)), nil)
	if err != nil {
		return err
	}
	var op struct{ Name string `json:"name"` }
	_ = json.Unmarshal(delBytes, &op)
	gcpWaitZoneOp(ctx, sa, detail.Zone, op.Name)
	return nil
}

func gcpToggleIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceName, zone string, enable bool) ([]string, error) {
	sa, err := ParseGCPServiceAccountJSON(secrets.ServiceAccountJSON)
	if err != nil {
		return nil, err
	}
	detail, err := getGcpInstanceDetail(ctx, account, secrets, instanceName, zone)
	if err != nil || detail.rawGCP == nil {
		return nil, err
	}
	nicName := "nic0"
	fingerprint := ""
	if len(detail.rawGCP.NetworkInterfaces) > 0 {
		nicName = nonEmptyStr(detail.rawGCP.NetworkInterfaces[0].Name, "nic0")
		fingerprint = detail.rawGCP.NetworkInterfaces[0].Fingerprint
	}
	payload := map[string]any{
		"fingerprint":       fingerprint,
		"stackType":         "IPV4_ONLY",
		"ipv6AccessConfigs": []any{},
	}
	if enable {
		payload["stackType"] = "IPV4_IPV6"
		payload["ipv6AccessConfigs"] = []map[string]string{
			{"type": "DIRECT_IPV6", "name": "External IPv6", "networkTier": "PREMIUM"},
		}
	}
	opBytes, err := gcpComputeRequest(ctx, sa, http.MethodPatch,
		fmt.Sprintf("/zones/%s/instances/%s/updateNetworkInterface?networkInterface=%s",
			url.PathEscape(detail.Zone), url.PathEscape(instanceName), url.QueryEscape(nicName)), payload)
	if err != nil {
		return nil, err
	}
	var op struct{ Name string `json:"name"` }
	_ = json.Unmarshal(opBytes, &op)
	gcpWaitZoneOp(ctx, sa, detail.Zone, op.Name)

	refreshed, err := getGcpInstanceDetail(ctx, account, secrets, instanceName, detail.Zone)
	if err != nil {
		return nil, err
	}
	return refreshed.IPv6List, nil
}
