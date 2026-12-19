package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

var aliyunArmShapeRe = regexp.MustCompile(`(?i)g8m|c8m|r8m|g6r|c6r|yitian|arm`)

func aliyunPercentEncode(val string) string {
	esc := url.QueryEscape(val)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func aliyunRPCRequest(ctx context.Context, service, region, accessKeyID, accessKeySecret, action string, extra map[string]string) ([]byte, error) {
	cleanRegion := strings.ToLower(strings.TrimSpace(region))
	if !aliyunRegionRegex.MatchString(cleanRegion) {
		return nil, fmt.Errorf("Invalid Aliyun region: %s", region)
	}
	if accessKeyID == "" || accessKeySecret == "" {
		return nil, errors.New("阿里云 AccessKey ID / Secret 未配置")
	}

	version := "2014-05-26"
	host := fmt.Sprintf("ecs.%s.aliyuncs.com", cleanRegion)
	if service == "vpc" {
		version = "2016-04-28"
		host = fmt.Sprintf("vpc.%s.aliyuncs.com", cleanRegion)
	}

	params := map[string]string{
		"Format":           "JSON",
		"Version":          version,
		"AccessKeyId":      accessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   crypto.RandomHex(12),
		"Action":           action,
		"RegionId":         cleanRegion,
	}
	for k, v := range extra {
		params[k] = v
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
	canonicalQuery := strings.Join(parts, "&")
	stringToSign := "POST&" + aliyunPercentEncode("/") + "&" + aliyunPercentEncode(canonicalQuery)

	mac := hmac.New(sha1.New, []byte(accessKeySecret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	formBody := canonicalQuery + "&Signature=" + aliyunPercentEncode(sig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(formBody))
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := multiCloudHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))

	var errCheck struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	if err := json.Unmarshal(raw, &errCheck); err != nil {
		return nil, fmt.Errorf("Aliyun HTTP %d: invalid JSON response", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || errCheck.Code != "" {
		msg := errCheck.Message
		if msg == "" {
			msg = errCheck.Code
		}
		if msg == "" {
			msg = fmt.Sprintf("Aliyun HTTP %d", resp.StatusCode)
		}
		return nil, errors.New(msg)
	}
	return raw, nil
}

type aliyunInstanceRaw struct {
	InstanceID      string `json:"InstanceId"`
	InstanceName    string `json:"InstanceName"`
	HostName        string `json:"HostName"`
	RegionID        string `json:"RegionId"`
	ZoneID          string `json:"ZoneId"`
	InstanceType    string `json:"InstanceType"`
	CPU             int    `json:"Cpu"`
	Memory          int    `json:"Memory"`
	Status          string `json:"Status"`
	PublicIPAddress struct {
		IPAddress []string `json:"IpAddress"`
	} `json:"PublicIpAddress"`
	EipAddress struct {
		IPAddress    string `json:"IpAddress"`
		AllocationID string `json:"AllocationId"`
	} `json:"EipAddress"`
	VpcAttributes struct {
		PrivateIPAddress struct {
			IPAddress []string `json:"IpAddress"`
		} `json:"PrivateIpAddress"`
	} `json:"VpcAttributes"`
	NetworkInterfaces struct {
		NetworkInterface []struct {
			NetworkInterfaceID string `json:"NetworkInterfaceId"`
			Type               string `json:"Type"`
			PrimaryIPAddress   string `json:"PrimaryIpAddress"`
			IPv6Sets           struct {
				IPv6Set []struct {
					IPv6Address string `json:"Ipv6Address"`
				} `json:"Ipv6Set"`
			} `json:"Ipv6Sets"`
		} `json:"NetworkInterface"`
	} `json:"NetworkInterfaces"`
}

func mapAliyunInstance(raw aliyunInstanceRaw, fallbackRegion string) CloudDiscoveredInstance {
	enis := raw.NetworkInterfaces.NetworkInterface
	var primaryNIC, primaryPriv string
	ipv6List := []string{}
	seenV6 := make(map[string]bool)

	for i, eni := range enis {
		if eni.Type == "Primary" || i == 0 {
			primaryNIC = eni.NetworkInterfaceID
			primaryPriv = eni.PrimaryIPAddress
		}
		for _, v6 := range eni.IPv6Sets.IPv6Set {
			if parsed, err := netip.ParseAddr(v6.IPv6Address); err == nil && parsed.Is6() && !parsed.Is4In6() {
				if !seenV6[v6.IPv6Address] {
					seenV6[v6.IPv6Address] = true
					ipv6List = append(ipv6List, v6.IPv6Address)
				}
			}
		}
	}
	if primaryPriv == "" && len(raw.VpcAttributes.PrivateIPAddress.IPAddress) > 0 {
		primaryPriv = raw.VpcAttributes.PrivateIPAddress.IPAddress[0]
	}

	publicIP := raw.EipAddress.IPAddress
	if publicIP == "" && len(raw.PublicIPAddress.IPAddress) > 0 {
		publicIP = raw.PublicIPAddress.IPAddress[0]
	}

	shape := nonEmptyStr(raw.InstanceType, "ecs")
	specs := shape
	if raw.CPU > 0 && raw.Memory > 0 {
		memGB := math.Round((float64(raw.Memory)/1024.0)*10.0) / 10.0
		specs = fmt.Sprintf("%s · %dC / %gG", shape, raw.CPU, memGB)
	}
	arch := "x86_64"
	if aliyunArmShapeRe.MatchString(shape) {
		arch = "arm64"
	}

	displayName := raw.InstanceName
	if displayName == "" {
		displayName = raw.HostName
	}
	if displayName == "" {
		displayName = raw.InstanceID
	}

	return CloudDiscoveredInstance{
		Provider:           "aliyun",
		InstanceID:         raw.InstanceID,
		DisplayName:        displayName,
		Region:             nonEmptyStr(raw.RegionID, fallbackRegion),
		Zone:               raw.ZoneID,
		Shape:              shape,
		Architecture:       arch,
		Specs:              specs,
		LifecycleState:     strings.ToUpper(nonEmptyStr(raw.Status, "UNKNOWN")),
		NetworkInterfaceID: primaryNIC,
		PrivateIP:          primaryPriv,
		PublicIP:           publicIP,
		EipAllocationID:    raw.EipAddress.AllocationID,
		IPv6List:           ipv6List,
	}
}

func listAliyunInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	raw, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeInstances", map[string]string{
		"PageSize": "100",
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Instances struct {
			Instance []aliyunInstanceRaw `json:"Instance"`
		} `json:"Instances"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	out := make([]CloudDiscoveredInstance, 0, len(resp.Instances.Instance))
	for _, it := range resp.Instances.Instance {
		out = append(out, mapAliyunInstance(it, account.Region))
	}
	return out, nil
}

func getAliyunInstanceDetail(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID string) (*CloudInstanceDetailResult, error) {
	idsJSON, _ := json.Marshal([]string{instanceID})
	raw, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "DescribeInstances", map[string]string{
		"InstanceIds": string(idsJSON),
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Instances struct {
			Instance []aliyunInstanceRaw `json:"Instance"`
		} `json:"Instances"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if len(resp.Instances.Instance) == 0 {
		return nil, fmt.Errorf("阿里云 ECS 实例 %s 不存在", instanceID)
	}
	m := mapAliyunInstance(resp.Instances.Instance[0], account.Region)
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

func aliyunPowerAction(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, action string) (string, error) {
	switch action {
	case "SOFTRESET", "RESET":
		force := "false"
		if action == "RESET" {
			force = "true"
		}
		if _, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "RebootInstance", map[string]string{
			"InstanceId": instanceID,
			"ForceStop":  force,
		}); err != nil {
			return "", err
		}
		return "REBOOTING", nil
	case "START":
		if _, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "StartInstance", map[string]string{
			"InstanceId": instanceID,
		}); err != nil {
			return "", err
		}
		return "STARTING", nil
	default:
		force := "false"
		if action == "STOP" {
			force = "true"
		}
		if _, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "StopInstance", map[string]string{
			"InstanceId": instanceID,
			"ForceStop":  force,
		}); err != nil {
			return "", err
		}
		return "STOPPING", nil
	}
}

func aliyunAllocateAndBindIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, oldAllocID string) (newAddr, allocID string, err error) {
	if oldAllocID != "" {
		if _, err = aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "UnassociateEipAddress", map[string]string{
			"AllocationId": oldAllocID,
			"InstanceId":   instanceID,
			"InstanceType": "EcsInstance",
		}); err != nil {
			return "", "", fmt.Errorf("解绑旧阿里云 EIP 失败：%w", err)
		}
	}

	rawAlloc, err := aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "AllocateEipAddress", map[string]string{
		"InternetChargeType": "PayByTraffic",
		"Bandwidth":          "5",
	})
	if err != nil {
		return "", "", err
	}
	var allocResp struct {
		AllocationID string `json:"AllocationId"`
		EipAddress   string `json:"EipAddress"`
	}
	if err := json.Unmarshal(rawAlloc, &allocResp); err != nil || allocResp.AllocationID == "" || allocResp.EipAddress == "" {
		return "", "", errors.New("阿里云申请 EIP 失败")
	}

	if _, err = aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "AssociateEipAddress", map[string]string{
		"AllocationId": allocResp.AllocationID,
		"InstanceId":   instanceID,
		"InstanceType": "EcsInstance",
	}); err != nil {
		_, _ = aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "ReleaseEipAddress", map[string]string{
			"AllocationId": allocResp.AllocationID,
		})
		return "", "", err
	}

	if oldAllocID != "" {
		_, _ = aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "ReleaseEipAddress", map[string]string{
			"AllocationId": oldAllocID,
		})
	}
	return allocResp.EipAddress, allocResp.AllocationID, nil
}

func aliyunDeletePublicIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, allocID string) error {
	if allocID == "" {
		return errors.New("该阿里云 ECS 实例绑定的是固定公网 IP（非弹性公网 EIP），请先转为 EIP 后再执行删除/更换。")
	}
	if _, err := aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "UnassociateEipAddress", map[string]string{
		"AllocationId": allocID,
		"InstanceId":   instanceID,
		"InstanceType": "EcsInstance",
	}); err != nil {
		return err
	}
	_, err := aliyunRPCRequest(ctx, "vpc", account.Region, secrets.AccessKeyID, secrets.SecretKey, "ReleaseEipAddress", map[string]string{
		"AllocationId": allocID,
	})
	return err
}

func aliyunAddIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, nicID, requestedAddr string) (string, error) {
	params := map[string]string{"NetworkInterfaceId": nicID}
	if parsed, err := netip.ParseAddr(strings.TrimSpace(requestedAddr)); err == nil && parsed.Is6() && !parsed.Is4In6() {
		params["Ipv6Address.1"] = strings.TrimSpace(requestedAddr)
	} else {
		params["Ipv6AddressCount"] = "1"
	}
	raw, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "AssignIpv6Addresses", params)
	if err != nil {
		return "", err
	}
	var resp struct {
		IPv6Sets struct {
			IPv6Address []string `json:"Ipv6Address"`
		} `json:"Ipv6Sets"`
	}
	_ = json.Unmarshal(raw, &resp)
	ip := ""
	if len(resp.IPv6Sets.IPv6Address) > 0 {
		ip = resp.IPv6Sets.IPv6Address[0]
	} else {
		ip = strings.TrimSpace(requestedAddr)
	}
	if ip == "" {
		return "", errors.New("阿里云未返回新增的 IPv6 地址（请确认 VPC/交换机已开启 IPv6）")
	}
	return ip, nil
}

func aliyunDeleteIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, nicID, address string) error {
	_, err := aliyunRPCRequest(ctx, "ecs", account.Region, secrets.AccessKeyID, secrets.SecretKey, "UnassignIpv6Addresses", map[string]string{
		"NetworkInterfaceId": nicID,
		"Ipv6Address.1":      address,
	})
	return err
}
