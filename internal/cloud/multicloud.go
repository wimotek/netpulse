package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var (
	awsRegionRegex      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	aliyunRegionRegex   = regexp.MustCompile(`^[a-z]{2,3}-[a-z0-9-]+$`)
	gcpRegionRegex      = regexp.MustCompile(`^[a-z]+-[a-z]+\d+$`)
	gcpZoneRegex        = regexp.MustCompile(`^[a-z]+-[a-z]+\d+-[a-z]$`)
	gcpProjectRegex     = regexp.MustCompile(`^[a-z][a-z0-9-]{4,30}$`)
	cloudInstanceIDRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,128}$`)
	multiCloudHTTP      = &http.Client{Timeout: 18 * time.Second}
)

// CloudDiscoveredInstance mirrors CloudDiscoveredInstance in models.ts.
type CloudDiscoveredInstance struct {
	Provider           string   `json:"provider"` // "aws" | "aliyun" | "tencent" | "gcp"
	InstanceID         string   `json:"instanceId"`
	DisplayName        string   `json:"displayName"`
	Region             string   `json:"region"`
	Zone               string   `json:"zone,omitempty"`
	Shape              string   `json:"shape"`
	Architecture       string   `json:"architecture"` // "arm64" | "x86_64"
	Specs              string   `json:"specs"`
	LifecycleState     string   `json:"lifecycleState"`
	NetworkInterfaceID string   `json:"networkInterfaceId,omitempty"`
	PrivateIP          string   `json:"privateIp,omitempty"`
	PublicIP           string   `json:"publicIp,omitempty"`
	EipAllocationID    string   `json:"eipAllocationId,omitempty"`
	EipAssociationID   string   `json:"eipAssociationId,omitempty"`
	IPv6List           []string `json:"ipv6List"`
	AlreadyImported    bool     `json:"alreadyImported"`
	ImportedHostID     string   `json:"importedHostId,omitempty"`
}

// CloudInstanceDetailResult returns live instance state and networking metadata.
type CloudInstanceDetailResult struct {
	LifecycleState     string
	Specs              string
	Zone               string
	NetworkInterfaceID string
	PublicIP           string
	PublicIPPresent    bool
	EipAllocationID    string
	EipAssociationID   string
	IPv6List           []string
	rawGCP             *gcpInstanceRaw
}

// GCPServiceAccountParsed holds validated fields extracted from a GCP service account JSON key.
type GCPServiceAccountParsed struct {
	ProjectID   string
	ClientEmail string
	PrivateKey  string
	TokenURI    string
}

// TCPProbeResult mirrors MonitorCheckSample returned by host TCP reachability probes.
type TCPProbeResult struct {
	Timestamp string `json:"timestamp"`
	Status    string `json:"status"` // "up" | "degraded" | "down"
	LatencyMs int    `json:"latencyMs"`
	Message   string `json:"message"`
}

func pyBool(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

// ValidateCloudRegion checks region identifiers strictly per cloud provider to prevent host injection.
func ValidateCloudRegion(provider, region string) bool {
	clean := strings.ToLower(strings.TrimSpace(region))
	if clean == "" {
		return false
	}
	switch provider {
	case "aws":
		return awsRegionRegex.MatchString(clean)
	case "aliyun":
		return aliyunRegionRegex.MatchString(clean) && len(clean) <= 32
	case "tencent":
		return tencentRegionRegex.MatchString(clean) && len(clean) <= 32
	case "gcp":
		return clean == "all" || gcpRegionRegex.MatchString(clean) || gcpZoneRegex.MatchString(clean)
	default:
		return false
	}
}

func IsValidGCPZone(zone string) bool {
	return gcpZoneRegex.MatchString(strings.ToLower(strings.TrimSpace(zone)))
}

func IsValidCloudInstanceID(id string) bool {
	return cloudInstanceIDRe.MatchString(strings.TrimSpace(id))
}

func MapCloudStateToHostStatus(state string) string {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "RUNNING", "ONLINE":
		return "online"
	case "PENDING", "PROVISIONING", "STAGING", "STARTING", "REBOOTING", "STOPPING", "SHUTTING-DOWN", "RESETTING":
		return "provisioning"
	case "STOPPED", "TERMINATED", "OFFLINE":
		return "offline"
	default:
		return "degraded"
	}
}

// ParseGCPServiceAccountJSON validates a GCP Service Account JSON key and verifies its RSA private key.
func ParseGCPServiceAccountJSON(rawJSON string) (GCPServiceAccountParsed, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return GCPServiceAccountParsed{}, errors.New("请粘贴或上传 GCP Service Account JSON 密钥文件")
	}
	var parsed struct {
		ProjectID   string `json:"project_id"`
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		TokenURI    string `json:"token_uri"`
	}
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return GCPServiceAccountParsed{}, errors.New("GCP JSON 格式无效，请确认粘贴了完整的服务账号 JSON")
	}
	projectID := strings.TrimSpace(parsed.ProjectID)
	clientEmail := strings.TrimSpace(parsed.ClientEmail)
	privateKey := strings.TrimSpace(parsed.PrivateKey)
	tokenURI := strings.TrimSpace(parsed.TokenURI)
	if tokenURI == "" {
		tokenURI = "https://oauth2.googleapis.com/token"
	}
	if !gcpProjectRegex.MatchString(projectID) {
		return GCPServiceAccountParsed{}, errors.New("JSON 中缺少有效的 project_id 字段")
	}
	if clientEmail == "" || !strings.Contains(clientEmail, "@") {
		return GCPServiceAccountParsed{}, errors.New("JSON 中缺少有效的 client_email 字段")
	}
	if !strings.Contains(privateKey, "PRIVATE KEY") {
		return GCPServiceAccountParsed{}, errors.New("JSON 中缺少有效的 PEM private_key 字段")
	}
	if _, err := parseRSAPrivateKey(privateKey); err != nil {
		return GCPServiceAccountParsed{}, errors.New("JSON 中的 private_key 无法解析为有效 RSA 私钥")
	}
	if tokenURI != "https://oauth2.googleapis.com/token" {
		return GCPServiceAccountParsed{}, errors.New("仅允许标准 Google OAuth2 token_uri (https://oauth2.googleapis.com/token)")
	}
	return GCPServiceAccountParsed{
		ProjectID:   projectID,
		ClientEmail: clientEmail,
		PrivateKey:  privateKey,
		TokenURI:    tokenURI,
	}, nil
}

// ProbeTCP performs a real TCP handshake reachability probe and measures latency in milliseconds.
func ProbeTCP(host string, port int, timeout time.Duration) TCPProbeResult {
	if port < 1 || port > 65535 {
		port = 22
	}
	if timeout <= 0 {
		timeout = 4500 * time.Millisecond
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	latency := int(time.Since(start).Milliseconds())
	now := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		return TCPProbeResult{
			Timestamp: now,
			Status:    "down",
			LatencyMs: latency,
			Message:   err.Error(),
		}
	}
	_ = conn.Close()
	status := "up"
	if latency > 1500 {
		status = "degraded"
	}
	return TCPProbeResult{
		Timestamp: now,
		Status:    status,
		LatencyMs: latency,
		Message:   fmt.Sprintf("TCP :%d connected in %dms", port, latency),
	}
}

// ---------------- Unified Multi-Cloud Dispatcher (AWS / Aliyun / GCP) ----------------

func ListCloudAccountInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	switch account.Provider {
	case "aws":
		return listAwsInstances(ctx, account, secrets)
	case "aliyun":
		return listAliyunInstances(ctx, account, secrets)
	case "tencent":
		return listTencentInstances(ctx, account, secrets)
	case "gcp":
		return listGcpInstances(ctx, account, secrets)
	default:
		return nil, fmt.Errorf("unsupported cloud provider: %s", account.Provider)
	}
}

func TestCloudAccount(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) (int, error) {
	list, err := ListCloudAccountInstances(ctx, account, secrets)
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

func GetCloudHostDetail(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost) (*CloudInstanceDetailResult, error) {
	switch account.Provider {
	case "aws":
		return getAwsInstanceDetail(ctx, account, secrets, host.InstanceID)
	case "aliyun":
		return getAliyunInstanceDetail(ctx, account, secrets, host.InstanceID)
	case "tencent":
		return getTencentInstanceDetail(ctx, account, secrets, host.InstanceID)
	case "gcp":
		return getGcpInstanceDetail(ctx, account, secrets, host.InstanceID, host.CloudZone)
	default:
		return nil, fmt.Errorf("unsupported cloud provider: %s", account.Provider)
	}
}

func CloudHostPowerAction(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost, action string) (string, error) {
	act := strings.ToUpper(strings.TrimSpace(action))
	if !allowedPowerAction[act] {
		return "", fmt.Errorf("unsupported power action: %s", action)
	}
	switch account.Provider {
	case "aws":
		return awsPowerAction(ctx, account, secrets, host.InstanceID, act)
	case "aliyun":
		return aliyunPowerAction(ctx, account, secrets, host.InstanceID, act)
	case "tencent":
		return tencentPowerAction(ctx, account, secrets, host.InstanceID, act)
	case "gcp":
		return gcpPowerAction(ctx, account, secrets, host.InstanceID, host.CloudZone, act)
	default:
		return "", fmt.Errorf("unsupported cloud provider: %s", account.Provider)
	}
}

func CloudHostAddIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost) (newAddr, allocID, assocID string, err error) {
	switch account.Provider {
	case "aws":
		return awsAllocateAndBindIPv4(ctx, account, secrets, host.InstanceID, "", "")
	case "aliyun":
		newAddr, allocID, err = aliyunAllocateAndBindIPv4(ctx, account, secrets, host.InstanceID, "")
		return newAddr, allocID, "", err
	case "tencent":
		newAddr, allocID, err = tencentAllocateAndBindIPv4(ctx, account, secrets, host.InstanceID, "")
		return newAddr, allocID, "", err
	case "gcp":
		newAddr, err = gcpAllocateOrSwapIPv4(ctx, account, secrets, host.InstanceID, host.CloudZone, false)
		return newAddr, "", "", err
	default:
		return "", "", "", fmt.Errorf("unsupported cloud provider: %s", account.Provider)
	}
}

func CloudHostSwapIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost) (oldAddr, newAddr, allocID, assocID string, err error) {
	oldAddr = host.IPv4
	switch account.Provider {
	case "aws":
		oldAlloc := host.CloudEipAllocationID
		oldAssoc := host.CloudAllocationAssociationID
		if oldAlloc == "" {
			oldAlloc, oldAssoc, _ = awsLookupEipForInstance(ctx, account.Region, secrets, host.InstanceID)
		}
		newAddr, allocID, assocID, err = awsAllocateAndBindIPv4(ctx, account, secrets, host.InstanceID, oldAlloc, oldAssoc)
		return oldAddr, newAddr, allocID, assocID, err
	case "aliyun":
		oldAlloc := host.CloudEipAllocationID
		if oldAlloc == "" {
			if det, detErr := getAliyunInstanceDetail(ctx, account, secrets, host.InstanceID); detErr == nil && det != nil {
				oldAlloc = det.EipAllocationID
			}
		}
		newAddr, allocID, err = aliyunAllocateAndBindIPv4(ctx, account, secrets, host.InstanceID, oldAlloc)
		return oldAddr, newAddr, allocID, "", err
	case "tencent":
		oldAlloc := host.CloudEipAllocationID
		if oldAlloc == "" && !isTencentLighthouseID(host.InstanceID) {
			if det, detErr := getTencentInstanceDetail(ctx, account, secrets, host.InstanceID); detErr == nil && det != nil {
				oldAlloc = det.EipAllocationID
			}
		}
		newAddr, allocID, err = tencentAllocateAndBindIPv4(ctx, account, secrets, host.InstanceID, oldAlloc)
		return oldAddr, newAddr, allocID, "", err
	case "gcp":
		newAddr, err = gcpAllocateOrSwapIPv4(ctx, account, secrets, host.InstanceID, host.CloudZone, true)
		return oldAddr, newAddr, "", "", err
	default:
		return oldAddr, "", "", "", fmt.Errorf("unsupported cloud provider: %s", account.Provider)
	}
}

func CloudHostDeleteIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost) error {
	switch account.Provider {
	case "aws":
		return awsDeletePublicIPv4(ctx, account, secrets, host.InstanceID, host.CloudEipAllocationID, host.CloudAllocationAssociationID)
	case "aliyun":
		return aliyunDeletePublicIPv4(ctx, account, secrets, host.InstanceID, host.CloudEipAllocationID)
	case "tencent":
		return tencentDeletePublicIPv4(ctx, account, secrets, host.InstanceID, host.CloudEipAllocationID)
	case "gcp":
		return gcpDeletePublicIPv4(ctx, account, secrets, host.InstanceID, host.CloudZone)
	default:
		return fmt.Errorf("unsupported cloud provider: %s", account.Provider)
	}
}

func CloudHostAddIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost, requestedAddr string) (string, error) {
	if account.Provider == "gcp" {
		list, err := gcpToggleIPv6(ctx, account, secrets, host.InstanceID, host.CloudZone, true)
		if err != nil {
			return "", err
		}
		if len(list) == 0 {
			return "", errors.New("GCP 已切换双栈，但尚未分配外部 IPv6（请确认子网已开启 IPv6）")
		}
		return list[0], nil
	}
	nicID := host.CloudNetworkInterfaceID
	if nicID == "" {
		if det, err := GetCloudHostDetail(ctx, account, secrets, host); err == nil && det != nil {
			nicID = det.NetworkInterfaceID
		}
	}
	if nicID == "" {
		return "", errors.New("未获取到主网卡 ID (ENI)，请先点击检测刷新状态")
	}
	if account.Provider == "tencent" && isTencentLighthouseID(host.InstanceID) {
		return "", errors.New("腾讯云轻量应用服务器暂不支持通过 VPC ENI API 分配 IPv6 地址")
	}
	if account.Provider == "aws" {
		return awsAddIPv6(ctx, account, secrets, nicID, requestedAddr)
	}
	if account.Provider == "tencent" {
		return tencentAddIPv6(ctx, account, secrets, nicID, requestedAddr)
	}
	return aliyunAddIPv6(ctx, account, secrets, nicID, requestedAddr)
}

func CloudHostDeleteIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, host store.StoredCloudHost, address string) error {
	if account.Provider == "gcp" {
		_, err := gcpToggleIPv6(ctx, account, secrets, host.InstanceID, host.CloudZone, false)
		return err
	}
	nicID := host.CloudNetworkInterfaceID
	if nicID == "" {
		if det, err := GetCloudHostDetail(ctx, account, secrets, host); err == nil && det != nil {
			nicID = det.NetworkInterfaceID
		}
	}
	if nicID == "" {
		return errors.New("未获取到主网卡 ID (ENI)，请先点击检测刷新状态")
	}
	if account.Provider == "tencent" && isTencentLighthouseID(host.InstanceID) {
		return errors.New("腾讯云轻量应用服务器暂不支持通过 VPC ENI API 释放 IPv6 地址")
	}
	if account.Provider == "aws" {
		return awsDeleteIPv6(ctx, account, secrets, nicID, address)
	}
	if account.Provider == "tencent" {
		return tencentDeleteIPv6(ctx, account, secrets, nicID, address)
	}
	return aliyunDeleteIPv6(ctx, account, secrets, nicID, address)
}
