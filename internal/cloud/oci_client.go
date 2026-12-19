package cloud

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var (
	ociRegionRegex     = regexp.MustCompile(`^[a-z]{2}-[a-z0-9-]+-\d+$`)
	ociOCIDRegex       = regexp.MustCompile(`^ocid1\.[a-z0-9_-]+\.[a-z0-9_-]*\.[a-z0-9_-]*\.[a-zA-Z0-9._-]+$`)
	ociPEMBlockRegex   = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	ociPrefixStripRe   = regexp.MustCompile(`(?i)^(?:tenancy|user|compartment|subnet|ocid)\s*[:=]\s*`)
	ociZeroWidthRe     = regexp.MustCompile("[\u200B-\u200D\uFEFF]")
	ociEdgeQuotesRe    = regexp.MustCompile("^['\"`]+|['\"`]+$")
	sshSafeCommentRe   = regexp.MustCompile(`[^a-zA-Z0-9._@-]`)
	ociClockSkewMs     atomic.Int64
	ociHTTPClient      = &http.Client{Timeout: 20 * time.Second}
	allowedPowerAction = map[string]bool{
		"SOFTRESET": true,
		"RESET":     true,
		"START":     true,
		"SOFTSTOP":  true,
		"STOP":      true,
	}
)

// OciAuthCredentials holds verified OCI request signing credentials.
type OciAuthCredentials struct {
	Region          string
	TenancyOCID     string
	UserOCID        string
	CompartmentOCID string
	Fingerprint     string
	PrivateKeyPEM   string
	PrivateKey      *rsa.PrivateKey
}

type OciRegionSummary struct {
	RegionName   string `json:"regionName"`
	RegionKey    string `json:"regionKey"`
	Status       string `json:"status"`
	IsHomeRegion bool   `json:"isHomeRegion"`
}

type OciCompartmentSummary struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type OciSubnetSummary struct {
	ID            string `json:"id"`
	DisplayName   string `json:"displayName"`
	CIDRBlock     string `json:"cidrBlock"`
	IPv6CIDRBlock string `json:"ipv6CidrBlock,omitempty"`
	IsPublic      bool   `json:"isPublic"`
	VcnID         string `json:"vcnId"`
}

type OciDiscoveredResources struct {
	Fingerprint         string                  `json:"fingerprint"`
	HomeRegion          string                  `json:"homeRegion,omitempty"`
	Regions             []OciRegionSummary      `json:"regions"`
	Compartments        []OciCompartmentSummary `json:"compartments"`
	AvailabilityDomains []string                `json:"availabilityDomains"`
	Subnets             []OciSubnetSummary      `json:"subnets"`
	InstanceCount       int                     `json:"instanceCount"`
}

type OciImageSummary struct {
	ID                      string `json:"id"`
	DisplayName             string `json:"displayName"`
	OperatingSystem         string `json:"operatingSystem"`
	OperatingSystemVersion  string `json:"operatingSystemVersion"`
	TimeCreated             string `json:"timeCreated,omitempty"`
}

type OciVnicSummary struct {
	InstanceID         string               `json:"instanceId"`
	InstanceName       string               `json:"instanceName"`
	InstanceShape      string               `json:"instanceShape"`
	InstanceState      string               `json:"instanceState"`
	AvailabilityDomain string               `json:"availabilityDomain"`
	VnicID             string               `json:"vnicId"`
	VnicName           string               `json:"vnicName"`
	SubnetID           string               `json:"subnetId"`
	IsPrimary          bool                 `json:"isPrimary"`
	PrivateIP          string               `json:"privateIp"`
	PrimaryPrivateIPID string               `json:"primaryPrivateIpId"`
	PublicIP           string               `json:"publicIp,omitempty"`
	PublicIPID         string               `json:"publicIpId,omitempty"`
	PublicIPLifetime   string               `json:"publicIpLifetime,omitempty"`
	IPv6s              []store.OciIPv6Entry `json:"ipv6s"`
}

type OciDiscoveredInstance struct {
	InstanceID         string               `json:"instanceId"`
	DisplayName        string               `json:"displayName"`
	Region             string               `json:"region"`
	AvailabilityDomain string               `json:"availabilityDomain"`
	Shape              string               `json:"shape"`
	OCPUs              float64              `json:"ocpus,omitempty"`
	MemoryInGBs        float64              `json:"memoryInGBs,omitempty"`
	Architecture       string               `json:"architecture"`
	Specs              string               `json:"specs"`
	LifecycleState     string               `json:"lifecycleState"`
	VnicID             string               `json:"vnicId,omitempty"`
	PrimaryPrivateIPID string               `json:"primaryPrivateIpId,omitempty"`
	PrivateIP          string               `json:"privateIp,omitempty"`
	PublicIP           string               `json:"publicIp,omitempty"`
	PublicIPID         string               `json:"publicIpId,omitempty"`
	PublicIPLifetime   string               `json:"publicIpLifetime,omitempty"`
	IPv6List           []string             `json:"ipv6List"`
	IPv6Entries        []store.OciIPv6Entry `json:"ipv6Entries,omitempty"`
	TimeCreated        string               `json:"timeCreated,omitempty"`
	AlreadyImported    bool                 `json:"alreadyImported"`
	ImportedHostID     string               `json:"importedHostId,omitempty"`
}

type OciInstanceDetail struct {
	DisplayName        string
	LifecycleState     string
	Shape              string
	Specs              string
	AvailabilityDomain string
	VnicID             string
	PrimaryPrivateIPID string
	PublicIP           string
	PublicIPPresent    bool
	PublicIPID         string
	PublicIPLifetime   string
	IPv6List           []string
	IPv6Entries        []store.OciIPv6Entry
}

type OciVnicIPv6SubnetInfo struct {
	VnicID              string
	VnicCompartmentID   string
	SubnetID            string
	SubnetCompartmentID string
	CIDRs               []string
	RawSubnetCIDRs      []string
	PrimaryCIDR         string
	Prefix              string
	ExistingIPv6s       []string
	VnicAddressCIDRs    []string
}

type OciIPv6LookupResult struct {
	IPv6ID       string
	MatchedIP    string
	AllEntries   []store.OciIPv6Entry
	IsPrefixOnly bool
	Error        string
}

type OciAPIResponse struct {
	OK           bool
	Status       int
	Body         []byte
	Error        string
	ErrorCode    string
	OpcRequestID string
}

// IsValidOciRegion validates OCI region identifiers such as ap-tokyo-1 or us-ashburn-1.
func IsValidOciRegion(region string) bool {
	return ociRegionRegex.MatchString(strings.ToLower(strings.TrimSpace(region)))
}

// SanitizeOCID strips invisible characters, quotes, and pasted key=value prefixes.
func SanitizeOCID(raw string) string {
	s := ociZeroWidthRe.ReplaceAllString(raw, "")
	s = strings.TrimSpace(s)
	s = ociEdgeQuotesRe.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)
	s = ociPrefixStripRe.ReplaceAllString(s, "")
	s = ociEdgeQuotesRe.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// IsValidOCID verifies OCI resource identifier format to prevent path/host injection.
func IsValidOCID(ocid string) bool {
	return ociOCIDRegex.MatchString(SanitizeOCID(ocid))
}

// NormalizeOciPEM cleans whitespace, escaped newlines, and Oracle OCI_API_KEY trailer lines.
func NormalizeOciPEM(raw string) (string, error) {
	cleaned := ociZeroWidthRe.ReplaceAllString(raw, "")
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	cleaned = strings.TrimSpace(cleaned)

	if strings.Contains(cleaned, `\n`) && !strings.Contains(cleaned, "\n") {
		cleaned = strings.ReplaceAll(cleaned, `\n`, "\n")
	}

	if cleaned == "" || !strings.Contains(cleaned, "BEGIN") || !strings.Contains(cleaned, "PRIVATE KEY") {
		return "", errors.New("无效的 PEM 私钥格式（需包含 -----BEGIN RSA PRIVATE KEY----- 或 -----BEGIN PRIVATE KEY-----）")
	}
	if strings.Contains(cleaned, "BEGIN ENCRYPTED PRIVATE KEY") ||
		strings.Contains(cleaned, "Proc-Type: 4,ENCRYPTED") ||
		strings.Contains(cleaned, "DEK-Info:") {
		return "", errors.New("检测到带口令加密的 PEM 私钥，暂不支持口令解密。请先去除私钥口令（例如执行 openssl rsa -in key.pem -out key_plain.pem）后再上传")
	}

	if match := ociPEMBlockRegex.FindString(cleaned); match != "" {
		cleaned = match
	}
	return strings.TrimSpace(cleaned) + "\n", nil
}

func parseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("failed to decode PEM private key block")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("cannot parse RSA private key: %w", err)
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("OCI API key must be an RSA private key")
	}
	return rsaKey, nil
}

// ComputeOciFingerprint computes the exact MD5 colon-separated fingerprint of the SPKI DER public key.
func ComputeOciFingerprint(privateKeyPEM string) (string, error) {
	norm, err := NormalizeOciPEM(privateKeyPEM)
	if err != nil {
		return "", err
	}
	priv, err := parseRSAPrivateKey(norm)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", fmt.Errorf("failed to marshal public key: %w", err)
	}
	sum := md5.Sum(der)
	hexStr := hex.EncodeToString(sum[:])
	parts := make([]string, 0, 16)
	for i := 0; i < len(hexStr); i += 2 {
		parts = append(parts, hexStr[i:i+2])
	}
	return strings.Join(parts, ":"), nil
}

// BuildOciCredsFromProfile derives normalized credentials and RSA signing key from a stored profile.
func BuildOciCredsFromProfile(profile store.StoredOciProfile, privateKeyPEM string) (OciAuthCredentials, error) {
	norm, err := NormalizeOciPEM(privateKeyPEM)
	if err != nil {
		return OciAuthCredentials{}, err
	}
	priv, err := parseRSAPrivateKey(norm)
	if err != nil {
		return OciAuthCredentials{}, err
	}
	fp, err := ComputeOciFingerprint(norm)
	if err != nil {
		return OciAuthCredentials{}, err
	}
	tenancy := SanitizeOCID(profile.TenancyOCID)
	user := SanitizeOCID(profile.UserOCID)
	comp := SanitizeOCID(profile.CompartmentOCID)
	if comp == "" {
		comp = tenancy
	}
	return OciAuthCredentials{
		Region:          strings.ToLower(strings.TrimSpace(profile.Region)),
		TenancyOCID:     tenancy,
		UserOCID:        user,
		CompartmentOCID: comp,
		Fingerprint:     fp,
		PrivateKeyPEM:   norm,
		PrivateKey:      priv,
	}, nil
}

func maskOCID(ocid string) string {
	s := SanitizeOCID(ocid)
	if len(s) <= 24 {
		return s
	}
	return s[:18] + "..." + s[len(s)-6:]
}

func formatOciAuthFailure(status int, rawMsg string, creds OciAuthCredentials, host string) string {
	if status == 401 {
		lowerT := strings.ToLower(creds.TenancyOCID)
		lowerU := strings.ToLower(creds.UserOCID)
		if strings.Contains(lowerT, "aaaaaaaademo") || strings.Contains(lowerT, "aaaaaaaaexample") ||
			strings.Contains(lowerU, "aaaaaaaademo") || strings.Contains(lowerU, "aaaaaaaaexample") {
			return fmt.Sprintf("OCI 鉴权失败（401）：当前选中的是示例占位凭据（Tenancy=%s），请在下拉框切换到你真实添加的 OCI 账号。", maskOCID(creds.TenancyOCID))
		}
		return fmt.Sprintf(
			"OCI 鉴权失败（401 %s）。当前请求参数：Region=%s，派生指纹=%s，Tenancy=%s，User=%s。请核对 API 公钥指纹、Tenancy/User OCID 及区域订阅状态（Host: %s）。",
			rawMsg, creds.Region, creds.Fingerprint, maskOCID(creds.TenancyOCID), maskOCID(creds.UserOCID), host,
		)
	}
	if status == 404 && strings.Contains(strings.ToLower(rawMsg), "notauthorizedornotfound") {
		return fmt.Sprintf("OCI 返回 404 NotAuthorizedOrNotFound（%s）：请确认 Compartment OCID 正确且当前用户拥有读取该区域（%s）计算资源的权限。", rawMsg, creds.Region)
	}
	return rawMsg
}

// OciAPIRequest performs a signed OCI REST API call with UTC clock-skew self-healing and optional 429 retry.
func OciAPIRequest(ctx context.Context, creds OciAuthCredentials, service, method, apiPath string, body any, noRetryOn429 bool) OciAPIResponse {
	region := strings.ToLower(strings.TrimSpace(creds.Region))
	if !IsValidOciRegion(region) {
		return OciAPIResponse{OK: false, Status: 400, Error: "Invalid OCI region: " + creds.Region}
	}
	if service != "identity" && service != "iaas" {
		return OciAPIResponse{OK: false, Status: 400, Error: "Invalid OCI service"}
	}
	priv := creds.PrivateKey
	if priv == nil {
		norm, err := NormalizeOciPEM(creds.PrivateKeyPEM)
		if err != nil {
			return OciAPIResponse{OK: false, Status: 400, Error: err.Error()}
		}
		priv, err = parseRSAPrivateKey(norm)
		if err != nil {
			return OciAPIResponse{OK: false, Status: 400, Error: err.Error()}
		}
	}

	host := fmt.Sprintf("%s.%s.oraclecloud.com", service, region)
	hasBody := false
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return OciAPIResponse{OK: false, Status: 400, Error: err.Error()}
		}
		hasBody = true
	} else if method == http.MethodPost || method == http.MethodPut {
		bodyBytes = []byte{}
		hasBody = true
	}

	executeOnce := func(dateOverride *time.Time) (OciAPIResponse, string) {
		nowUTC := time.Now().UTC().Add(time.Duration(ociClockSkewMs.Load()) * time.Millisecond)
		if dateOverride != nil {
			nowUTC = dateOverride.UTC()
		}
		dateHeader := nowUTC.Format(http.TimeFormat)

		headersToSign := []string{"date", "(request-target)", "host"}
		signingLines := []string{
			"date: " + dateHeader,
			"(request-target): " + strings.ToLower(method) + " " + apiPath,
			"host: " + host,
		}

		var contentSHA string
		if hasBody {
			sum := sha256.Sum256(bodyBytes)
			contentSHA = base64.StdEncoding.EncodeToString(sum[:])
			headersToSign = append(headersToSign, "content-length", "content-type", "x-content-sha256")
			signingLines = append(signingLines,
				"content-length: "+strconv.Itoa(len(bodyBytes)),
				"content-type: application/json",
				"x-content-sha256: "+contentSHA,
			)
		}

		signingString := strings.Join(signingLines, "\n")
		digest := sha256.Sum256([]byte(signingString))
		sigBytes, err := rsa.SignPKCS1v15(rand.Reader, priv, stdcrypto.SHA256, digest[:])
		if err != nil {
			return OciAPIResponse{OK: false, Status: 400, Error: "OCI request signing failed: " + err.Error()}, ""
		}
		sigB64 := base64.StdEncoding.EncodeToString(sigBytes)
		keyID := fmt.Sprintf("%s/%s/%s", SanitizeOCID(creds.TenancyOCID), SanitizeOCID(creds.UserOCID), strings.ToLower(strings.TrimSpace(creds.Fingerprint)))
		authHeader := fmt.Sprintf(`Signature version="1",keyId="%s",algorithm="rsa-sha256",headers="%s",signature="%s"`, keyID, strings.Join(headersToSign, " "), sigB64)

		var reqBody io.Reader
		if hasBody {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+host+apiPath, reqBody)
		if err != nil {
			return OciAPIResponse{OK: false, Status: 0, Error: err.Error()}, ""
		}
		req.Host = host
		req.Header.Set("Date", dateHeader)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", authHeader)
		if hasBody {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Content-Sha256", contentSHA)
			req.ContentLength = int64(len(bodyBytes))
		}

		resp, err := ociHTTPClient.Do(req)
		if err != nil {
			return OciAPIResponse{OK: false, Status: 0, Error: err.Error()}, ""
		}
		defer resp.Body.Close()
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		serverDate := resp.Header.Get("Date")
		opcReqID := resp.Header.Get("opc-request-id")

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			var errObj struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(rawResp, &errObj)
			msg := errObj.Message
			if msg == "" {
				msg = errObj.Code
			}
			if msg == "" {
				msg = fmt.Sprintf("OCI HTTP %d", resp.StatusCode)
			}
			return OciAPIResponse{
				OK:           false,
				Status:       resp.StatusCode,
				Body:         rawResp,
				Error:        msg,
				ErrorCode:    errObj.Code,
				OpcRequestID: opcReqID,
			}, serverDate
		}
		return OciAPIResponse{
			OK:           true,
			Status:       resp.StatusCode,
			Body:         rawResp,
			OpcRequestID: opcReqID,
		}, serverDate
	}

	attempt, serverDate := executeOnce(nil)

	// Auto-heal local UTC clock drift when OCI returns 401 with an authoritative Date header
	if !attempt.OK && attempt.Status == 401 && serverDate != "" {
		if serverTime, err := http.ParseTime(serverDate); err == nil {
			skew := serverTime.Sub(time.Now().UTC()).Milliseconds()
			prev := ociClockSkewMs.Load()
			diff := skew - prev
			if diff < 0 {
				diff = -diff
			}
			if diff > 30_000 {
				ociClockSkewMs.Store(skew)
				slog.Warn("OCI clock drift detected; syncing offset and retrying", "skewSec", skew/1000, "host", host)
				adjusted := time.Now().UTC().Add(time.Duration(skew) * time.Millisecond)
				attempt, _ = executeOnce(&adjusted)
			}
		}
	}

	if !noRetryOn429 {
		for retry := 0; retry < 2 && !attempt.OK && attempt.Status == 429; retry++ {
			select {
			case <-ctx.Done():
				return OciAPIResponse{OK: false, Status: 0, Error: ctx.Err().Error()}
			case <-time.After(time.Duration(600*(retry+1)) * time.Millisecond):
			}
			attempt, _ = executeOnce(nil)
		}
	}

	if !attempt.OK {
		attempt.Error = formatOciAuthFailure(attempt.Status, attempt.Error, creds, host)
	}
	return attempt
}

func ociIPv6ResourceRequest(ctx context.Context, creds OciAuthCredentials, method, suffix string) OciAPIResponse {
	primary := OciAPIRequest(ctx, creds, "iaas", method, "/20160918/ipv6"+suffix, nil, false)
	if primary.OK || primary.Status != 404 {
		return primary
	}
	return OciAPIRequest(ctx, creds, "iaas", method, "/20160918/ipv6s"+suffix, nil, false)
}

// DiscoverOciResources queries Identity + VirtualNetwork + Compute in parallel to populate an OCI profile.
func DiscoverOciResources(ctx context.Context, region, tenancyOCID, userOCID, compartmentOCID, privateKeyPEM string) (*OciDiscoveredResources, error) {
	norm, err := NormalizeOciPEM(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	priv, err := parseRSAPrivateKey(norm)
	if err != nil {
		return nil, err
	}
	fp, err := ComputeOciFingerprint(norm)
	if err != nil {
		return nil, err
	}

	cleanTenancy := SanitizeOCID(tenancyOCID)
	cleanUser := SanitizeOCID(userOCID)
	cleanComp := SanitizeOCID(compartmentOCID)
	if cleanComp == "" {
		cleanComp = cleanTenancy
	}
	if !IsValidOCID(cleanTenancy) {
		return nil, errors.New("Invalid Tenancy OCID format (must start with ocid1.tenancy...)")
	}
	if !IsValidOCID(cleanUser) {
		return nil, errors.New("Invalid User OCID format (must start with ocid1.user...)")
	}

	creds := OciAuthCredentials{
		Region:          strings.ToLower(strings.TrimSpace(region)),
		TenancyOCID:     cleanTenancy,
		UserOCID:        cleanUser,
		CompartmentOCID: cleanComp,
		Fingerprint:     fp,
		PrivateKeyPEM:   norm,
		PrivateKey:      priv,
	}

	adRes := OciAPIRequest(ctx, creds, "identity", http.MethodGet, "/20160918/availabilityDomains?compartmentId="+url.QueryEscape(cleanComp), nil, false)
	if !adRes.OK {
		return nil, fmt.Errorf("OCI Identity auth/AD lookup failed (HTTP %d): %s", adRes.Status, adRes.Error)
	}
	var rawADs []struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(adRes.Body, &rawADs)
	ads := make([]string, 0, len(rawADs))
	for _, a := range rawADs {
		if a.Name != "" {
			ads = append(ads, a.Name)
		}
	}

	var (
		regRes, compRes, subRes, instRes OciAPIResponse
		wg                               sync.WaitGroup
	)
	wg.Add(4)
	go func() {
		defer wg.Done()
		regRes = OciAPIRequest(ctx, creds, "identity", http.MethodGet, "/20160918/tenancies/"+url.PathEscape(cleanTenancy)+"/regionSubscriptions", nil, false)
	}()
	go func() {
		defer wg.Done()
		compRes = OciAPIRequest(ctx, creds, "identity", http.MethodGet, "/20160918/compartments?compartmentId="+url.QueryEscape(cleanTenancy)+"&compartmentIdInSubtree=true&accessLevel=ACCESSIBLE", nil, false)
	}()
	go func() {
		defer wg.Done()
		subRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/subnets?compartmentId="+url.QueryEscape(cleanComp), nil, false)
	}()
	go func() {
		defer wg.Done()
		instRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/instances?compartmentId="+url.QueryEscape(cleanComp), nil, false)
	}()
	wg.Wait()

	var rawRegions []OciRegionSummary
	if regRes.OK {
		_ = json.Unmarshal(regRes.Body, &rawRegions)
	}
	regions := make([]OciRegionSummary, 0, len(rawRegions))
	homeRegion := ""
	for _, r := range rawRegions {
		if r.RegionName != "" {
			regions = append(regions, r)
			if r.IsHomeRegion && homeRegion == "" {
				homeRegion = r.RegionName
			}
		}
	}

	compartments := []OciCompartmentSummary{{ID: cleanTenancy, Name: "Root Tenancy (Default)", Description: "Root compartment"}}
	if compRes.OK {
		var rawComps []struct {
			ID             string `json:"id"`
			Name           string `json:"name"`
			Description    string `json:"description"`
			LifecycleState string `json:"lifecycleState"`
		}
		_ = json.Unmarshal(compRes.Body, &rawComps)
		for _, c := range rawComps {
			if c.LifecycleState == "ACTIVE" {
				compartments = append(compartments, OciCompartmentSummary{ID: c.ID, Name: c.Name, Description: c.Description})
			}
		}
	}

	subnets := []OciSubnetSummary{}
	if subRes.OK {
		var rawSubs []struct {
			ID                    string `json:"id"`
			DisplayName           string `json:"displayName"`
			CIDRBlock             string `json:"cidrBlock"`
			IPv6CIDRBlock         string `json:"ipv6CidrBlock"`
			ProhibitPublicIPOnVnic bool  `json:"prohibitPublicIpOnVnic"`
			VcnID                 string `json:"vcnId"`
			LifecycleState        string `json:"lifecycleState"`
		}
		_ = json.Unmarshal(subRes.Body, &rawSubs)
		for _, s := range rawSubs {
			if s.LifecycleState == "AVAILABLE" || s.LifecycleState == "" {
				dn := s.DisplayName
				if dn == "" {
					dn = s.CIDRBlock
				}
				subnets = append(subnets, OciSubnetSummary{
					ID:            s.ID,
					DisplayName:   dn,
					CIDRBlock:     s.CIDRBlock,
					IPv6CIDRBlock: s.IPv6CIDRBlock,
					IsPublic:      !s.ProhibitPublicIPOnVnic,
					VcnID:         s.VcnID,
				})
			}
		}
	}

	activeInstances := 0
	if instRes.OK {
		var rawInst []struct {
			LifecycleState string `json:"lifecycleState"`
		}
		_ = json.Unmarshal(instRes.Body, &rawInst)
		for _, i := range rawInst {
			st := strings.ToUpper(i.LifecycleState)
			if st != "" && st != "TERMINATED" && st != "TERMINATING" {
				activeInstances++
			}
		}
	}

	return &OciDiscoveredResources{
		Fingerprint:         fp,
		HomeRegion:          homeRegion,
		Regions:             regions,
		Compartments:        compartments,
		AvailabilityDomains: ads,
		Subnets:             subnets,
		InstanceCount:       activeInstances,
	}, nil
}

// ListOciImages returns region-specific OS images compatible with the given compute shape.
func ListOciImages(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, shape string) ([]OciImageSummary, error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("compartmentId", creds.CompartmentOCID)
	q.Set("shape", shape)
	q.Set("sortBy", "TIMECREATED")
	q.Set("sortOrder", "DESC")
	q.Set("limit", "30")

	res := OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/images?"+q.Encode(), nil, false)
	if !res.OK {
		return nil, errors.New(res.Error)
	}
	var images []OciImageSummary
	if err := json.Unmarshal(res.Body, &images); err != nil {
		return nil, err
	}
	if images == nil {
		images = []OciImageSummary{}
	}
	return images, nil
}

// ---------------- IPv6 Canonicalization Helpers (net/netip) ----------------

func CanonicalIPv6Key(raw string) string {
	clean := strings.TrimSpace(raw)
	if idx := strings.IndexByte(clean, '/'); idx > 0 {
		clean = clean[:idx]
	}
	if idx := strings.IndexByte(clean, '%'); idx > 0 {
		clean = clean[:idx]
	}
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ""
	}
	b := addr.As16()
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
		b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
	)
}

func SameIPv6(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ka := CanonicalIPv6Key(a)
	kb := CanonicalIPv6Key(b)
	if ka != "" && kb != "" {
		return ka == kb
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func ExtractIPv6Slash64Prefix(raw string) string {
	clean := strings.TrimSpace(raw)
	if idx := strings.IndexByte(clean, '/'); idx > 0 {
		clean = clean[:idx]
	}
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ""
	}
	b := addr.As16()
	g := make([]string, 4)
	for i := 0; i < 4; i++ {
		val := uint16(b[i*2])<<8 | uint16(b[i*2+1])
		g[i] = fmt.Sprintf("%x", val)
	}
	return strings.Join(g, ":") + "::"
}

func canonicalCIDRKey(cidr string) string {
	parts := strings.SplitN(strings.TrimSpace(cidr), "/", 2)
	key := CanonicalIPv6Key(parts[0])
	length := "64"
	if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		length = strings.TrimSpace(parts[1])
	}
	if key != "" {
		return key + "/" + length
	}
	return strings.ToLower(strings.TrimSpace(cidr))
}

func isIPv6MatchingCIDR(ipStr, cidrStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !addr.Is6() {
		return false
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidrStr))
	if err != nil {
		return false
	}
	return pfx.Contains(addr)
}

func normalizeIPv6Addr(raw string) string {
	clean := strings.TrimSpace(raw)
	clean = strings.TrimSuffix(clean, "/128")
	if idx := strings.IndexByte(clean, '/'); idx > 0 {
		clean = strings.TrimSpace(clean[:idx])
	}
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ""
	}
	return clean
}

// InspectOciVnicIPs inspects a single OCI VNIC for its Public IPv4, Primary Private IP ID, and IPv6 addresses.
func InspectOciVnicIPs(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, vnicID string) (*OciVnicSummary, error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if !IsValidOCID(vnicID) {
		return nil, errors.New("Invalid OCI VNIC OCID")
	}

	var (
		vnicRes, privRes, v6Res OciAPIResponse
		wg                      sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		vnicRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/vnics/"+url.PathEscape(vnicID), nil, false)
	}()
	go func() {
		defer wg.Done()
		privRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/privateIps?vnicId="+url.QueryEscape(vnicID), nil, false)
	}()
	go func() {
		defer wg.Done()
		v6Res = ociIPv6ResourceRequest(ctx, creds, http.MethodGet, "?vnicId="+url.QueryEscape(vnicID))
	}()
	wg.Wait()

	if !vnicRes.OK {
		return nil, errors.New(vnicRes.Error)
	}
	var vnicData struct {
		ID               string   `json:"id"`
		DisplayName      string   `json:"displayName"`
		SubnetID         string   `json:"subnetId"`
		PrivateIP        string   `json:"privateIp"`
		PublicIP         string   `json:"publicIp"`
		IsPrimary        bool     `json:"isPrimary"`
		IPv6Addresses    []string `json:"ipv6Addresses"`
		IPv6AddressCIDRs []string `json:"ipv6AddressCidrs"`
	}
	if err := json.Unmarshal(vnicRes.Body, &vnicData); err != nil {
		return nil, err
	}

	var privList []struct {
		ID        string `json:"id"`
		IPAddress string `json:"ipAddress"`
		IsPrimary bool   `json:"isPrimary"`
	}
	if privRes.OK {
		_ = json.Unmarshal(privRes.Body, &privList)
	}
	var primaryPrivID, primaryPrivIP string
	for i, p := range privList {
		if p.IsPrimary || i == 0 {
			primaryPrivID = p.ID
			primaryPrivIP = p.IPAddress
			if p.IsPrimary {
				break
			}
		}
	}
	if primaryPrivIP == "" {
		primaryPrivIP = vnicData.PrivateIP
	}

	publicIP := vnicData.PublicIP
	var publicIPID, publicIPLifetime string
	if primaryPrivID != "" {
		pubRes := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/publicIps/actions/getByPrivateIpId", map[string]string{"privateIpId": primaryPrivID}, false)
		if pubRes.OK {
			var pubObj struct {
				ID        string `json:"id"`
				IPAddress string `json:"ipAddress"`
				Lifetime  string `json:"lifetime"`
			}
			if json.Unmarshal(pubRes.Body, &pubObj) == nil {
				publicIPID = pubObj.ID
				publicIPLifetime = pubObj.Lifetime
				if pubObj.IPAddress != "" {
					publicIP = pubObj.IPAddress
				}
			}
		}
	}

	type rawV6Item struct {
		ID             string `json:"id"`
		IPAddress      string `json:"ipAddress"`
		VnicID         string `json:"vnicId"`
		LifecycleState string `json:"lifecycleState"`
	}
	var rawV6 []rawV6Item
	if v6Res.OK {
		_ = json.Unmarshal(v6Res.Body, &rawV6)
	}
	if (!v6Res.OK || len(rawV6) == 0) && IsValidOCID(vnicData.SubnetID) {
		subV6 := ociIPv6ResourceRequest(ctx, creds, http.MethodGet, "?subnetId="+url.QueryEscape(vnicData.SubnetID))
		if subV6.OK {
			var subItems []rawV6Item
			if json.Unmarshal(subV6.Body, &subItems) == nil {
				vnicKeys := make(map[string]bool)
				for _, a := range vnicData.IPv6Addresses {
					if k := CanonicalIPv6Key(a); k != "" {
						vnicKeys[k] = true
					}
				}
				for _, it := range subItems {
					if it.VnicID == vnicID || vnicKeys[CanonicalIPv6Key(it.IPAddress)] {
						rawV6 = append(rawV6, it)
					}
				}
			}
		}
	}

	v6Map := make(map[string]store.OciIPv6Entry)
	order := []string{}
	addV6 := func(id, ip string) {
		norm := normalizeIPv6Addr(ip)
		if norm == "" {
			return
		}
		k := CanonicalIPv6Key(norm)
		if k == "" {
			k = strings.ToLower(norm)
		}
		prev, exists := v6Map[k]
		if !exists {
			order = append(order, k)
			v6Map[k] = store.OciIPv6Entry{ID: strings.TrimSpace(id), IPAddress: norm}
		} else if prev.ID == "" && strings.TrimSpace(id) != "" {
			v6Map[k] = store.OciIPv6Entry{ID: strings.TrimSpace(id), IPAddress: norm}
		}
	}

	for _, it := range rawV6 {
		st := strings.ToUpper(it.LifecycleState)
		if st == "TERMINATED" || st == "TERMINATING" {
			continue
		}
		addV6(it.ID, it.IPAddress)
	}
	for _, a := range vnicData.IPv6Addresses {
		addV6("", a)
	}
	if len(order) == 0 {
		for _, c := range vnicData.IPv6AddressCIDRs {
			addV6("", c)
		}
	}
	ipv6s := make([]store.OciIPv6Entry, 0, len(order))
	for _, k := range order {
		ipv6s = append(ipv6s, v6Map[k])
	}

	vnicName := vnicData.DisplayName
	if vnicName == "" {
		vnicName = "Primary VNIC"
	}
	return &OciVnicSummary{
		VnicID:             vnicData.ID,
		VnicName:           vnicName,
		SubnetID:           vnicData.SubnetID,
		IsPrimary:          vnicData.IsPrimary,
		PrivateIP:          primaryPrivIP,
		PrimaryPrivateIPID: primaryPrivID,
		PublicIP:           publicIP,
		PublicIPID:         publicIPID,
		PublicIPLifetime:   publicIPLifetime,
		IPv6s:              ipv6s,
	}, nil
}

// DiscoverOciInstanceVnics enumerates live instances and attached VNICs in an OCI profile.
func DiscoverOciInstanceVnics(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM string) ([]OciVnicSummary, error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return nil, err
	}
	var (
		instRes, attachRes OciAPIResponse
		wg                 sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		instRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/instances?compartmentId="+url.QueryEscape(creds.CompartmentOCID), nil, false)
	}()
	go func() {
		defer wg.Done()
		attachRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/vnicAttachments?compartmentId="+url.QueryEscape(creds.CompartmentOCID), nil, false)
	}()
	wg.Wait()

	if !instRes.OK {
		return nil, errors.New(instRes.Error)
	}
	if !attachRes.OK {
		return nil, errors.New(attachRes.Error)
	}

	type rawInst struct {
		ID                 string `json:"id"`
		DisplayName        string `json:"displayName"`
		Shape              string `json:"shape"`
		LifecycleState     string `json:"lifecycleState"`
		AvailabilityDomain string `json:"availabilityDomain"`
	}
	var instList []rawInst
	_ = json.Unmarshal(instRes.Body, &instList)
	instMap := make(map[string]rawInst)
	for _, i := range instList {
		st := strings.ToUpper(i.LifecycleState)
		if st != "TERMINATED" && st != "TERMINATING" {
			instMap[i.ID] = i
		}
	}

	var attachments []struct {
		InstanceID     string `json:"instanceId"`
		VnicID         string `json:"vnicId"`
		LifecycleState string `json:"lifecycleState"`
	}
	_ = json.Unmarshal(attachRes.Body, &attachments)

	out := make([]OciVnicSummary, 0)
	for _, att := range attachments {
		if att.LifecycleState != "ATTACHED" || att.VnicID == "" {
			continue
		}
		inst, ok := instMap[att.InstanceID]
		if !ok {
			continue
		}
		vnic, err := InspectOciVnicIPs(ctx, profile, privateKeyPEM, att.VnicID)
		if err != nil || vnic == nil {
			continue
		}
		vnic.InstanceID = inst.ID
		vnic.InstanceName = inst.DisplayName
		vnic.InstanceShape = inst.Shape
		vnic.InstanceState = inst.LifecycleState
		vnic.AvailabilityDomain = inst.AvailabilityDomain
		out = append(out, *vnic)
	}
	return out, nil
}

func inferOciArch(shape string) string {
	s := strings.ToUpper(shape)
	if strings.Contains(s, ".A1.") || strings.Contains(s, ".A2.") || strings.Contains(s, "AMPERE") || strings.Contains(s, "ARM") {
		return "arm64"
	}
	return "x86_64"
}

func formatOciSpecs(shape string, ocpus, memGB float64) string {
	parts := []string{}
	if shape != "" {
		parts = append(parts, shape)
	}
	if ocpus > 0 {
		parts = append(parts, fmt.Sprintf("%g OCPU", ocpus))
	}
	if memGB > 0 {
		parts = append(parts, fmt.Sprintf("%g GB", memGB))
	}
	if len(parts) == 0 {
		return "OCI Compute"
	}
	return strings.Join(parts, " · ")
}

// MapOciStateToHostStatus maps OCI lifecycleState to NetPulse host status.
func MapOciStateToHostStatus(state string) string {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "RUNNING":
		return "online"
	case "PROVISIONING", "STARTING", "CREATING_IMAGE":
		return "provisioning"
	case "STOPPING", "MOVING":
		return "degraded"
	default:
		return "offline"
	}
}

// ListOciInstancesDetailed fetches all active OCI instances enriched with primary VNIC Public IPv4 and IPv6s.
func ListOciInstancesDetailed(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM string) ([]OciDiscoveredInstance, error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return nil, err
	}
	var (
		instRes, attachRes OciAPIResponse
		wg                 sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		instRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/instances?compartmentId="+url.QueryEscape(creds.CompartmentOCID), nil, false)
	}()
	go func() {
		defer wg.Done()
		attachRes = OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/vnicAttachments?compartmentId="+url.QueryEscape(creds.CompartmentOCID), nil, false)
	}()
	wg.Wait()

	if !instRes.OK {
		return nil, errors.New(instRes.Error)
	}
	var rawInst []struct {
		ID                 string `json:"id"`
		DisplayName        string `json:"displayName"`
		Shape              string `json:"shape"`
		ShapeConfig        struct {
			OCPUs       float64 `json:"ocpus"`
			MemoryInGBs float64 `json:"memoryInGBs"`
		} `json:"shapeConfig"`
		LifecycleState     string `json:"lifecycleState"`
		AvailabilityDomain string `json:"availabilityDomain"`
		TimeCreated        string `json:"timeCreated"`
	}
	_ = json.Unmarshal(instRes.Body, &rawInst)

	var attachments []struct {
		InstanceID     string `json:"instanceId"`
		VnicID         string `json:"vnicId"`
		LifecycleState string `json:"lifecycleState"`
	}
	if attachRes.OK {
		_ = json.Unmarshal(attachRes.Body, &attachments)
	}
	vnicsByInst := make(map[string][]string)
	for _, a := range attachments {
		if a.LifecycleState == "ATTACHED" && a.VnicID != "" {
			vnicsByInst[a.InstanceID] = append(vnicsByInst[a.InstanceID], a.VnicID)
		}
	}

	out := make([]OciDiscoveredInstance, 0, len(rawInst))
	for _, inst := range rawInst {
		st := strings.ToUpper(inst.LifecycleState)
		if st == "TERMINATED" || st == "TERMINATING" {
			continue
		}
		var primaryVnic *OciVnicSummary
		mergedV6 := make(map[string]store.OciIPv6Entry)
		v6Order := []string{}
		for _, vid := range vnicsByInst[inst.ID] {
			inspected, err := InspectOciVnicIPs(ctx, profile, privateKeyPEM, vid)
			if err != nil || inspected == nil {
				continue
			}
			if primaryVnic == nil || inspected.IsPrimary {
				primaryVnic = inspected
			}
			for _, v6 := range inspected.IPv6s {
				k := strings.ToLower(v6.IPAddress)
				prev, ok := mergedV6[k]
				if !ok {
					v6Order = append(v6Order, k)
					mergedV6[k] = v6
				} else if prev.ID == "" && v6.ID != "" {
					mergedV6[k] = v6
				}
			}
		}

		ipv6List := make([]string, 0, len(v6Order))
		ipv6Entries := make([]store.OciIPv6Entry, 0, len(v6Order))
		for _, k := range v6Order {
			e := mergedV6[k]
			ipv6List = append(ipv6List, e.IPAddress)
			if e.ID != "" {
				ipv6Entries = append(ipv6Entries, e)
			}
		}

		dn := inst.DisplayName
		if dn == "" && len(inst.ID) >= 10 {
			dn = inst.ID[len(inst.ID)-10:]
		}
		item := OciDiscoveredInstance{
			InstanceID:         inst.ID,
			DisplayName:        dn,
			Region:             profile.Region,
			AvailabilityDomain: inst.AvailabilityDomain,
			Shape:              inst.Shape,
			OCPUs:              inst.ShapeConfig.OCPUs,
			MemoryInGBs:        inst.ShapeConfig.MemoryInGBs,
			Architecture:       inferOciArch(inst.Shape),
			Specs:              formatOciSpecs(inst.Shape, inst.ShapeConfig.OCPUs, inst.ShapeConfig.MemoryInGBs),
			LifecycleState:     nonEmptyStr(inst.LifecycleState, "UNKNOWN"),
			IPv6List:           ipv6List,
			IPv6Entries:        ipv6Entries,
			TimeCreated:        inst.TimeCreated,
		}
		if primaryVnic != nil {
			item.VnicID = primaryVnic.VnicID
			item.PrimaryPrivateIPID = primaryVnic.PrimaryPrivateIPID
			item.PrivateIP = primaryVnic.PrivateIP
			item.PublicIP = primaryVnic.PublicIP
			item.PublicIPID = primaryVnic.PublicIPID
			item.PublicIPLifetime = primaryVnic.PublicIPLifetime
		}
		out = append(out, item)
	}
	return out, nil
}

// GetOciInstanceDetail retrieves live status and VNIC network metadata for one OCI Compute instance.
func GetOciInstanceDetail(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, instanceID, knownVnicID string) (*OciInstanceDetail, error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if !IsValidOCID(instanceID) {
		return nil, errors.New("Invalid OCI Instance OCID")
	}

	instRes := OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/instances/"+url.PathEscape(instanceID), nil, false)
	if !instRes.OK {
		return nil, errors.New(instRes.Error)
	}
	var instData struct {
		DisplayName        string `json:"displayName"`
		Shape              string `json:"shape"`
		ShapeConfig        struct {
			OCPUs       float64 `json:"ocpus"`
			MemoryInGBs float64 `json:"memoryInGBs"`
		} `json:"shapeConfig"`
		LifecycleState     string `json:"lifecycleState"`
		AvailabilityDomain string `json:"availabilityDomain"`
	}
	if err := json.Unmarshal(instRes.Body, &instData); err != nil {
		return nil, err
	}

	attRes := OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/vnicAttachments?compartmentId="+url.QueryEscape(creds.CompartmentOCID)+"&instanceId="+url.QueryEscape(instanceID), nil, false)
	var attachedVnicIDs []string
	if attRes.OK {
		var atts []struct {
			VnicID         string `json:"vnicId"`
			LifecycleState string `json:"lifecycleState"`
		}
		_ = json.Unmarshal(attRes.Body, &atts)
		for _, a := range atts {
			if a.LifecycleState == "ATTACHED" && a.VnicID != "" {
				attachedVnicIDs = append(attachedVnicIDs, a.VnicID)
			}
		}
	}
	if len(attachedVnicIDs) == 0 && IsValidOCID(knownVnicID) {
		attachedVnicIDs = append(attachedVnicIDs, knownVnicID)
	}

	detail := &OciInstanceDetail{
		DisplayName:        instData.DisplayName,
		LifecycleState:     instData.LifecycleState,
		Shape:              instData.Shape,
		Specs:              formatOciSpecs(instData.Shape, instData.ShapeConfig.OCPUs, instData.ShapeConfig.MemoryInGBs),
		AvailabilityDomain: instData.AvailabilityDomain,
		VnicID:             knownVnicID,
	}

	if len(attachedVnicIDs) > 0 {
		var primaryVnic *OciVnicSummary
		mergedV6 := make(map[string]store.OciIPv6Entry)
		v6Order := []string{}
		for _, vid := range attachedVnicIDs {
			info, err := InspectOciVnicIPs(ctx, profile, privateKeyPEM, vid)
			if err != nil || info == nil {
				continue
			}
			if primaryVnic == nil || info.IsPrimary {
				primaryVnic = info
			}
			for _, v6 := range info.IPv6s {
				k := strings.ToLower(v6.IPAddress)
				prev, ok := mergedV6[k]
				if !ok {
					v6Order = append(v6Order, k)
					mergedV6[k] = v6
				} else if prev.ID == "" && v6.ID != "" {
					mergedV6[k] = v6
				}
			}
		}
		if primaryVnic != nil {
			detail.VnicID = primaryVnic.VnicID
			detail.PrimaryPrivateIPID = primaryVnic.PrimaryPrivateIPID
			detail.PublicIP = primaryVnic.PublicIP
			detail.PublicIPPresent = true
			detail.PublicIPID = primaryVnic.PublicIPID
			detail.PublicIPLifetime = primaryVnic.PublicIPLifetime
			detail.IPv6List = make([]string, 0, len(v6Order))
			detail.IPv6Entries = make([]store.OciIPv6Entry, 0, len(v6Order))
			for _, k := range v6Order {
				e := mergedV6[k]
				detail.IPv6List = append(detail.IPv6List, e.IPAddress)
				if e.ID != "" {
					detail.IPv6Entries = append(detail.IPv6Entries, e)
				}
			}
		}
	}
	return detail, nil
}

// OciInstancePowerAction triggers SOFTRESET / RESET / START / SOFTSTOP / STOP on an OCI instance.
func OciInstancePowerAction(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, instanceID, action string) (string, error) {
	act := strings.ToUpper(strings.TrimSpace(action))
	if !allowedPowerAction[act] {
		return "", fmt.Errorf("Unsupported OCI instance action: %s", action)
	}
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return "", err
	}
	if !IsValidOCID(instanceID) {
		return "", errors.New("Invalid OCI Instance OCID")
	}

	res := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/instances/"+url.PathEscape(instanceID)+"?action="+url.QueryEscape(act), nil, false)
	if !res.OK {
		return "", errors.New(res.Error)
	}
	var out struct {
		LifecycleState string `json:"lifecycleState"`
	}
	_ = json.Unmarshal(res.Body, &out)
	if out.LifecycleState == "" {
		if act == "STOP" || act == "SOFTSTOP" {
			return "STOPPING", nil
		}
		return "RUNNING", nil
	}
	return out.LifecycleState, nil
}

// OciAllocatePublicIPv4 allocates a new Ephemeral Public IPv4 on a primary private IP.
func OciAllocatePublicIPv4(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, privateIPID string) (ipAddr, publicIPID, lifetime string, err error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return "", "", "", err
	}
	if !IsValidOCID(privateIPID) {
		return "", "", "", errors.New("Invalid OCI Primary Private IP OCID")
	}
	res := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/publicIps", map[string]any{
		"compartmentId": creds.CompartmentOCID,
		"lifetime":      "EPHEMERAL",
		"privateIpId":   privateIPID,
	}, false)
	if !res.OK {
		return "", "", "", errors.New(res.Error)
	}
	var data struct {
		ID        string `json:"id"`
		IPAddress string `json:"ipAddress"`
		Lifetime  string `json:"lifetime"`
	}
	if err := json.Unmarshal(res.Body, &data); err != nil {
		return "", "", "", err
	}
	return data.IPAddress, data.ID, data.Lifetime, nil
}

// OciSwapPublicIPv4 releases/unassigns the current Public IPv4 and allocates a fresh Ephemeral IPv4.
func OciSwapPublicIPv4(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, privateIPID string) (oldAddr, newAddr, publicIPID, lifetime string, err error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return "", "", "", "", err
	}
	if !IsValidOCID(privateIPID) {
		return "", "", "", "", errors.New("Invalid OCI Primary Private IP OCID")
	}

	curRes := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/publicIps/actions/getByPrivateIpId", map[string]string{"privateIpId": privateIPID}, false)
	if curRes.OK {
		var cur struct {
			ID        string `json:"id"`
			IPAddress string `json:"ipAddress"`
			Lifetime  string `json:"lifetime"`
		}
		if json.Unmarshal(curRes.Body, &cur) == nil && cur.ID != "" {
			oldAddr = cur.IPAddress
			if cur.Lifetime == "EPHEMERAL" {
				del := OciAPIRequest(ctx, creds, "iaas", http.MethodDelete, "/20160918/publicIps/"+url.PathEscape(cur.ID), nil, false)
				if !del.OK {
					return oldAddr, "", "", "", fmt.Errorf("Failed to release old OCI Ephemeral Public IP: %s", del.Error)
				}
			} else {
				unassign := OciAPIRequest(ctx, creds, "iaas", http.MethodPut, "/20160918/publicIps/"+url.PathEscape(cur.ID), map[string]any{"privateIpId": nil}, false)
				if !unassign.OK {
					return oldAddr, "", "", "", fmt.Errorf("Failed to unassign Reserved Public IP: %s", unassign.Error)
				}
			}
			select {
			case <-ctx.Done():
				return oldAddr, "", "", "", ctx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}

	newAddr, publicIPID, lifetime, err = OciAllocatePublicIPv4(ctx, profile, privateKeyPEM, privateIPID)
	if err != nil {
		return oldAddr, "", "", "", err
	}
	return oldAddr, newAddr, publicIPID, lifetime, nil
}

// OciDeletePublicIPv4 releases an Ephemeral Public IP or unassigns a Reserved Public IP.
func OciDeletePublicIPv4(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, publicIPID, lifetime string) error {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return err
	}
	if !IsValidOCID(publicIPID) {
		return errors.New("Invalid OCI Public IP OCID")
	}
	if lifetime == "RESERVED" {
		res := OciAPIRequest(ctx, creds, "iaas", http.MethodPut, "/20160918/publicIps/"+url.PathEscape(publicIPID), map[string]any{"privateIpId": nil}, false)
		if !res.OK {
			return errors.New(res.Error)
		}
		return nil
	}
	res := OciAPIRequest(ctx, creds, "iaas", http.MethodDelete, "/20160918/publicIps/"+url.PathEscape(publicIPID), nil, false)
	if !res.OK {
		return errors.New(res.Error)
	}
	return nil
}

// OciGetVnicIPv6SubnetInfo fetches authoritative IPv6 CIDR blocks and /64 prefix for a VNIC.
func OciGetVnicIPv6SubnetInfo(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, vnicID string) (*OciVnicIPv6SubnetInfo, error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if !IsValidOCID(vnicID) {
		return nil, errors.New("Invalid OCI VNIC OCID")
	}

	vnicRes := OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/vnics/"+url.PathEscape(vnicID), nil, false)
	if !vnicRes.OK {
		return nil, errors.New(vnicRes.Error)
	}
	var vd struct {
		ID               string   `json:"id"`
		CompartmentID    string   `json:"compartmentId"`
		SubnetID         string   `json:"subnetId"`
		IPv6Addresses    []string `json:"ipv6Addresses"`
		IPv6AddressCIDRs []string `json:"ipv6AddressCidrs"`
	}
	if err := json.Unmarshal(vnicRes.Body, &vd); err != nil {
		return nil, err
	}

	existing := store.SanitizeIPv6List(vd.IPv6Addresses)
	subnetID := vd.SubnetID
	if subnetID == "" {
		subnetID = profile.SubnetOCID
	}

	dedup := make(map[string]string)
	dedupOrder := []string{}
	rawSubnet := []string{}
	register := func(raw string, isSub bool) {
		c := strings.TrimSpace(raw)
		if c == "" {
			return
		}
		if isSub {
			found := false
			for _, x := range rawSubnet {
				if x == c {
					found = true
					break
				}
			}
			if !found {
				rawSubnet = append(rawSubnet, c)
			}
		}
		k := canonicalCIDRKey(c)
		prev, ok := dedup[k]
		if !ok {
			dedupOrder = append(dedupOrder, k)
			dedup[k] = c
		} else if len(c) < len(prev) {
			dedup[k] = c
		}
	}

	var subCompID string
	if IsValidOCID(subnetID) {
		subRes := OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/subnets/"+url.PathEscape(subnetID), nil, false)
		if subRes.OK {
			var sd struct {
				CompartmentID  string   `json:"compartmentId"`
				IPv6CIDRBlock  string   `json:"ipv6CidrBlock"`
				IPv6CIDRBlocks []string `json:"ipv6CidrBlocks"`
			}
			if json.Unmarshal(subRes.Body, &sd) == nil {
				subCompID = sd.CompartmentID
				register(sd.IPv6CIDRBlock, true)
				for _, c := range sd.IPv6CIDRBlocks {
					register(c, true)
				}
			}
		}
	}
	for _, c := range vd.IPv6AddressCIDRs {
		register(c, false)
	}

	cidrs := make([]string, 0, len(dedupOrder))
	for _, k := range dedupOrder {
		cidrs = append(cidrs, dedup[k])
	}
	primaryCIDR := ""
	if len(cidrs) > 0 {
		primaryCIDR = cidrs[0]
	}
	prefix := ""
	if primaryCIDR != "" {
		prefix = ExtractIPv6Slash64Prefix(primaryCIDR)
	}
	if prefix == "" && len(existing) > 0 {
		prefix = ExtractIPv6Slash64Prefix(existing[0])
	}

	return &OciVnicIPv6SubnetInfo{
		VnicID:              vd.ID,
		VnicCompartmentID:   vd.CompartmentID,
		SubnetID:            subnetID,
		SubnetCompartmentID: subCompID,
		CIDRs:               cidrs,
		RawSubnetCIDRs:      rawSubnet,
		PrimaryCIDR:         primaryCIDR,
		Prefix:              prefix,
		ExistingIPv6s:       existing,
		VnicAddressCIDRs:    vd.IPv6AddressCIDRs,
	}, nil
}

// OciFindIPv6ResourceID resolves the ocid1.ipv6... ID for an IPv6 address on a VNIC.
func OciFindIPv6ResourceID(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, vnicID, targetIP string) OciIPv6LookupResult {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return OciIPv6LookupResult{Error: err.Error()}
	}
	if !IsValidOCID(vnicID) {
		return OciIPv6LookupResult{Error: "Invalid OCI VNIC OCID"}
	}

	type rawItem struct {
		ID             string `json:"id"`
		IPAddress      string `json:"ipAddress"`
		VnicID         string `json:"vnicId"`
		LifecycleState string `json:"lifecycleState"`
	}
	collected := make(map[string]store.OciIPv6Entry)
	ingest := func(items []rawItem) {
		for _, it := range items {
			st := strings.ToUpper(it.LifecycleState)
			if st == "TERMINATED" || st == "TERMINATING" {
				continue
			}
			norm := normalizeIPv6Addr(it.IPAddress)
			if norm == "" {
				continue
			}
			k := CanonicalIPv6Key(norm)
			if k == "" {
				k = strings.ToLower(norm)
			}
			prev, ok := collected[k]
			if !ok || (prev.ID == "" && strings.TrimSpace(it.ID) != "") {
				collected[k] = store.OciIPv6Entry{ID: strings.TrimSpace(it.ID), IPAddress: norm}
			}
		}
	}
	allSlice := func() []store.OciIPv6Entry {
		out := make([]store.OciIPv6Entry, 0, len(collected))
		for _, e := range collected {
			out = append(out, e)
		}
		return out
	}
	findMatch := func() *store.OciIPv6Entry {
		if k := CanonicalIPv6Key(targetIP); k != "" {
			if hit, ok := collected[k]; ok && hit.ID != "" {
				return &hit
			}
		}
		for _, e := range collected {
			if e.ID != "" && SameIPv6(e.IPAddress, targetIP) {
				cp := e
				return &cp
			}
		}
		return nil
	}

	var lastErr string
	byVnic := ociIPv6ResourceRequest(ctx, creds, http.MethodGet, "?vnicId="+url.QueryEscape(vnicID))
	if byVnic.OK {
		var items []rawItem
		_ = json.Unmarshal(byVnic.Body, &items)
		ingest(items)
	} else {
		lastErr = fmt.Sprintf("ListIpv6s(vnicId) HTTP %d: %s", byVnic.Status, byVnic.Error)
	}
	if hit := findMatch(); hit != nil {
		return OciIPv6LookupResult{IPv6ID: hit.ID, MatchedIP: hit.IPAddress, AllEntries: allSlice()}
	}

	var subnetID string
	var vnicAddressCIDRs []string
	vnicRes := OciAPIRequest(ctx, creds, "iaas", http.MethodGet, "/20160918/vnics/"+url.PathEscape(vnicID), nil, false)
	if vnicRes.OK {
		var vd struct {
			SubnetID         string   `json:"subnetId"`
			IPv6AddressCIDRs []string `json:"ipv6AddressCidrs"`
		}
		if json.Unmarshal(vnicRes.Body, &vd) == nil {
			subnetID = vd.SubnetID
			vnicAddressCIDRs = vd.IPv6AddressCIDRs
		}
	}

	if IsValidOCID(subnetID) {
		bySub := ociIPv6ResourceRequest(ctx, creds, http.MethodGet, "?subnetId="+url.QueryEscape(subnetID))
		if bySub.OK {
			var items []rawItem
			_ = json.Unmarshal(bySub.Body, &items)
			belonging := make([]rawItem, 0, len(items))
			for _, it := range items {
				if it.VnicID == "" || it.VnicID == vnicID || SameIPv6(it.IPAddress, targetIP) {
					belonging = append(belonging, it)
				}
			}
			ingest(belonging)
			if hit := findMatch(); hit != nil {
				return OciIPv6LookupResult{IPv6ID: hit.ID, MatchedIP: hit.IPAddress, AllEntries: allSlice()}
			}
		} else if lastErr == "" {
			lastErr = fmt.Sprintf("ListIpv6s(subnetId) HTTP %d: %s", bySub.Status, bySub.Error)
		}
	}

	isPrefixOnly := false
	for _, c := range vnicAddressCIDRs {
		if SameIPv6(c, targetIP) {
			isPrefixOnly = true
			break
		}
	}
	return OciIPv6LookupResult{AllEntries: allSlice(), IsPrefixOnly: isPrefixOnly, Error: lastErr}
}

// OciAddIPv6ToVnic allocates an IPv6 address on an OCI VNIC via POST /20160918/ipv6.
func OciAddIPv6ToVnic(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, vnicID, specificIP string) (ipv6ID, ipAddr string, err error) {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return "", "", err
	}
	if !IsValidOCID(vnicID) {
		return "", "", errors.New("Invalid OCI VNIC OCID")
	}

	subnetInfo, _ := OciGetVnicIPv6SubnetInfo(ctx, profile, privateKeyPEM, vnicID)
	cleanIP := strings.TrimSpace(specificIP)
	if cleanIP != "" && subnetInfo != nil && subnetInfo.Prefix != "" {
		bare := strings.ToLower(subnetInfo.Prefix)
		lower := strings.ToLower(cleanIP)
		if lower == bare || lower+":" == bare || (strings.HasSuffix(cleanIP, ":") && !strings.HasSuffix(cleanIP, "::")) {
			cleanIP = ""
		}
	}
	if cleanIP != "" {
		addr, parseErr := netip.ParseAddr(cleanIP)
		if parseErr != nil || !addr.Is6() || addr.Is4In6() {
			if subnetInfo != nil && subnetInfo.Prefix != "" {
				return "", "", fmt.Errorf("指定的 IPv6 地址格式无效，请在子网前缀 %s 后填写后缀（如 %s10）或留空自动分配", subnetInfo.Prefix, subnetInfo.Prefix)
			}
			return "", "", errors.New("Specified IPv6 address is invalid")
		}
		b := addr.As16()
		allZeroHost := true
		for i := 8; i < 16; i++ {
			if b[i] != 0 {
				allZeroHost = false
				break
			}
		}
		if allZeroHost {
			cleanIP = ""
		}
	}

	var cidrCandidates []string
	if subnetInfo != nil {
		if cleanIP != "" && len(subnetInfo.CIDRs) > 0 {
			matched := false
			for _, c := range subnetInfo.CIDRs {
				if isIPv6MatchingCIDR(cleanIP, c) {
					matched = true
					break
				}
			}
			if !matched {
				return "", "", fmt.Errorf("指定的 IPv6 (%s) 不在当前子网允许的 IPv6 前缀 (%s) 内", cleanIP, strings.Join(subnetInfo.CIDRs, ", "))
			}
		}
		pool := subnetInfo.RawSubnetCIDRs
		if len(pool) == 0 {
			pool = subnetInfo.CIDRs
		}
		for _, c := range pool {
			if cleanIP != "" && !isIPv6MatchingCIDR(cleanIP, c) {
				continue
			}
			exp := canonicalCIDRKey(c)
			if exp != "" {
				cidrCandidates = appendUniqueStr(cidrCandidates, exp)
			}
			cidrCandidates = appendUniqueStr(cidrCandidates, c)
		}
	}

	primaryBody := map[string]any{"vnicId": vnicID, "ipAddress": nil}
	if cleanIP != "" {
		primaryBody["ipAddress"] = cleanIP
	}
	if len(cidrCandidates) > 0 {
		primaryBody["ipv6SubnetCidr"] = cidrCandidates[0]
	}

	res := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/ipv6", primaryBody, false)
	if !res.OK && (res.Status == 400 || res.Status == 404) {
		fallbacks := []map[string]any{}
		for i := 1; i < len(cidrCandidates) && i < 3; i++ {
			b := map[string]any{"vnicId": vnicID, "ipv6SubnetCidr": cidrCandidates[i]}
			if cleanIP != "" {
				b["ipAddress"] = cleanIP
			}
			fallbacks = append(fallbacks, b)
		}
		minBody := map[string]any{"vnicId": vnicID}
		if cleanIP != "" {
			minBody["ipAddress"] = cleanIP
		}
		fallbacks = append(fallbacks, minBody)
		for _, fb := range fallbacks {
			retry := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/ipv6", fb, false)
			if retry.OK {
				res = retry
				break
			}
			if res.Status == 404 && retry.Status != 404 && retry.Status != 0 {
				res = retry
			}
		}
	}
	if !res.OK {
		return "", "", errors.New(res.Error)
	}
	var out struct {
		ID        string `json:"id"`
		IPAddress string `json:"ipAddress"`
	}
	if err := json.Unmarshal(res.Body, &out); err != nil {
		return "", "", err
	}
	return out.ID, out.IPAddress, nil
}

// OciDeleteIPv6 removes an IPv6 resource from an OCI VNIC.
func OciDeleteIPv6(ctx context.Context, profile store.StoredOciProfile, privateKeyPEM, ipv6ID string) error {
	creds, err := BuildOciCredsFromProfile(profile, privateKeyPEM)
	if err != nil {
		return err
	}
	if !IsValidOCID(ipv6ID) {
		return errors.New("Invalid OCI IPv6 OCID")
	}
	res := ociIPv6ResourceRequest(ctx, creds, http.MethodDelete, "/"+url.PathEscape(ipv6ID))
	if !res.OK {
		return errors.New(res.Error)
	}
	return nil
}

// SSHKeypair holds an ephemeral Ed25519 SSH keypair (OpenSSH public key + PKCS#8 PEM private key).
type SSHKeypair struct {
	PublicKey     string `json:"publicKey"`
	PrivateKeyPEM string `json:"privateKeyPem"`
	Fingerprint   string `json:"fingerprint"`
}

// GenerateEd25519SSHKeypair generates an ephemeral Ed25519 keypair using pure Go stdlib.
func GenerateEd25519SSHKeypair(comment string) (SSHKeypair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SSHKeypair{}, err
	}
	const keyType = "ssh-ed25519"
	var blob bytes.Buffer
	_ = binary.Write(&blob, binary.BigEndian, uint32(len(keyType)))
	blob.WriteString(keyType)
	_ = binary.Write(&blob, binary.BigEndian, uint32(len(pub)))
	blob.Write(pub)

	safeComment := sshSafeCommentRe.ReplaceAllString(comment, "")
	if safeComment == "" {
		safeComment = "netpulse-oci-arm"
	}
	openSSHPub := fmt.Sprintf("%s %s %s", keyType, base64.StdEncoding.EncodeToString(blob.Bytes()), safeComment)
	fpHash := sha256.Sum256(blob.Bytes())
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(fpHash[:])

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return SSHKeypair{}, err
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	return SSHKeypair{
		PublicKey:     openSSHPub,
		PrivateKeyPEM: privPEM,
		Fingerprint:   fp,
	}, nil
}

func appendUniqueStr(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}

func nonEmptyStr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}
