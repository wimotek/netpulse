package panel

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	ncrypto "github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/tlsmanager"
)

var reSimpleEmail = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

// ParsedCertMeta holds X.509 metadata extracted purely in Go.
type ParsedCertMeta struct {
	PrimaryDomain     string
	Domains           []string
	Issuer            string
	Subject           string
	SerialNumber      string
	FingerprintSha256 string
	ValidFrom         string
	ValidTo           string
	DaysRemaining     int
	KeyAlgorithm      string
}

// SslManager manages ACME accounts, certificates, pure-Go self-signed certs, deployments, and node scans.
type SslManager struct {
	store *store.Store
	panel *Manager
	tls   *tlsmanager.Manager
}

// NewSslManager creates an enterprise SSL & ACME certificate manager.
func NewSslManager(st *store.Store, pm *Manager, tm *tlsmanager.Manager) *SslManager {
	return &SslManager{
		store: st,
		panel: pm,
		tls:   tm,
	}
}

// InspectPemCertificate parses an X.509 PEM certificate chain using Go stdlib (no openssl binary).
func InspectPemCertificate(certPem string) (ParsedCertMeta, error) {
	block, _ := pem.Decode([]byte(certPem))
	if block == nil || block.Type != "CERTIFICATE" {
		return ParsedCertMeta{}, errors.New("无效的 PEM 证书内容")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ParsedCertMeta{}, fmt.Errorf("解析 X.509 证书失败: %w", err)
	}

	seen := make(map[string]struct{})
	var domains []string
	addDom := func(d string) {
		t := strings.ToLower(strings.TrimSpace(d))
		if t == "" {
			return
		}
		if _, ok := seen[t]; ok {
			return
		}
		seen[t] = struct{}{}
		domains = append(domains, t)
	}
	for _, d := range cert.DNSNames {
		addDom(d)
	}
	if cert.Subject.CommonName != "" {
		addDom(cert.Subject.CommonName)
	}
	primary := ""
	if len(domains) > 0 {
		primary = domains[0]
	}

	sum := sha256.Sum256(cert.Raw)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	days := int(time.Until(cert.NotAfter).Hours() / 24)

	keyAlgo := "EC-256"
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve == elliptic.P384() {
			keyAlgo = "EC-384"
		} else {
			keyAlgo = "EC-256"
		}
	case *rsa.PublicKey:
		if pub.N.BitLen() >= 3072 {
			keyAlgo = "RSA-4096"
		} else {
			keyAlgo = "RSA-2048"
		}
	}

	return ParsedCertMeta{
		PrimaryDomain:     primary,
		Domains:           domains,
		Issuer:            cert.Issuer.String(),
		Subject:           cert.Subject.String(),
		SerialNumber:      strings.ToUpper(cert.SerialNumber.Text(16)),
		FingerprintSha256: fp,
		ValidFrom:         cert.NotBefore.UTC().Format(time.RFC3339),
		ValidTo:           cert.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining:     days,
		KeyAlgorithm:      keyAlgo,
	}, nil
}

// VerifyCertKeyPair checks that certPem and keyPem are valid and cryptographically match.
func VerifyCertKeyPair(certPem, keyPem string) error {
	if _, err := tls.X509KeyPair([]byte(certPem), []byte(keyPem)); err != nil {
		return fmt.Errorf("证书与私钥不匹配或格式错误: %w", err)
	}
	return nil
}

// ListAccounts returns all ACME accounts with redacted EAB HMAC keys.
func (sm *SslManager) ListAccounts() []store.PublicAcmeAccount {
	raw := sm.store.ListAcmeAccounts()
	out := make([]store.PublicAcmeAccount, 0, len(raw))
	for _, a := range raw {
		out = append(out, a.ToPublic())
	}
	return out
}

// CreateAcmeAccountInput carries request body for creating an ACME account.
type CreateAcmeAccountInput struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	Provider     string `json:"provider"`
	DirectoryURL string `json:"directoryUrl"`
	KeyAlgorithm string `json:"keyAlgorithm"`
	EabKid       string `json:"eabKid"`
	EabHmacKey   string `json:"eabHmacKey"`
	IsDefault    bool   `json:"isDefault"`
}

// CreateAccount validates and stores a new ACME account, optionally registering with acme.sh if present.
func (sm *SslManager) CreateAccount(ctx context.Context, input CreateAcmeAccountInput) (store.PublicAcmeAccount, error) {
	email := strings.TrimSpace(input.Email)
	if !reSimpleEmail.MatchString(email) {
		return store.PublicAcmeAccount{}, errors.New("请输入有效的 ACME 联系邮箱")
	}
	provider := strings.TrimSpace(input.Provider)
	if provider == "" {
		provider = "letsencrypt"
	}
	switch provider {
	case "letsencrypt", "letsencrypt_staging", "zerossl", "google", "buypass", "custom":
	default:
		return store.PublicAcmeAccount{}, errors.New("不支持的 ACME CA 类型")
	}
	if provider == "custom" && !strings.HasPrefix(strings.TrimSpace(input.DirectoryURL), "https://") {
		return store.PublicAcmeAccount{}, errors.New("自定义 ACME CA 必须提供有效的 https:// Directory URL")
	}
	keyAlgo := normalizeKeyAlgorithm(input.KeyAlgorithm)
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = fmt.Sprintf("%s (%s)", provider, email)
	}

	eabKid := strings.TrimSpace(input.EabKid)
	eabHmac := strings.TrimSpace(input.EabHmacKey)
	var zeroSSLEabNote string
	if provider == "zerossl" && (eabKid == "" || eabHmac == "") {
		if fetchedKid, fetchedHmac, err := fetchZeroSSLEab(ctx, email); err == nil {
			eabKid = fetchedKid
			eabHmac = fetchedHmac
		} else {
			zeroSSLEabNote = err.Error()
		}
	}

	acc := store.StoredAcmeAccount{
		Name:         name,
		Email:        email,
		Provider:     provider,
		DirectoryURL: strings.TrimSpace(input.DirectoryURL),
		KeyAlgorithm: keyAlgo,
		EabKid:       eabKid,
		IsDefault:    input.IsDefault,
		Status:       "active",
	}

	// Best-effort acme.sh registration if acme.sh is installed locally
	if bin := sm.findAcmeShBin(); bin != "" {
		homeDir := sm.acmeHomeDir()
		_ = os.MkdirAll(homeDir, 0o700)
		args := []string{"--home", homeDir, "--register-account", "-m", email, "--server", resolveAcmeServer(provider, acc.DirectoryURL)}
		if acc.EabKid != "" && eabHmac != "" {
			args = append(args, "--eab-kid", acc.EabKid, "--eab-hmac-key", eabHmac)
		}
		res := sm.panel.RunLocalBin(ctx, bin, args, "", nil, 45*time.Second)
		if res.ExitCode != 0 {
			acc.Status = "pending"
			acc.LastError = strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout))
		}
	} else if zeroSSLEabNote != "" {
		acc.LastError = fmt.Sprintf("ZeroSSL 自动获取 EAB 暂未成功（可稍后补充手动 EAB 或安装 acme.sh 后自动重试）：%s", zeroSSLEabNote)
	}

	created, err := sm.store.CreateAcmeAccount(acc, eabHmac)
	if err != nil {
		return store.PublicAcmeAccount{}, err
	}
	return created.ToPublic(), nil
}

func fetchZeroSSLEab(ctx context.Context, email string) (string, string, error) {
	form := url.Values{}
	form.Set("email", email)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.zerossl.com/acme/eab-credentials-email", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return "", "", err
	}
	var parsed struct {
		Success    bool   `json:"success"`
		EabKid     string `json:"eab_kid"`
		EabHmacKey string `json:"eab_hmac_key"`
		Error      struct {
			Info string `json:"info"`
			Type string `json:"type"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", "", fmt.Errorf("ZeroSSL EAB 响应解析失败 (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 || !parsed.Success || parsed.EabKid == "" || parsed.EabHmacKey == "" {
		msg := firstNonEmpty(parsed.Error.Info, parsed.Error.Type, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return "", "", fmt.Errorf("ZeroSSL 返回: %s", msg)
	}
	return parsed.EabKid, parsed.EabHmacKey, nil
}

// DeleteAccount removes an ACME account by ID.
func (sm *SslManager) DeleteAccount(id string) (bool, error) {
	return sm.store.DeleteAcmeAccount(id)
}

// ListCertificates returns all managed SSL certificates (public redacted projection).
func (sm *SslManager) ListCertificates() []store.PublicSslCertificate {
	raw := sm.store.ListSslCertificates()
	out := make([]store.PublicSslCertificate, 0, len(raw))
	for _, c := range raw {
		out = append(out, c.ToPublic())
	}
	return out
}

// ExportCertificatePem returns the fullchain PEM and decrypted private key PEM for a managed cert.
func (sm *SslManager) ExportCertificatePem(certID string) (string, string, string, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return "", "", "", errors.New("证书不存在")
	}
	if cert.CertPem == "" {
		return "", "", "", errors.New("该证书尚未签发或上传 PEM 内容")
	}
	keyPem, err := sm.store.DecryptSslPrivateKey(cert)
	if err != nil {
		return cert.PrimaryDomain, cert.CertPem, "", nil
	}
	return cert.PrimaryDomain, cert.CertPem, keyPem, nil
}

// SelfSignedCertInput carries request body for pure-Go self-signed certificate creation.
type SelfSignedCertInput struct {
	Name         string   `json:"name"`
	Domains      []string `json:"domains"`
	KeyAlgorithm string   `json:"keyAlgorithm"`
	Days         int      `json:"days"`
	Remark       string   `json:"remark"`
}

// CreateSelfSignedCert generates a self-signed X.509 cert purely in Go (EC-256 / EC-384 / RSA-2048 / RSA-4096).
func (sm *SslManager) CreateSelfSignedCert(input SelfSignedCertInput) (store.PublicSslCertificate, error) {
	domains, err := normalizeDomainList(input.Domains)
	if err != nil || len(domains) == 0 {
		return store.PublicSslCertificate{}, errors.New("请至少提供一个有效的域名或 IP")
	}
	keyAlgo := normalizeKeyAlgorithm(input.KeyAlgorithm)
	days := input.Days
	if days < 1 {
		days = 365
	}
	if days > 3650 {
		days = 3650
	}

	privKey, pubKey, err := generateKeyByAlgo(keyAlgo)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}

	var dnsNames []string
	var ipAddrs []net.IP
	for _, d := range domains {
		if ip := net.ParseIP(d); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, d)
		}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   domains[0],
			Organization: []string{"NetPulse Self-Signed"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubKey, privKey)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}

	certPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPem := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	meta, err := InspectPemCertificate(certPem)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = domains[0] + " (自签名)"
	}
	rem := meta.DaysRemaining
	rec := store.StoredSslCertificate{
		Name:              name,
		PrimaryDomain:     domains[0],
		Domains:           domains,
		Source:            "self_signed",
		Status:            "valid",
		KeyAlgorithm:      keyAlgo,
		Issuer:            meta.Issuer,
		Subject:           meta.Subject,
		SerialNumber:      meta.SerialNumber,
		FingerprintSha256: meta.FingerprintSha256,
		ValidFrom:         meta.ValidFrom,
		ValidTo:           meta.ValidTo,
		DaysRemaining:     &rem,
		CertPem:           certPem,
		AutoRenew:         false,
		RenewBeforeDays:   30,
		AutoPushOnRenew:   false,
		LastIssuedAt:      now.Format(time.RFC3339),
		Remark:            strings.TrimSpace(input.Remark),
	}
	saved, err := sm.store.UpsertSslCertificate(rec, keyPem)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	return saved.ToPublic(), nil
}

// UploadCertInput carries request body for manual PEM upload.
type UploadCertInput struct {
	Name    string `json:"name"`
	CertPem string `json:"certPem"`
	KeyPem  string `json:"keyPem"`
	Remark  string `json:"remark"`
}

// UploadCertificate verifies a user-uploaded cert/key PEM pair and stores it encrypted at rest.
func (sm *SslManager) UploadCertificate(input UploadCertInput) (store.PublicSslCertificate, error) {
	certPem := strings.TrimSpace(input.CertPem)
	keyPem := strings.TrimSpace(input.KeyPem)
	if certPem == "" || keyPem == "" {
		return store.PublicSslCertificate{}, errors.New("请提供完整的证书 PEM 与私钥 PEM")
	}
	if err := VerifyCertKeyPair(certPem, keyPem); err != nil {
		return store.PublicSslCertificate{}, err
	}
	meta, err := InspectPemCertificate(certPem)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = firstNonEmpty(meta.PrimaryDomain, "上传证书")
	}
	status := "valid"
	if meta.DaysRemaining <= 0 {
		status = "expired"
	} else if meta.DaysRemaining <= 30 {
		status = "expiring"
	}
	rem := meta.DaysRemaining
	rec := store.StoredSslCertificate{
		Name:              name,
		PrimaryDomain:     firstNonEmpty(meta.PrimaryDomain, name),
		Domains:           meta.Domains,
		Source:            "manual_upload",
		Status:            status,
		KeyAlgorithm:      meta.KeyAlgorithm,
		Issuer:            meta.Issuer,
		Subject:           meta.Subject,
		SerialNumber:      meta.SerialNumber,
		FingerprintSha256: meta.FingerprintSha256,
		ValidFrom:         meta.ValidFrom,
		ValidTo:           meta.ValidTo,
		DaysRemaining:     &rem,
		CertPem:           certPem,
		AutoRenew:         false,
		RenewBeforeDays:   30,
		AutoPushOnRenew:   false,
		LastIssuedAt:      time.Now().UTC().Format(time.RFC3339),
		Remark:            strings.TrimSpace(input.Remark),
	}
	saved, err := sm.store.UpsertSslCertificate(rec, keyPem)
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	return saved.ToPublic(), nil
}

// IssueAcmeInput carries request body for ACME DNS-01 or HTTP-01 issuance.
type IssueAcmeInput struct {
	Name            string   `json:"name"`
	Domains         []string `json:"domains"`
	AcmeAccountID   string   `json:"acmeAccountId"`
	ChallengeType   string   `json:"challengeType"` // "dns" | "http"
	DnsProviderID   string   `json:"dnsProviderId"`
	WebrootNodeID   string   `json:"webrootNodeId"`
	WebrootPath     string   `json:"webrootPath"`
	KeyAlgorithm    string   `json:"keyAlgorithm"`
	AutoRenew       *bool    `json:"autoRenew"`
	RenewBeforeDays int      `json:"renewBeforeDays"`
	AutoPushOnRenew *bool    `json:"autoPushOnRenew"`
	Remark          string   `json:"remark"`
}

// IssueAcmeCertificate issues a certificate via acme.sh using DNS-01 (NetPulse DNS providers) or HTTP-01.
func (sm *SslManager) IssueAcmeCertificate(ctx context.Context, input IssueAcmeInput) (store.PublicSslCertificate, error) {
	domains, err := normalizeDomainList(input.Domains)
	if err != nil || len(domains) == 0 {
		return store.PublicSslCertificate{}, errors.New("请提供至少一个有效域名")
	}

	var acc store.StoredAcmeAccount
	if strings.TrimSpace(input.AcmeAccountID) != "" {
		var ok bool
		acc, ok = sm.store.GetAcmeAccount(strings.TrimSpace(input.AcmeAccountID))
		if !ok {
			return store.PublicSslCertificate{}, errors.New("指定的 ACME 账号不存在")
		}
	} else {
		all := sm.store.ListAcmeAccounts()
		for _, a := range all {
			if a.IsDefault {
				acc = a
				break
			}
		}
		if acc.ID == "" && len(all) > 0 {
			acc = all[0]
		}
		if acc.ID == "" {
			return store.PublicSslCertificate{}, errors.New("请先创建一个 ACME 账号")
		}
	}

	challenge := strings.ToLower(strings.TrimSpace(input.ChallengeType))
	if challenge == "" {
		challenge = "dns"
	}
	source := "acme_dns"
	if challenge == "http" || challenge == "acme_http" {
		source = "acme_http"
	}

	keyAlgo := normalizeKeyAlgorithm(firstNonEmpty(input.KeyAlgorithm, acc.KeyAlgorithm))
	renewDays := input.RenewBeforeDays
	if renewDays < 1 || renewDays > 60 {
		renewDays = 30
	}
	autoRenew := input.AutoRenew == nil || *input.AutoRenew
	autoPush := input.AutoPushOnRenew == nil || *input.AutoPushOnRenew

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = domains[0]
	}

	rec := store.StoredSslCertificate{
		ID:              "ssl-" + ncrypto.RandomHex(5),
		Name:            name,
		PrimaryDomain:   domains[0],
		Domains:         domains,
		Source:          source,
		Status:          "issuing",
		AcmeAccountID:   acc.ID,
		DnsProviderID:   strings.TrimSpace(input.DnsProviderID),
		WebrootNodeID:   strings.TrimSpace(input.WebrootNodeID),
		WebrootPath:     strings.TrimSpace(input.WebrootPath),
		KeyAlgorithm:    keyAlgo,
		AutoRenew:       autoRenew,
		RenewBeforeDays: renewDays,
		AutoPushOnRenew: autoPush,
		Remark:          strings.TrimSpace(input.Remark),
	}
	// Do not persist a brand-new ACME certificate before acme.sh succeeds,
	// so failed issuance attempts never leave broken entries in the vault list.
	return sm.runAcmeIssueOrRenew(ctx, rec, acc, false, false)
}

// RenewCertificate renews an ACME certificate and optionally auto-pushes to all existing deployments.
func (sm *SslManager) RenewCertificate(ctx context.Context, certID string, force bool) (store.PublicSslCertificate, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, errors.New("证书不存在")
	}
	if cert.Source != "acme_dns" && cert.Source != "acme_http" {
		return store.PublicSslCertificate{}, errors.New("仅 ACME 申请的证书支持自动续签")
	}
	acc, ok := sm.store.GetAcmeAccount(cert.AcmeAccountID)
	if !ok {
		return store.PublicSslCertificate{}, errors.New("关联的 ACME 账号不存在")
	}
	pub, err := sm.runAcmeIssueOrRenew(ctx, cert, acc, force, true)
	if err != nil {
		return pub, err
	}
	if cert.AutoPushOnRenew && len(cert.Deployments) > 0 {
		for _, dep := range cert.Deployments {
			_, _, _ = sm.DeployCertificate(ctx, cert.ID, DeployCertInput{
				Kind:      dep.Kind,
				NodeID:    dep.NodeID,
				WebsiteID: dep.WebsiteID,
				TargetDir: dep.TargetDir,
			})
		}
		if refreshed, ok := sm.store.GetSslCertificate(cert.ID); ok {
			return refreshed.ToPublic(), nil
		}
	}
	return pub, nil
}

// RunAutoRenewSweep inspects all ACME certificates with auto-renew enabled and renews those within renewBeforeDays.
func (sm *SslManager) RunAutoRenewSweep(ctx context.Context) (int, int, []string) {
	now := time.Now().UTC()
	renewed := 0
	failed := 0
	var messages []string
	for _, cert := range sm.store.ListSslCertificates() {
		if cert.Source != "acme_dns" && cert.Source != "acme_http" {
			continue
		}
		if !cert.AutoRenew {
			continue
		}
		renewBefore := cert.RenewBeforeDays
		if renewBefore <= 0 {
			renewBefore = 30
		}
		due := cert.Status == "expiring" || cert.Status == "expired"
		if cert.ValidTo != "" {
			if t, err := time.Parse(time.RFC3339, cert.ValidTo); err == nil {
				remDays := int(t.Sub(now).Hours() / 24)
				if remDays <= renewBefore {
					due = true
				}
			}
		} else if cert.DaysRemaining != nil && *cert.DaysRemaining <= renewBefore {
			due = true
		}
		if !due {
			continue
		}
		if _, err := sm.RenewCertificate(ctx, cert.ID, false); err != nil {
			failed++
			messages = append(messages, fmt.Sprintf("%s 续签失败: %s", firstNonEmpty(cert.PrimaryDomain, cert.Name), err.Error()))
		} else {
			renewed++
			messages = append(messages, fmt.Sprintf("%s 已自动续签并同步", firstNonEmpty(cert.PrimaryDomain, cert.Name)))
		}
	}
	return renewed, failed, messages
}

func (sm *SslManager) resolveHTTP01Webroot(ctx context.Context, cert store.StoredSslCertificate) (string, error) {
	baseDir := DefaultOpenRestyBaseDir()
	if sm.panel != nil {
		baseDir = sm.panel.resolveOpenRestyConfig("local").BaseDir
	}
	paths := BuildOpenRestyPaths(baseDir)
	rawPath := strings.TrimSpace(cert.WebrootPath)
	useAuto := rawPath == "" ||
		strings.TrimSuffix(rawPath, "/") == strings.TrimSuffix(paths.SitesRootDir, "/") ||
		strings.TrimSuffix(rawPath, "/") == "/opt/netpulse/data/openresty/sites"

	if useAuto {
		// Match any existing local OpenResty website serving one of the requested domains
		domainSet := make(map[string]struct{}, len(cert.Domains))
		for _, d := range cert.Domains {
			domainSet[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
		}
		for _, site := range sm.store.ListPanelWebsites("local") {
			matched := false
			if _, ok := domainSet[strings.ToLower(strings.TrimSpace(site.PrimaryDomain))]; ok {
				matched = true
			}
			if !matched {
				for _, al := range site.Aliases {
					if _, ok := domainSet[strings.ToLower(strings.TrimSpace(al))]; ok {
						matched = true
						break
					}
				}
			}
			if matched {
				candidate := strings.TrimSpace(site.RootDir)
				if candidate == "" && strings.TrimSpace(site.PrimaryDomain) != "" {
					safeName := firstNonEmpty(strings.TrimSpace(site.Alias), strings.ReplaceAll(site.PrimaryDomain, "*", "_wildcard_"))
					candidate = filepath.Join(paths.SitesRootDir, safeName)
				}
				if candidate != "" {
					if clean, err := SanitizePosixPath(candidate); err == nil && clean != "/" {
						_ = os.MkdirAll(clean, 0o755)
						return clean, nil
					}
				}
			}
		}
		// No existing site matched: use OpenResty shared sites root and ensure fallback ACME listener conf exists.
		_ = os.MkdirAll(paths.SitesRootDir, 0o755)
		if sm.panel != nil {
			_ = sm.panel.EnsureDefaultAcmeChallengeConf(ctx, "local")
		}
		return paths.SitesRootDir, nil
	}

	webroot, err := SanitizePosixPath(rawPath)
	if err != nil || webroot == "/" {
		return "", errors.New("HTTP-01 模式需要有效的 Webroot 目录")
	}
	_ = os.MkdirAll(webroot, 0o755)
	return webroot, nil
}

func (sm *SslManager) runAcmeIssueOrRenew(ctx context.Context, cert store.StoredSslCertificate, acc store.StoredAcmeAccount, force bool, persistOnFailure bool) (store.PublicSslCertificate, error) {
	outDir := ""
	fail := func(msg string, err error) (store.PublicSslCertificate, error) {
		cert.Status = "failed"
		cert.LastError = msg
		if persistOnFailure {
			saved, _ := sm.store.UpsertSslCertificate(cert, "")
			return saved.ToPublic(), err
		}
		if outDir != "" {
			_ = os.RemoveAll(outDir)
		}
		return cert.ToPublic(), err
	}

	if cert.Source != "acme_dns" {
		if nodeID := strings.TrimSpace(cert.WebrootNodeID); nodeID != "" && nodeID != "local" {
			msg := "HTTP-01 Webroot 校验仅支持控制面本机节点 (local)；远程节点或泛域名证书请改用 DNS-01 自动校验"
			return fail(msg, errors.New(msg))
		}
	}

	bin := sm.findAcmeShBin()
	if bin == "" {
		msg := "宿主机未安装 acme.sh（请安装 acme.sh 或使用手动上传/自签名证书）"
		return fail(msg, errors.New(msg))
	}

	homeDir := sm.acmeHomeDir()
	_ = os.MkdirAll(homeDir, 0o700)
	if strings.TrimSpace(cert.ID) == "" {
		cert.ID = "ssl-" + ncrypto.RandomHex(5)
	}
	outDir = filepath.Join(sm.store.DataDir(), "ssl-certs", cert.ID)
	_ = os.MkdirAll(outDir, 0o700)
	fullchainPath := filepath.Join(outDir, "fullchain.pem")
	keyPath := filepath.Join(outDir, "privkey.pem")

	keyFlag := acmeKeyLengthFlag(cert.KeyAlgorithm)
	args := []string{
		"--home", homeDir,
		"--issue",
		"--server", resolveAcmeServer(acc.Provider, acc.DirectoryURL),
		"--keylength", keyFlag,
		"--fullchain-file", fullchainPath,
		"--key-file", keyPath,
	}
	// Latest acme.sh refuses ec-256 unless --force is explicitly passed.
	if force || keyFlag == "ec-256" {
		args = append(args, "--force")
	}
	for _, d := range cert.Domains {
		args = append(args, "-d", d)
	}

	var extraEnv []string
	resolvedWebroot := ""
	if cert.Source == "acme_dns" {
		if cert.DnsProviderID == "" {
			msg := "DNS-01 模式需要绑定 DNS 服务商"
			return fail(msg, errors.New(msg))
		}
		prov, ok := sm.store.GetDnsProvider(cert.DnsProviderID)
		if !ok {
			msg := "绑定的 DNS 服务商不存在"
			return fail(msg, errors.New(msg))
		}
		sec := sm.store.GetDnsProviderSecrets(prov.ID)
		dnsPlugin, dnsEnv, err := mapDnsProviderToAcmeSh(prov, sec)
		if err != nil {
			return fail(err.Error(), err)
		}
		args = append(args, "--dns", dnsPlugin)
		extraEnv = append(extraEnv, dnsEnv...)
	} else {
		webroot, err := sm.resolveHTTP01Webroot(ctx, cert)
		if err != nil {
			return fail(err.Error(), err)
		}
		resolvedWebroot = webroot
		cert.WebrootPath = webroot
		args = append(args, "-w", webroot)
	}

	res := sm.panel.RunLocalBin(ctx, bin, args, "", extraEnv, 3*time.Minute)
	logText := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if len(logText) > 4000 {
		logText = logText[len(logText)-4000:]
	}
	cert.LastLog = logText

	if res.ExitCode != 0 {
		errMsg := firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "acme.sh 签发失败")
		if cert.Source == "acme_http" && (strings.Contains(logText, ": 404") || strings.Contains(logText, "Invalid response from http://")) {
			errMsg = fmt.Sprintf(
				"HTTP-01 验证返回 404（验证目录: %s）。请确认域名 80 端口已指向本机 OpenResty 且站点已创建/重载，或改用 DNS-01 自动验证。\n原始错误: %s",
				resolvedWebroot,
				errMsg,
			)
		}
		return fail(errMsg, errors.New(errMsg))
	}

	certBytes, err1 := os.ReadFile(fullchainPath)
	keyBytes, err2 := os.ReadFile(keyPath)
	if err1 != nil || err2 != nil {
		msg := "签发完成但读取证书文件失败"
		return fail(msg, errors.New(msg))
	}
	meta, err := InspectPemCertificate(string(certBytes))
	if err != nil {
		return fail(err.Error(), err)
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	rem := meta.DaysRemaining
	cert.Status = "valid"
	cert.Issuer = meta.Issuer
	cert.Subject = meta.Subject
	cert.SerialNumber = meta.SerialNumber
	cert.FingerprintSha256 = meta.FingerprintSha256
	cert.ValidFrom = meta.ValidFrom
	cert.ValidTo = meta.ValidTo
	cert.DaysRemaining = &rem
	cert.CertPem = string(certBytes)
	cert.LastError = ""
	if cert.LastIssuedAt == "" {
		cert.LastIssuedAt = nowStr
	} else {
		cert.LastRenewedAt = nowStr
	}
	saved, err := sm.store.UpsertSslCertificate(cert, string(keyBytes))
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	return saved.ToPublic(), nil
}

// DeployCertInput specifies deployment destination for a managed SSL certificate.
type DeployCertInput struct {
	Kind      string `json:"kind"` // website | panel_https | custom_path
	NodeID    string `json:"nodeId"`
	WebsiteID string `json:"websiteId"`
	TargetDir string `json:"targetDir"`
	Remark    string `json:"remark"`
}

// DeployCertificate pushes cert/key PEM to an OpenResty website, NetPulse Panel HTTPS, or custom path.
func (sm *SslManager) DeployCertificate(ctx context.Context, certID string, input DeployCertInput) (store.PublicSslCertificate, string, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, "", errors.New("证书不存在")
	}
	if cert.CertPem == "" {
		return store.PublicSslCertificate{}, "", errors.New("证书尚未签发或无 PEM 内容")
	}
	keyPem, err := sm.store.DecryptSslPrivateKey(cert)
	if err != nil {
		return store.PublicSslCertificate{}, "", err
	}

	kind := strings.TrimSpace(input.Kind)
	if kind == "" {
		kind = "website"
	}
	nodeID := strings.TrimSpace(input.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}

	dep := store.SslCertDeployment{
		ID:         "dep-" + ncrypto.RandomHex(4),
		Kind:       kind,
		NodeID:     nodeID,
		Remark:     strings.TrimSpace(input.Remark),
		DeployedAt: time.Now().UTC().Format(time.RFC3339),
		Status:     "synced",
	}

	var msg string
	switch kind {
	case "website":
		site, ok := sm.store.GetPanelWebsite(strings.TrimSpace(input.WebsiteID))
		if !ok {
			return store.PublicSslCertificate{}, "", errors.New("目标站点不存在")
		}
		dep.NodeID = site.NodeID
		dep.WebsiteID = site.ID
		dep.WebsiteDomain = site.PrimaryDomain
		dep.TargetDir = site.CertDir
		if err := sm.panel.MakeDirectory(ctx, site.NodeID, site.CertDir); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := sm.panel.WriteBytes(ctx, site.NodeID, path.Join(site.CertDir, "fullchain.pem"), []byte(cert.CertPem), 0o644); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := sm.panel.WriteBytes(ctx, site.NodeID, path.Join(site.CertDir, "privkey.pem"), []byte(keyPem), 0o600); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		site.HTTPSEnabled = true
		site.SslCertID = cert.ID
		cfg := sm.panel.resolveOpenRestyConfig(site.NodeID)
		paths := BuildOpenRestyPaths(cfg.BaseDir)
		if site.Enabled {
			_ = sm.panel.WriteFile(ctx, site.NodeID, site.ConfPath, renderWebsiteConf(site, paths))
		}
		_, _ = sm.store.UpsertPanelWebsite(site)
		relMsg, relErr := sm.panel.ReloadOpenResty(ctx, site.NodeID)
		if relErr != nil {
			msg = fmt.Sprintf("证书已写入站点 %s，重载提示: %s", site.PrimaryDomain, relErr.Error())
		} else {
			msg = fmt.Sprintf("证书已部署到站点 %s 并热重载 (%s)", site.PrimaryDomain, relMsg)
		}

	case "panel_https":
		customDir := sm.tls.CustomCertDir()
		dep.NodeID = "local"
		dep.TargetDir = customDir
		if err := os.MkdirAll(customDir, 0o700); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := WriteFileAtomic(filepath.Join(customDir, "privkey.pem"), []byte(keyPem), 0o600); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := WriteFileAtomic(filepath.Join(customDir, "fullchain.pem"), []byte(cert.CertPem), 0o644); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := sm.tls.Reload(); err != nil {
			dep.Status = "error"
			dep.Message = err.Error()
			return store.PublicSslCertificate{}, "", fmt.Errorf("写入证书成功但热重载失败: %w", err)
		}
		msg = "证书已部署到 NetPulse 控制台 HTTPS 并完成热重载"

	case "custom_path":
		targetDir, err := SanitizePosixPath(input.TargetDir)
		if err != nil || isProtectedSystemPath(targetDir) {
			return store.PublicSslCertificate{}, "", errors.New("目标部署目录无效或属于系统受保护路径")
		}
		dep.TargetDir = targetDir
		if err := sm.panel.MakeDirectory(ctx, nodeID, targetDir); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := sm.panel.WriteBytes(ctx, nodeID, path.Join(targetDir, "fullchain.pem"), []byte(cert.CertPem), 0o644); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		if err := sm.panel.WriteBytes(ctx, nodeID, path.Join(targetDir, "privkey.pem"), []byte(keyPem), 0o600); err != nil {
			return store.PublicSslCertificate{}, "", err
		}
		msg = fmt.Sprintf("证书已推送至 %s:%s", nodeID, targetDir)

	default:
		return store.PublicSslCertificate{}, "", errors.New("不支持的部署目标类型")
	}

	dep.Message = msg
	replaced := false
	for i := range cert.Deployments {
		d := cert.Deployments[i]
		if d.Kind == dep.Kind && d.NodeID == dep.NodeID && d.WebsiteID == dep.WebsiteID && d.TargetDir == dep.TargetDir {
			dep.ID = d.ID
			if dep.Remark == "" {
				dep.Remark = d.Remark
			}
			cert.Deployments[i] = dep
			replaced = true
			break
		}
	}
	if !replaced {
		cert.Deployments = append(cert.Deployments, dep)
	}
	saved, err := sm.store.UpsertSslCertificate(cert, "")
	if err != nil {
		return store.PublicSslCertificate{}, msg, err
	}
	return saved.ToPublic(), msg, nil
}

// RemoveDeployment removes a tracked push destination from a managed certificate.
func (sm *SslManager) RemoveDeployment(certID, depID string) (store.PublicSslCertificate, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, errors.New("证书不存在")
	}
	next := make([]store.SslCertDeployment, 0, len(cert.Deployments))
	found := false
	for _, d := range cert.Deployments {
		if d.ID == depID {
			found = true
			continue
		}
		next = append(next, d)
	}
	if !found {
		return store.PublicSslCertificate{}, errors.New("推送位置不存在")
	}
	cert.Deployments = next
	saved, err := sm.store.UpsertSslCertificate(cert, "")
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	return saved.ToPublic(), nil
}

// UpdateDeploymentRemark updates the user remark/label for a tracked push destination.
func (sm *SslManager) UpdateDeploymentRemark(certID, depID, remark string) (store.PublicSslCertificate, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, errors.New("证书不存在")
	}
	found := false
	for i := range cert.Deployments {
		if cert.Deployments[i].ID == depID {
			cert.Deployments[i].Remark = strings.TrimSpace(remark)
			found = true
			break
		}
	}
	if !found {
		return store.PublicSslCertificate{}, errors.New("推送位置不存在")
	}
	saved, err := sm.store.UpsertSslCertificate(cert, "")
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	return saved.ToPublic(), nil
}

// SyncWebsiteBinding keeps a certificate's internal deployment list in sync when a website binds, changes, or unbinds sslCertId.
func (sm *SslManager) SyncWebsiteBinding(ctx context.Context, site store.PanelWebsite) error {
	targetCertID := strings.TrimSpace(site.SslCertID)
	for _, c := range sm.store.ListSslCertificates() {
		if c.ID == targetCertID {
			continue
		}
		next := make([]store.SslCertDeployment, 0, len(c.Deployments))
		changed := false
		for _, d := range c.Deployments {
			if d.Kind == "website" && d.WebsiteID == site.ID {
				changed = true
				continue
			}
			next = append(next, d)
		}
		if changed {
			c.Deployments = next
			_, _ = sm.store.UpsertSslCertificate(c, "")
		}
	}
	if targetCertID == "" {
		return nil
	}
	cert, ok := sm.store.GetSslCertificate(targetCertID)
	if !ok {
		return errors.New("绑定的证书不存在")
	}
	if cert.CertPem == "" {
		return errors.New("绑定的证书尚未签发或无 PEM 内容")
	}
	keyPem, err := sm.store.DecryptSslPrivateKey(cert)
	if err != nil {
		return err
	}
	if err := sm.panel.MakeDirectory(ctx, site.NodeID, site.CertDir); err != nil {
		return err
	}
	if err := sm.panel.WriteBytes(ctx, site.NodeID, path.Join(site.CertDir, "fullchain.pem"), []byte(cert.CertPem), 0o644); err != nil {
		return err
	}
	if err := sm.panel.WriteBytes(ctx, site.NodeID, path.Join(site.CertDir, "privkey.pem"), []byte(keyPem), 0o600); err != nil {
		return err
	}
	_, _ = sm.panel.ReloadOpenResty(ctx, site.NodeID)

	dep := store.SslCertDeployment{
		ID:            "dep-" + ncrypto.RandomHex(4),
		Kind:          "website",
		NodeID:        site.NodeID,
		WebsiteID:     site.ID,
		WebsiteDomain: site.PrimaryDomain,
		TargetDir:     site.CertDir,
		DeployedAt:    time.Now().UTC().Format(time.RFC3339),
		Status:        "synced",
		Message:       "已随站点自动绑定并同步",
	}
	replaced := false
	for i := range cert.Deployments {
		d := cert.Deployments[i]
		if d.Kind == "website" && d.WebsiteID == site.ID {
			dep.ID = d.ID
			dep.Remark = d.Remark
			cert.Deployments[i] = dep
			replaced = true
			break
		}
	}
	if !replaced {
		cert.Deployments = append(cert.Deployments, dep)
	}
	_, err = sm.store.UpsertSslCertificate(cert, "")
	return err
}

// RemoveWebsiteDeployments removes stale website deployment bindings when a website is deleted.
func (sm *SslManager) RemoveWebsiteDeployments(websiteID string) {
	id := strings.TrimSpace(websiteID)
	if id == "" {
		return
	}
	for _, c := range sm.store.ListSslCertificates() {
		next := make([]store.SslCertDeployment, 0, len(c.Deployments))
		changed := false
		for _, d := range c.Deployments {
			if d.Kind == "website" && d.WebsiteID == id {
				changed = true
				continue
			}
			next = append(next, d)
		}
		if changed {
			c.Deployments = next
			_, _ = sm.store.UpsertSslCertificate(c, "")
		}
	}
}

// SyncPanelHTTPSBinding tracks the vault certificate selected for NetPulse panel HTTPS so renewals auto-sync.
func (sm *SslManager) SyncPanelHTTPSBinding(certID string) {
	targetCertID := strings.TrimSpace(certID)
	for _, c := range sm.store.ListSslCertificates() {
		if c.ID == targetCertID {
			continue
		}
		next := make([]store.SslCertDeployment, 0, len(c.Deployments))
		changed := false
		for _, d := range c.Deployments {
			if d.Kind == "panel_https" {
				changed = true
				continue
			}
			next = append(next, d)
		}
		if changed {
			c.Deployments = next
			_, _ = sm.store.UpsertSslCertificate(c, "")
		}
	}
	if targetCertID == "" {
		return
	}
	cert, ok := sm.store.GetSslCertificate(targetCertID)
	if !ok {
		return
	}
	customDir := ""
	if sm.tls != nil {
		customDir = sm.tls.CustomCertDir()
	}
	dep := store.SslCertDeployment{
		ID:         "dep-" + ncrypto.RandomHex(4),
		Kind:       "panel_https",
		NodeID:     "local",
		TargetDir:  customDir,
		DeployedAt: time.Now().UTC().Format(time.RFC3339),
		Status:     "synced",
		Message:    "已随 NetPulse HTTPS 设置自动绑定并同步",
	}
	replaced := false
	for i := range cert.Deployments {
		if cert.Deployments[i].Kind == "panel_https" {
			dep.ID = cert.Deployments[i].ID
			dep.Remark = cert.Deployments[i].Remark
			cert.Deployments[i] = dep
			replaced = true
			break
		}
	}
	if !replaced {
		cert.Deployments = append(cert.Deployments, dep)
	}
	_, _ = sm.store.UpsertSslCertificate(cert, "")
}

// DeployAllTargets re-pushes the certificate to all configured deployment destinations.
func (sm *SslManager) DeployAllTargets(ctx context.Context, certID string) (store.PublicSslCertificate, int, int, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, 0, 0, errors.New("证书不存在")
	}
	if len(cert.Deployments) == 0 {
		return cert.ToPublic(), 0, 0, errors.New("当前证书尚未添加任何推送位置")
	}
	snapshot := make([]store.SslCertDeployment, len(cert.Deployments))
	copy(snapshot, cert.Deployments)
	okCount := 0
	failCount := 0
	for _, d := range snapshot {
		_, _, err := sm.DeployCertificate(ctx, certID, DeployCertInput{
			Kind:      d.Kind,
			NodeID:    d.NodeID,
			WebsiteID: d.WebsiteID,
			TargetDir: d.TargetDir,
			Remark:    d.Remark,
		})
		if err != nil {
			failCount++
		} else {
			okCount++
		}
	}
	updated, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, okCount, failCount, errors.New("证书不存在")
	}
	return updated.ToPublic(), okCount, failCount, nil
}

// UpdateCertificate updates mutable settings (name, autoRenew, renewBeforeDays, autoPushOnRenew, remark).
func (sm *SslManager) UpdateCertificate(certID string, name *string, autoRenew *bool, renewBeforeDays *int, autoPushOnRenew *bool, remark *string) (store.PublicSslCertificate, error) {
	cert, ok := sm.store.GetSslCertificate(certID)
	if !ok {
		return store.PublicSslCertificate{}, errors.New("证书不存在")
	}
	if name != nil && strings.TrimSpace(*name) != "" {
		cert.Name = strings.TrimSpace(*name)
	}
	if autoRenew != nil {
		cert.AutoRenew = *autoRenew
	}
	if renewBeforeDays != nil && *renewBeforeDays >= 1 && *renewBeforeDays <= 60 {
		cert.RenewBeforeDays = *renewBeforeDays
	}
	if autoPushOnRenew != nil {
		cert.AutoPushOnRenew = *autoPushOnRenew
	}
	if remark != nil {
		cert.Remark = strings.TrimSpace(*remark)
	}
	saved, err := sm.store.UpsertSslCertificate(cert, "")
	if err != nil {
		return store.PublicSslCertificate{}, err
	}
	return saved.ToPublic(), nil
}

// DeleteCertificate deletes a managed SSL certificate by ID.
func (sm *SslManager) DeleteCertificate(certID string) (bool, error) {
	return sm.store.DeleteSslCertificate(certID)
}

// ScannedCertEntry represents a certificate discovered on a host node.
type ScannedCertEntry struct {
	CertPath      string   `json:"certPath"`
	KeyPath       string   `json:"keyPath,omitempty"`
	PrimaryDomain string   `json:"primaryDomain"`
	Domains       []string `json:"domains"`
	Issuer        string   `json:"issuer"`
	ValidTo       string   `json:"validTo"`
	DaysRemaining int      `json:"daysRemaining"`
	Imported      bool     `json:"imported"`
}

// ScanNodeCertificates scans OpenResty/Let's Encrypt/Nginx SSL directories on a node and optionally imports them.
func (sm *SslManager) ScanNodeCertificates(ctx context.Context, nodeID string, autoImport bool) ([]ScannedCertEntry, int, error) {
	cfg := sm.panel.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	searchDirs := []string{paths.CertsDir, "/etc/letsencrypt/live", "/etc/nginx/ssl"}

	var found []ScannedCertEntry
	importedCount := 0
	seenFP := make(map[string]struct{})
	for _, existing := range sm.store.ListSslCertificates() {
		if existing.FingerprintSha256 != "" {
			seenFP[existing.FingerprintSha256] = struct{}{}
		}
	}

	for _, dir := range searchDirs {
		_, entries, err := sm.panel.ListFiles(ctx, nodeID, dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir {
				continue
			}
			certPath := path.Join(e.Path, "fullchain.pem")
			keyPath := path.Join(e.Path, "privkey.pem")
			_, certText, _, err := sm.panel.ReadFile(ctx, nodeID, certPath)
			if err != nil {
				continue
			}
			meta, err := InspectPemCertificate(certText)
			if err != nil {
				continue
			}
			_, keyText, _, keyErr := sm.panel.ReadFile(ctx, nodeID, keyPath)
			if keyErr != nil {
				keyPath = ""
				keyText = ""
			}

			item := ScannedCertEntry{
				CertPath:      certPath,
				KeyPath:       keyPath,
				PrimaryDomain: firstNonEmpty(meta.PrimaryDomain, e.Name),
				Domains:       meta.Domains,
				Issuer:        meta.Issuer,
				ValidTo:       meta.ValidTo,
				DaysRemaining: meta.DaysRemaining,
			}

			if autoImport {
				if _, exists := seenFP[meta.FingerprintSha256]; !exists {
					rem := meta.DaysRemaining
					status := "valid"
					if rem <= 0 {
						status = "expired"
					} else if rem <= 30 {
						status = "expiring"
					}
					rec := store.StoredSslCertificate{
						Name:              item.PrimaryDomain + " (节点导入)",
						PrimaryDomain:     item.PrimaryDomain,
						Domains:           meta.Domains,
						Source:            "node_imported",
						Status:            status,
						KeyAlgorithm:      meta.KeyAlgorithm,
						Issuer:            meta.Issuer,
						Subject:           meta.Subject,
						SerialNumber:      meta.SerialNumber,
						FingerprintSha256: meta.FingerprintSha256,
						ValidFrom:         meta.ValidFrom,
						ValidTo:           meta.ValidTo,
						DaysRemaining:     &rem,
						CertPem:           certText,
						RenewBeforeDays:   30,
						Remark:            fmt.Sprintf("Imported from %s:%s", nodeID, certPath),
					}
					if _, err := sm.store.UpsertSslCertificate(rec, keyText); err == nil {
						seenFP[meta.FingerprintSha256] = struct{}{}
						item.Imported = true
						importedCount++
					}
				}
			}
			found = append(found, item)
		}
	}
	if found == nil {
		found = []ScannedCertEntry{}
	}
	return found, importedCount, nil
}

func (sm *SslManager) acmeHomeDir() string {
	return filepath.Join(sm.store.DataDir(), "acme.sh")
}

func (sm *SslManager) findAcmeShBin() string {
	candidates := []string{
		filepath.Join(sm.acmeHomeDir(), "acme.sh"),
		"/root/.acme.sh/acme.sh",
		"/usr/local/bin/acme.sh",
	}
	if p, err := exec.LookPath("acme.sh"); err == nil && p != "" {
		candidates = append([]string{p}, candidates...)
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

func resolveAcmeServer(provider, customURL string) string {
	switch provider {
	case "letsencrypt_staging":
		return "letsencrypt_test"
	case "zerossl":
		return "zerossl"
	case "google":
		return "google"
	case "buypass":
		return "buypass"
	case "custom":
		return customURL
	default:
		return "letsencrypt"
	}
}

func normalizeKeyAlgorithm(algo string) string {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "EC-256":
		return "EC-256"
	case "EC-384":
		return "EC-384"
	case "RSA-2048":
		return "RSA-2048"
	case "RSA-4096":
		return "RSA-4096"
	default:
		return "EC-384"
	}
}

func acmeKeyLengthFlag(algo string) string {
	switch normalizeKeyAlgorithm(algo) {
	case "EC-256":
		return "ec-256"
	case "RSA-2048":
		return "2048"
	case "RSA-4096":
		return "4096"
	default:
		return "ec-384"
	}
}

func generateKeyByAlgo(algo string) (crypto.Signer, crypto.PublicKey, error) {
	switch normalizeKeyAlgorithm(algo) {
	case "EC-256":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k, &k.PublicKey, nil
	case "RSA-2048":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		return k, &k.PublicKey, nil
	case "RSA-4096":
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, err
		}
		return k, &k.PublicKey, nil
	default:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k, &k.PublicKey, nil
	}
}

func normalizeDomainList(raw []string) ([]string, error) {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
		}) {
			t := strings.ToLower(strings.TrimSpace(part))
			if t == "" {
				continue
			}
			if net.ParseIP(t) == nil {
				if _, err := ValidateDomain(t); err != nil {
					return nil, err
				}
			}
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	return out, nil
}

func mapDnsProviderToAcmeSh(prov store.StoredDnsProvider, sec store.DnsProviderSecrets) (string, []string, error) {
	switch prov.Type {
	case "cloudflare":
		if prov.AccountEmail != "" && sec.SecretID != "" {
			return "dns_cf", []string{"CF_Key=" + sec.Secret, "CF_Email=" + prov.AccountEmail}, nil
		}
		return "dns_cf", []string{"CF_Token=" + sec.Secret}, nil
	case "aliyun":
		return "dns_ali", []string{"Ali_Key=" + sec.SecretID, "Ali_Secret=" + sec.Secret}, nil
	case "tencent":
		return "dns_tencent", []string{"Tencent_SecretId=" + sec.SecretID, "Tencent_SecretKey=" + sec.Secret}, nil
	case "dnspod":
		if strings.HasPrefix(strings.TrimSpace(sec.SecretID), "AKID") {
			return "dns_tencent", []string{"Tencent_SecretId=" + sec.SecretID, "Tencent_SecretKey=" + sec.Secret}, nil
		}
		return "dns_dp", []string{"DP_Id=" + sec.SecretID, "DP_Key=" + sec.Secret}, nil
	case "huawei":
		return "dns_huaweicloud", []string{"HUAWEICLOUD_Username=" + sec.SecretID, "HUAWEICLOUD_Password=" + sec.Secret}, nil
	case "route53":
		return "dns_aws", []string{"AWS_ACCESS_KEY_ID=" + sec.SecretID, "AWS_SECRET_ACCESS_KEY=" + sec.Secret}, nil
	case "porkbun":
		return "dns_porkbun", []string{"PORKBUN_API_KEY=" + sec.SecretID, "PORKBUN_SECRET_API_KEY=" + sec.Secret}, nil
	case "namecheap":
		return "dns_namecheap", []string{"NAMECHEAP_USERNAME=" + sec.SecretID, "NAMECHEAP_API_KEY=" + sec.Secret}, nil
	default:
		return "", nil, fmt.Errorf("DNS 服务商 %s 暂不支持 acme.sh 自动 DNS-01 映射", prov.Type)
	}
}
