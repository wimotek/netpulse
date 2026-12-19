package oauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	appcrypto "github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

const (
	TxCookieName          = "netpulse_oidc_tx"
	PendingBindCookieName = "netpulse_oauth_bind"
	defaultWimotekIssuer  = "https://auth.wimotek.com"
)

var validProviders = []string{"wimotek", "microsoft", "github", "google", "apple"}

// IsValidProvider returns true if provider is one of the 5 supported OAuth/OIDC providers.
func IsValidProvider(p string) bool {
	for _, v := range validProviders {
		if v == p {
			return true
		}
	}
	return false
}

// PublicProviderConfig mirrors OAuthProviderPublicConfig in models.ts.
type PublicProviderConfig struct {
	Provider                 string `json:"provider"`
	Enabled                  bool   `json:"enabled"`
	Configured               bool   `json:"configured"`
	EnvManaged               bool   `json:"envManaged"`
	ClientID                 string `json:"clientId,omitempty"`
	IssuerURL                string `json:"issuerUrl,omitempty"`
	RedirectURI              string `json:"redirectUri,omitempty"`
	DirectLogin              bool   `json:"directLogin"`
	AllowNewUserRegistration bool   `json:"allowNewUserRegistration"`
	AdminEmail               string `json:"adminEmail,omitempty"`
	RestrictToBoundOnly      bool   `json:"restrictToBoundOnly"`
	TenantID                 string `json:"tenantId,omitempty"`
	TeamID                   string `json:"teamId,omitempty"`
	KeyID                    string `json:"keyId,omitempty"`
	HasClientSecret          bool   `json:"hasClientSecret"`
	SecretPreview            string `json:"secretPreview,omitempty"`
	HasPrivateKey            bool   `json:"hasPrivateKey,omitempty"`
	BoundCount               int    `json:"boundCount"`
	CallbackURI              string `json:"callbackUri,omitempty"`
}

// PublicProviderSummary is returned to unauthenticated login pages.
type PublicProviderSummary struct {
	Provider   string `json:"provider"`
	Configured bool   `json:"configured"`
	Enabled    bool   `json:"enabled"`
	BoundCount int    `json:"boundCount"`
}

// WimotekPublicStatus mirrors WimotekOAuthPublicStatus.
type WimotekPublicStatus struct {
	Enabled                  bool   `json:"enabled"`
	Configured               bool   `json:"configured"`
	DirectLogin              bool   `json:"directLogin"`
	AllowNewUserRegistration bool   `json:"allowNewUserRegistration"`
	IssuerURL                string `json:"issuerUrl"`
	ClientID                 string `json:"clientId"`
	LoginPath                string `json:"loginPath"`
	LogoutPath               string `json:"logoutPath"`
}

// Identity holds the verified external user profile returned from an OAuth/OIDC provider.
type Identity struct {
	Provider          string `json:"provider"`
	Subject           string `json:"subject"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"emailVerified,omitempty"`
	DisplayName       string `json:"displayName,omitempty"`
	PreferredUsername string `json:"preferredUsername,omitempty"`
	AvatarURL         string `json:"avatarUrl,omitempty"`
}

// PendingBind tracks a short-lived first-time OAuth binding challenge.
type PendingBind struct {
	Token                    string `json:"bindToken"`
	Provider                 string `json:"provider"`
	Subject                  string `json:"subject"`
	Email                    string `json:"email,omitempty"`
	EmailVerified            bool   `json:"emailVerified,omitempty"`
	DisplayName              string `json:"displayName,omitempty"`
	PreferredUsername        string `json:"preferredUsername,omitempty"`
	AvatarURL                string `json:"avatarUrl,omitempty"`
	ReturnTo                 string `json:"returnTo,omitempty"`
	AllowNewUserRegistration bool   `json:"allowNewUserRegistration"`
	ExpiresAt                int64  `json:"expiresAt"`
}

type resolvedCreds struct {
	Provider                 string
	Enabled                  bool
	Configured               bool
	EnvManaged               bool
	ClientID                 string
	ClientSecret             string
	SecretPreview            string
	IssuerURL                string
	RedirectURI              string
	DirectLogin              bool
	AllowNewUserRegistration bool
	AdminEmail               string
	RestrictToBoundOnly      bool
	TenantID                 string
	TeamID                   string
	KeyID                    string
	PrivateKey               string
}

type oauthTx struct {
	Provider     string `json:"p"`
	State        string `json:"s"`
	Nonce        string `json:"n,omitempty"`
	CodeVerifier string `json:"v,omitempty"`
	Mode         string `json:"m"` // login | bind
	Flow         string `json:"f"` // popup | redirect
	ReturnTo     string `json:"r,omitempty"`
	Actor        string `json:"a,omitempty"`
	CallbackURI  string `json:"c"`
	ExpiresAt    int64  `json:"e"`
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JwksURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

type jwksCacheEntry struct {
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

type discoveryCacheEntry struct {
	doc       oidcDiscoveryDoc
	fetchedAt time.Time
}

// Service implements all 5 OAuth/OIDC providers, PKCE, RS256 JWKS verification, and Apple ES256 signing.
type Service struct {
	store          *store.Store
	crypto         *appcrypto.Manager
	httpClient     *http.Client
	mu             sync.RWMutex
	discoveryCache map[string]discoveryCacheEntry
	jwksCache      map[string]jwksCacheEntry
	txMem          map[string]oauthTx
	pendingBinds   map[string]PendingBind
}

func NewService(st *store.Store, cm *appcrypto.Manager) *Service {
	return &Service{
		store:          st,
		crypto:         cm,
		httpClient:     &http.Client{Timeout: 12 * time.Second},
		discoveryCache: make(map[string]discoveryCacheEntry),
		jwksCache:      make(map[string]jwksCacheEntry),
		txMem:          make(map[string]oauthTx),
		pendingBinds:   make(map[string]PendingBind),
	}
}

func (s *Service) resolveCreds(provider string) resolvedCreds {
	stored, _ := s.store.GetOAuthProvider(provider)
	sec := s.store.GetOAuthProviderSecrets(provider)

	allowReg := true
	if stored.AllowNewUserRegistration != nil {
		allowReg = *stored.AllowNewUserRegistration
	}
	restrict := true
	if stored.RestrictToBoundOnly != nil {
		restrict = *stored.RestrictToBoundOnly
	}

	c := resolvedCreds{
		Provider:                 provider,
		Enabled:                  stored.Enabled,
		ClientID:                 strings.TrimSpace(stored.ClientID),
		ClientSecret:             strings.TrimSpace(sec.ClientSecret),
		SecretPreview:            stored.SecretPreview,
		IssuerURL:                strings.TrimRight(strings.TrimSpace(stored.IssuerURL), "/"),
		RedirectURI:              strings.TrimSpace(stored.RedirectURI),
		DirectLogin:              stored.DirectLogin,
		AllowNewUserRegistration: allowReg,
		AdminEmail:               stored.AdminEmail,
		RestrictToBoundOnly:      restrict,
		TenantID:                 strings.TrimSpace(stored.TenantID),
		TeamID:                   strings.TrimSpace(stored.TeamID),
		KeyID:                    strings.TrimSpace(stored.KeyID),
		PrivateKey:               strings.TrimSpace(sec.PrivateKey),
	}

	switch provider {
	case "wimotek":
		if c.IssuerURL == "" {
			c.IssuerURL = strings.TrimRight(strings.TrimSpace(os.Getenv("WIMOTEK_OAUTH_ISSUER_URL")), "/")
		}
		if c.IssuerURL == "" {
			c.IssuerURL = defaultWimotekIssuer
		}
		if envID := strings.TrimSpace(os.Getenv("WIMOTEK_OAUTH_CLIENT_ID")); envID != "" {
			c.ClientID = envID
			c.EnvManaged = true
		}
		if envSec := strings.TrimSpace(os.Getenv("WIMOTEK_OAUTH_CLIENT_SECRET")); envSec != "" {
			c.ClientSecret = envSec
			c.SecretPreview = appcrypto.MaskSecret(envSec)
			c.EnvManaged = true
		}
		if envRed := strings.TrimSpace(os.Getenv("WIMOTEK_OAUTH_REDIRECT_URI")); envRed != "" && c.RedirectURI == "" {
			c.RedirectURI = envRed
		}
		if strings.EqualFold(os.Getenv("WIMOTEK_OAUTH_ENABLED"), "true") {
			c.Enabled = true
		}
		c.Configured = c.ClientID != "" && c.IssuerURL != ""

	case "microsoft":
		if c.TenantID == "" {
			c.TenantID = strings.TrimSpace(os.Getenv("MICROSOFT_TENANT_ID"))
		}
		if c.TenantID == "" {
			c.TenantID = "common"
		}
		if envID := strings.TrimSpace(os.Getenv("MICROSOFT_CLIENT_ID")); envID != "" && c.ClientID == "" {
			c.ClientID = envID
			c.EnvManaged = true
		}
		if envSec := strings.TrimSpace(os.Getenv("MICROSOFT_CLIENT_SECRET")); envSec != "" && c.ClientSecret == "" {
			c.ClientSecret = envSec
			c.SecretPreview = appcrypto.MaskSecret(envSec)
			c.EnvManaged = true
		}
		c.Configured = c.ClientID != "" && c.ClientSecret != ""

	case "github":
		if envID := strings.TrimSpace(os.Getenv("GITHUB_CLIENT_ID")); envID != "" && c.ClientID == "" {
			c.ClientID = envID
			c.EnvManaged = true
		}
		if envSec := strings.TrimSpace(os.Getenv("GITHUB_CLIENT_SECRET")); envSec != "" && c.ClientSecret == "" {
			c.ClientSecret = envSec
			c.SecretPreview = appcrypto.MaskSecret(envSec)
			c.EnvManaged = true
		}
		c.Configured = c.ClientID != "" && c.ClientSecret != ""

	case "google":
		if envID := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")); envID != "" && c.ClientID == "" {
			c.ClientID = envID
			c.EnvManaged = true
		}
		if envSec := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")); envSec != "" && c.ClientSecret == "" {
			c.ClientSecret = envSec
			c.SecretPreview = appcrypto.MaskSecret(envSec)
			c.EnvManaged = true
		}
		c.Configured = c.ClientID != "" && c.ClientSecret != ""

	case "apple":
		if envID := strings.TrimSpace(os.Getenv("APPLE_CLIENT_ID")); envID != "" && c.ClientID == "" {
			c.ClientID = envID
			c.EnvManaged = true
		}
		if envTeam := strings.TrimSpace(os.Getenv("APPLE_TEAM_ID")); envTeam != "" && c.TeamID == "" {
			c.TeamID = envTeam
			c.EnvManaged = true
		}
		if envKey := strings.TrimSpace(os.Getenv("APPLE_KEY_ID")); envKey != "" && c.KeyID == "" {
			c.KeyID = envKey
			c.EnvManaged = true
		}
		if envPK := strings.TrimSpace(os.Getenv("APPLE_PRIVATE_KEY")); envPK != "" && c.PrivateKey == "" {
			c.PrivateKey = envPK
			c.EnvManaged = true
		}
		c.Configured = c.ClientID != "" && c.TeamID != "" && c.KeyID != "" && c.PrivateKey != ""
	}
	return c
}

// AllowNewUserRegistration checks whether first-time registration is permitted for provider.
func (s *Service) AllowNewUserRegistration(provider string) bool {
	return s.resolveCreds(provider).AllowNewUserRegistration
}

// BuildCallbackURI resolves the canonical OAuth redirect URI for a provider using APP_URL or request headers.
func (s *Service) BuildCallbackURI(r *http.Request, provider string) string {
	creds := s.resolveCreds(provider)
	if provider == "wimotek" && creds.RedirectURI != "" {
		return creds.RedirectURI
	}
	origin := strings.TrimRight(strings.TrimSpace(os.Getenv("APP_URL")), "/")
	if origin == "" && r != nil {
		proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		if proto == "" {
			if r.TLS != nil {
				proto = "https"
			} else {
				proto = "http"
			}
		}
		host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])
		if host == "" {
			host = r.Host
		}
		origin = fmt.Sprintf("%s://%s", proto, host)
	}
	if provider == "wimotek" {
		return origin + "/auth/callback"
	}
	return fmt.Sprintf("%s/api/auth/oauth/%s/callback", origin, provider)
}

// ListProviderConfigs returns full non-secret configs for all 5 providers (admin view).
func (s *Service) ListProviderConfigs(r *http.Request) []PublicProviderConfig {
	bindings := s.store.ListBoundOAuthAccounts()
	counts := make(map[string]int)
	for _, b := range bindings {
		counts[b.Provider]++
	}
	out := make([]PublicProviderConfig, 0, len(validProviders))
	for _, p := range validProviders {
		c := s.resolveCreds(p)
		out = append(out, PublicProviderConfig{
			Provider:                 p,
			Enabled:                  c.Enabled,
			Configured:               c.Configured,
			EnvManaged:               c.EnvManaged,
			ClientID:                 c.ClientID,
			IssuerURL:                c.IssuerURL,
			RedirectURI:              c.RedirectURI,
			DirectLogin:              c.DirectLogin,
			AllowNewUserRegistration: c.AllowNewUserRegistration,
			AdminEmail:               c.AdminEmail,
			RestrictToBoundOnly:      c.RestrictToBoundOnly,
			TenantID:                 c.TenantID,
			TeamID:                   c.TeamID,
			KeyID:                    c.KeyID,
			HasClientSecret:          c.ClientSecret != "",
			SecretPreview:            c.SecretPreview,
			HasPrivateKey:            c.PrivateKey != "",
			BoundCount:               counts[p],
			CallbackURI:              s.BuildCallbackURI(r, p),
		})
	}
	return out
}

// PublicProviderStatus returns lightweight status for the unauthenticated login screen.
func (s *Service) PublicProviderStatus() []PublicProviderSummary {
	bindings := s.store.ListBoundOAuthAccounts()
	counts := make(map[string]int)
	for _, b := range bindings {
		counts[b.Provider]++
	}
	out := make([]PublicProviderSummary, 0, len(validProviders))
	for _, p := range validProviders {
		c := s.resolveCreds(p)
		out = append(out, PublicProviderSummary{
			Provider:   p,
			Configured: c.Configured,
			Enabled:    c.Enabled,
			BoundCount: counts[p],
		})
	}
	return out
}

// WimotekStatus returns public status for Wimotek OIDC.
func (s *Service) WimotekStatus() WimotekPublicStatus {
	c := s.resolveCreds("wimotek")
	return WimotekPublicStatus{
		Enabled:                  c.Enabled,
		Configured:               c.Configured,
		DirectLogin:              c.DirectLogin,
		AllowNewUserRegistration: c.AllowNewUserRegistration,
		IssuerURL:                c.IssuerURL,
		ClientID:                 c.ClientID,
		LoginPath:                "/api/auth/oauth/wimotek/url",
		LogoutPath:               "/api/auth/logout",
	}
}

// VerifyProviderConfig validates provider credentials and (for wimotek) OIDC discovery reachability.
func (s *Service) VerifyProviderConfig(ctx context.Context, provider string) (string, error) {
	c := s.resolveCreds(provider)
	if !c.Configured {
		return "", fmt.Errorf("%s OAuth 凭据未配置完整", strings.ToUpper(provider))
	}
	switch provider {
	case "wimotek":
		doc, err := s.fetchOIDCDiscovery(ctx, c.IssuerURL)
		if err != nil {
			return "", fmt.Errorf("OIDC Discovery 探测失败: %w", err)
		}
		return fmt.Sprintf("OIDC Discovery 校验成功 (issuer=%s)", doc.Issuer), nil
	case "apple":
		if _, err := s.buildAppleClientSecret(c); err != nil {
			return "", fmt.Errorf("Apple .p8 私钥或配置无效: %w", err)
		}
		return fmt.Sprintf("Apple ES256 Client Secret 签名验证成功 (Team=%s, Key=%s)", c.TeamID, c.KeyID), nil
	default:
		return fmt.Sprintf("%s 客户端配置已校验就绪", strings.ToUpper(provider)), nil
	}
}

// SanitizeReturnTo rejects external/protocol-relative redirect targets.
func SanitizeReturnTo(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" || !strings.HasPrefix(t, "/") || strings.HasPrefix(t, "//") || strings.ContainsAny(t, "\r\n\\") {
		return "/"
	}
	return t
}

// CreateAuthorizationURL generates an authorization URL, sets the encrypted browser-bound tx cookie, and returns the URL.
func (s *Service) CreateAuthorizationURL(
	ctx context.Context,
	r *http.Request,
	w http.ResponseWriter,
	provider, mode, flow, returnTo, actor, prompt, maxAge string,
) (authURL, callbackURI string, err error) {
	c := s.resolveCreds(provider)
	if !c.Configured {
		return "", "", fmt.Errorf("%s OAuth 尚未配置完成", strings.ToUpper(provider))
	}
	if mode != "bind" && !c.Enabled {
		return "", "", fmt.Errorf("%s OAuth 登录未启用", strings.ToUpper(provider))
	}

	callbackURI = s.BuildCallbackURI(r, provider)
	state := appcrypto.GenerateToken(24)
	nonce := appcrypto.GenerateToken(18)
	codeVerifier := appcrypto.GenerateToken(32)
	s256 := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(s256[:])

	tx := oauthTx{
		Provider:     provider,
		State:        state,
		Nonce:        nonce,
		CodeVerifier: codeVerifier,
		Mode:         mode,
		Flow:         flow,
		ReturnTo:     SanitizeReturnTo(returnTo),
		Actor:        actor,
		CallbackURI:  callbackURI,
		ExpiresAt:    time.Now().Add(10 * time.Minute).UnixMilli(),
	}

	q := url.Values{}
	var baseAuthURL string

	switch provider {
	case "wimotek":
		doc, dErr := s.fetchOIDCDiscovery(ctx, c.IssuerURL)
		if dErr != nil {
			return "", callbackURI, fmt.Errorf("Wimotek OIDC discovery 失败: %w", dErr)
		}
		baseAuthURL = doc.AuthorizationEndpoint
		q.Set("response_type", "code")
		q.Set("client_id", c.ClientID)
		q.Set("redirect_uri", callbackURI)
		q.Set("scope", "openid profile email")
		q.Set("state", state)
		q.Set("nonce", nonce)
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
		if prompt != "" {
			q.Set("prompt", prompt)
		}
		if maxAge != "" {
			q.Set("max_age", maxAge)
		}
	case "microsoft":
		tenant := c.TenantID
		if tenant == "" {
			tenant = "common"
		}
		baseAuthURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/authorize", url.PathEscape(tenant))
		q.Set("client_id", c.ClientID)
		q.Set("response_type", "code")
		q.Set("redirect_uri", callbackURI)
		q.Set("response_mode", "query")
		q.Set("scope", "openid profile email User.Read")
		q.Set("state", state)
		q.Set("nonce", nonce)
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	case "github":
		baseAuthURL = "https://github.com/login/oauth/authorize"
		q.Set("client_id", c.ClientID)
		q.Set("redirect_uri", callbackURI)
		q.Set("scope", "read:user user:email")
		q.Set("state", state)
	case "google":
		baseAuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
		q.Set("client_id", c.ClientID)
		q.Set("redirect_uri", callbackURI)
		q.Set("response_type", "code")
		q.Set("scope", "openid email profile")
		q.Set("state", state)
		q.Set("nonce", nonce)
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
		q.Set("access_type", "online")
		q.Set("prompt", "select_account")
	case "apple":
		baseAuthURL = "https://appleid.apple.com/auth/authorize"
		q.Set("client_id", c.ClientID)
		q.Set("redirect_uri", callbackURI)
		q.Set("response_type", "code")
		q.Set("response_mode", "form_post")
		q.Set("scope", "name email")
		q.Set("state", state)
		q.Set("nonce", nonce)
	default:
		return "", callbackURI, errors.New("unsupported OAuth provider")
	}

	// Persist tx in both encrypted cookie and short-lived server memory map
	txBytes, _ := json.Marshal(tx)
	encTx, err := s.crypto.Encrypt(string(txBytes))
	if err != nil {
		return "", callbackURI, err
	}
	setOAuthCookie(r, w, TxCookieName, encTx, 600)

	s.mu.Lock()
	s.pruneExpiredLocked()
	s.txMem[state] = tx
	s.mu.Unlock()

	sep := "?"
	if strings.Contains(baseAuthURL, "?") {
		sep = "&"
	}
	return baseAuthURL + sep + q.Encode(), callbackURI, nil
}

// CallbackResult encapsulates a completed OAuth callback exchange.
type CallbackResult struct {
	OK       bool
	Error    string
	Provider string
	Mode     string
	Flow     string
	ReturnTo string
	Actor    string
	Identity Identity
}

// CompleteCallback verifies state/cookie, exchanges the authorization code, and verifies identity claims.
func (s *Service) CompleteCallback(ctx context.Context, r *http.Request, w http.ResponseWriter, provider, code, state, appleUserJSON string) CallbackResult {
	var txCookieVal string
	if c, err := r.Cookie(TxCookieName); err == nil {
		txCookieVal = c.Value
	}
	clearOAuthCookie(r, w, TxCookieName)

	var tx oauthTx
	var txFound bool
	if txCookieVal != "" {
		if dec, err := s.crypto.Decrypt(txCookieVal); err == nil {
			if json.Unmarshal([]byte(dec), &tx) == nil && tx.State != "" {
				txFound = true
			}
		}
	}

	s.mu.Lock()
	memTx, memOk := s.txMem[state]
	delete(s.txMem, state)
	s.mu.Unlock()

	if !txFound && memOk {
		// Allow fallback only for Apple form_post cross-site POST when browser strips cookie,
		// otherwise require cookie match for strict browser-bound CSRF protection.
		if provider == "apple" {
			tx = memTx
			txFound = true
		}
	}

	flow := "popup"
	if txFound && tx.Flow != "" {
		flow = tx.Flow
	} else if provider == "wimotek" {
		flow = "redirect"
	}

	if !txFound {
		return CallbackResult{OK: false, Flow: flow, Provider: provider, Error: "登录会话已过期或浏览器未携带状态 Cookie，请重试"}
	}
	if time.Now().UnixMilli() > tx.ExpiresAt {
		return CallbackResult{OK: false, Flow: flow, Provider: provider, Error: "OAuth 授权请求已超时，请重新发起登录"}
	}
	if tx.Provider != provider || !appcrypto.SafeEqual(tx.State, state) {
		return CallbackResult{OK: false, Flow: flow, Provider: provider, Error: "OAuth state 校验失败（CSRF 保护已拦截）"}
	}

	creds := s.resolveCreds(provider)
	if !creds.Configured {
		return CallbackResult{OK: false, Flow: flow, Provider: provider, Error: "OAuth 提供商凭据未配置"}
	}

	var id Identity
	var exErr error
	switch provider {
	case "wimotek":
		id, exErr = s.exchangeWimotek(ctx, creds, tx, code)
	case "microsoft":
		id, exErr = s.exchangeMicrosoft(ctx, creds, tx, code)
	case "github":
		id, exErr = s.exchangeGitHub(ctx, creds, tx, code)
	case "google":
		id, exErr = s.exchangeGoogle(ctx, creds, tx, code)
	case "apple":
		id, exErr = s.exchangeApple(ctx, creds, tx, code, appleUserJSON)
	default:
		exErr = errors.New("unsupported provider")
	}

	if exErr != nil {
		return CallbackResult{OK: false, Flow: flow, Provider: provider, Mode: tx.Mode, Error: exErr.Error()}
	}
	if strings.TrimSpace(id.Subject) == "" {
		return CallbackResult{OK: false, Flow: flow, Provider: provider, Mode: tx.Mode, Error: "OAuth 提供商未返回有效的用户唯一标识 (sub)"}
	}
	id.Provider = provider
	return CallbackResult{
		OK:       true,
		Provider: provider,
		Mode:     tx.Mode,
		Flow:     flow,
		ReturnTo: SanitizeReturnTo(tx.ReturnTo),
		Actor:    tx.Actor,
		Identity: id,
	}
}

// CreatePendingBind creates a 10-minute one-time pending bind token and browser-bound cookie.
func (s *Service) CreatePendingBind(r *http.Request, w http.ResponseWriter, id Identity, returnTo string) PendingBind {
	tok := appcrypto.GenerateToken(24)
	pb := PendingBind{
		Token:                    tok,
		Provider:                 id.Provider,
		Subject:                  id.Subject,
		Email:                    id.Email,
		EmailVerified:            id.EmailVerified,
		DisplayName:              id.DisplayName,
		PreferredUsername:        id.PreferredUsername,
		AvatarURL:                id.AvatarURL,
		ReturnTo:                 SanitizeReturnTo(returnTo),
		AllowNewUserRegistration: s.AllowNewUserRegistration(id.Provider),
		ExpiresAt:                time.Now().Add(10 * time.Minute).UnixMilli(),
	}
	s.mu.Lock()
	s.pruneExpiredLocked()
	s.pendingBinds[tok] = pb
	s.mu.Unlock()

	if enc, err := s.crypto.Encrypt(tok); err == nil {
		setOAuthCookie(r, w, PendingBindCookieName, enc, 600)
	}
	return pb
}

// GetPendingBind resolves a valid non-expired pending bind using token parameter and/or cookie.
func (s *Service) GetPendingBind(r *http.Request, rawToken string) (PendingBind, bool) {
	tok := strings.TrimSpace(rawToken)
	if c, err := r.Cookie(PendingBindCookieName); err == nil && c.Value != "" {
		if dec, dErr := s.crypto.Decrypt(c.Value); dErr == nil && dec != "" {
			if tok == "" {
				tok = dec
			} else if !appcrypto.SafeEqual(tok, dec) {
				return PendingBind{}, false
			}
		}
	}
	if tok == "" {
		return PendingBind{}, false
	}
	s.mu.RLock()
	pb, ok := s.pendingBinds[tok]
	s.mu.RUnlock()
	if !ok || time.Now().UnixMilli() > pb.ExpiresAt {
		return PendingBind{}, false
	}
	return pb, true
}

// ConsumePendingBind invalidates a pending bind token and clears its cookie.
func (s *Service) ConsumePendingBind(r *http.Request, w http.ResponseWriter, rawToken string) {
	clearOAuthCookie(r, w, PendingBindCookieName)
	s.mu.Lock()
	if rawToken != "" {
		delete(s.pendingBinds, rawToken)
	}
	if c, err := r.Cookie(PendingBindCookieName); err == nil && c.Value != "" {
		if dec, dErr := s.crypto.Decrypt(c.Value); dErr == nil {
			delete(s.pendingBinds, dec)
		}
	}
	s.mu.Unlock()
}

func (s *Service) pruneExpiredLocked() {
	now := time.Now().UnixMilli()
	for k, v := range s.txMem {
		if now > v.ExpiresAt {
			delete(s.txMem, k)
		}
	}
	for k, v := range s.pendingBinds {
		if now > v.ExpiresAt {
			delete(s.pendingBinds, k)
		}
	}
}

// ---- Provider Exchanges ----

func (s *Service) exchangeWimotek(ctx context.Context, c resolvedCreds, tx oauthTx, code string) (Identity, error) {
	doc, err := s.fetchOIDCDiscovery(ctx, c.IssuerURL)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {tx.CallbackURI},
		"client_id":     {c.ClientID},
		"code_verifier": {tx.CodeVerifier},
	}
	if c.ClientSecret != "" {
		form.Set("client_secret", c.ClientSecret)
	}
	tokResp, err := s.postFormJSON(ctx, doc.TokenEndpoint, form, nil)
	if err != nil {
		return Identity{}, fmt.Errorf("token exchange failed: %w", err)
	}
	idToken, _ := tokResp["id_token"].(string)
	accessToken, _ := tokResp["access_token"].(string)

	var claims map[string]any
	if idToken != "" && doc.JwksURI != "" {
		claims, err = s.verifyRS256IDToken(ctx, idToken, doc.JwksURI, doc.Issuer, c.ClientID, tx.Nonce)
		if err != nil {
			return Identity{}, fmt.Errorf("ID Token 验签失败: %w", err)
		}
	}

	if (claims == nil || claims["sub"] == nil) && doc.UserinfoEndpoint != "" && accessToken != "" {
		ui, uErr := s.getJSONWithBearer(ctx, doc.UserinfoEndpoint, accessToken)
		if uErr == nil {
			claims = ui
		}
	}
	if claims == nil {
		return Identity{}, errors.New("无法解析 OIDC 用户声明")
	}

	return Identity{
		Provider:          "wimotek",
		Subject:           strClaim(claims, "sub"),
		Email:             strings.ToLower(strClaim(claims, "email")),
		EmailVerified:     boolClaim(claims, "email_verified"),
		DisplayName:       firstNonEmpty(strClaim(claims, "name"), strClaim(claims, "preferred_username"), strClaim(claims, "email")),
		PreferredUsername: strClaim(claims, "preferred_username"),
		AvatarURL:         strClaim(claims, "picture"),
	}, nil
}

func (s *Service) exchangeMicrosoft(ctx context.Context, c resolvedCreds, tx oauthTx, code string) (Identity, error) {
	tenant := c.TenantID
	if tenant == "" {
		tenant = "common"
	}
	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(tenant))
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.ClientID},
		"client_secret": {c.ClientSecret},
		"code":          {code},
		"redirect_uri":  {tx.CallbackURI},
		"code_verifier": {tx.CodeVerifier},
		"scope":         {"openid profile email User.Read"},
	}
	tokResp, err := s.postFormJSON(ctx, tokenURL, form, nil)
	if err != nil {
		return Identity{}, fmt.Errorf("Microsoft token exchange failed: %w", err)
	}
	accessToken, _ := tokResp["access_token"].(string)
	if accessToken == "" {
		return Identity{}, errors.New("Microsoft did not return access_token")
	}
	me, err := s.getJSONWithBearer(ctx, "https://graph.microsoft.com/v1.0/me", accessToken)
	if err != nil {
		return Identity{}, fmt.Errorf("Microsoft Graph /me failed: %w", err)
	}
	email := strings.ToLower(firstNonEmpty(strClaim(me, "mail"), strClaim(me, "userPrincipalName")))
	return Identity{
		Provider:          "microsoft",
		Subject:           strClaim(me, "id"),
		Email:             email,
		EmailVerified:     email != "",
		DisplayName:       firstNonEmpty(strClaim(me, "displayName"), email),
		PreferredUsername: strings.Split(email, "@")[0],
	}, nil
}

func (s *Service) exchangeGitHub(ctx context.Context, c resolvedCreds, tx oauthTx, code string) (Identity, error) {
	form := url.Values{
		"client_id":     {c.ClientID},
		"client_secret": {c.ClientSecret},
		"code":          {code},
		"redirect_uri":  {tx.CallbackURI},
	}
	tokResp, err := s.postFormJSON(ctx, "https://github.com/login/oauth/access_token", form, map[string]string{"Accept": "application/json"})
	if err != nil {
		return Identity{}, fmt.Errorf("GitHub token exchange failed: %w", err)
	}
	accessToken, _ := tokResp["access_token"].(string)
	if accessToken == "" {
		return Identity{}, errors.New("GitHub did not return access_token")
	}
	user, err := s.getJSONWithBearer(ctx, "https://api.github.com/user", accessToken)
	if err != nil {
		return Identity{}, fmt.Errorf("GitHub /user failed: %w", err)
	}
	sub := ""
	switch v := user["id"].(type) {
	case float64:
		sub = strconv.FormatInt(int64(v), 10)
	case string:
		sub = v
	}
	email := strings.ToLower(strClaim(user, "email"))
	verified := false
	if email == "" {
		if req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user/emails", nil); rErr == nil {
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("User-Agent", "NetPulse-Go-OAuth/1.0")
			if resp, gErr := s.httpClient.Do(req); gErr == nil {
				defer resp.Body.Close()
				var emails []struct {
					Email    string `json:"email"`
					Primary  bool   `json:"primary"`
					Verified bool   `json:"verified"`
				}
				if json.NewDecoder(resp.Body).Decode(&emails) == nil {
					for _, em := range emails {
						if em.Primary && em.Verified {
							email = strings.ToLower(em.Email)
							verified = true
							break
						}
					}
					if email == "" {
						for _, em := range emails {
							if em.Verified {
								email = strings.ToLower(em.Email)
								verified = true
								break
							}
						}
					}
				}
			}
		}
	}
	login := strClaim(user, "login")
	return Identity{
		Provider:          "github",
		Subject:           sub,
		Email:             email,
		EmailVerified:     verified,
		DisplayName:       firstNonEmpty(strClaim(user, "name"), login),
		PreferredUsername: login,
		AvatarURL:         strClaim(user, "avatar_url"),
	}, nil
}

func (s *Service) exchangeGoogle(ctx context.Context, c resolvedCreds, tx oauthTx, code string) (Identity, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.ClientID},
		"client_secret": {c.ClientSecret},
		"code":          {code},
		"redirect_uri":  {tx.CallbackURI},
		"code_verifier": {tx.CodeVerifier},
	}
	tokResp, err := s.postFormJSON(ctx, "https://oauth2.googleapis.com/token", form, nil)
	if err != nil {
		return Identity{}, fmt.Errorf("Google token exchange failed: %w", err)
	}
	accessToken, _ := tokResp["access_token"].(string)
	if accessToken == "" {
		return Identity{}, errors.New("Google did not return access_token")
	}
	ui, err := s.getJSONWithBearer(ctx, "https://openidconnect.googleapis.com/v1/userinfo", accessToken)
	if err != nil {
		return Identity{}, fmt.Errorf("Google userinfo failed: %w", err)
	}
	email := strings.ToLower(strClaim(ui, "email"))
	return Identity{
		Provider:          "google",
		Subject:           strClaim(ui, "sub"),
		Email:             email,
		EmailVerified:     boolClaim(ui, "email_verified"),
		DisplayName:       firstNonEmpty(strClaim(ui, "name"), email),
		PreferredUsername: strings.Split(email, "@")[0],
		AvatarURL:         strClaim(ui, "picture"),
	}, nil
}

func (s *Service) exchangeApple(ctx context.Context, c resolvedCreds, tx oauthTx, code, appleUserJSON string) (Identity, error) {
	clientSecret, err := s.buildAppleClientSecret(c)
	if err != nil {
		return Identity{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.ClientID},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {tx.CallbackURI},
	}
	tokResp, err := s.postFormJSON(ctx, "https://appleid.apple.com/auth/token", form, nil)
	if err != nil {
		return Identity{}, fmt.Errorf("Apple token exchange failed: %w", err)
	}
	idToken, _ := tokResp["id_token"].(string)
	if idToken == "" {
		return Identity{}, errors.New("Apple did not return id_token")
	}
	claims, err := s.verifyRS256IDToken(ctx, idToken, "https://appleid.apple.com/auth/keys", "https://appleid.apple.com", c.ClientID, tx.Nonce)
	if err != nil {
		return Identity{}, fmt.Errorf("Apple ID Token verification failed: %w", err)
	}

	displayName := ""
	if appleUserJSON != "" {
		var u struct {
			Name struct {
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
			} `json:"name"`
		}
		if json.Unmarshal([]byte(appleUserJSON), &u) == nil {
			displayName = strings.TrimSpace(u.Name.FirstName + " " + u.Name.LastName)
		}
	}
	email := strings.ToLower(strClaim(claims, "email"))
	if displayName == "" {
		displayName = email
	}
	return Identity{
		Provider:          "apple",
		Subject:           strClaim(claims, "sub"),
		Email:             email,
		EmailVerified:     boolClaim(claims, "email_verified") || strClaim(claims, "email_verified") == "true",
		DisplayName:       displayName,
		PreferredUsername: strings.Split(email, "@")[0],
	}, nil
}

// buildAppleClientSecret creates a short-lived ES256 JWT signed with Apple's .p8 private key.
func (s *Service) buildAppleClientSecret(c resolvedCreds) (string, error) {
	if c.TeamID == "" || c.KeyID == "" || c.ClientID == "" || c.PrivateKey == "" {
		return "", errors.New("Apple OAuth requires clientId, teamId, keyId, and .p8 privateKey")
	}
	pemText := strings.ReplaceAll(c.PrivateKey, `\n`, "\n")
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return "", errors.New("invalid Apple .p8 PEM private key")
	}
	var ecKey *ecdsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if e, ok := k.(*ecdsa.PrivateKey); ok {
			ecKey = e
		}
	} else if e, err2 := x509.ParseECPrivateKey(block.Bytes); err2 == nil {
		ecKey = e
	}
	if ecKey == nil {
		return "", errors.New("Apple .p8 key is not a valid ECDSA P-256 private key")
	}

	now := time.Now().Unix()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.KeyID})
	pldJSON, _ := json.Marshal(map[string]any{
		"iss": c.TeamID,
		"iat": now,
		"exp": now + 300,
		"aud": "https://appleid.apple.com",
		"sub": c.ClientID,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(pldJSON)
	hash := sha256.Sum256([]byte(signingInput))
	rVal, sVal, err := ecdsa.Sign(rand.Reader, ecKey, hash[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	rBytes := rVal.Bytes()
	sBytes := sVal.Bytes()
	copy(sig[32-len(rBytes):32], rBytes)
	copy(sig[64-len(sBytes):64], sBytes)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ---- OIDC Discovery & RS256 JWKS Verification ----

func (s *Service) fetchOIDCDiscovery(ctx context.Context, issuerURL string) (oidcDiscoveryDoc, error) {
	base := strings.TrimRight(strings.TrimSpace(issuerURL), "/")
	if err := appcrypto.ValidateSafeExternalURL(base); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("invalid OIDC issuer URL: %w", err)
	}
	s.mu.RLock()
	if cached, ok := s.discoveryCache[base]; ok && time.Since(cached.fetchedAt) < 10*time.Minute {
		s.mu.RUnlock()
		return cached.doc, nil
	}
	s.mu.RUnlock()

	wellKnown := base + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return oidcDiscoveryDoc{}, fmt.Errorf("OIDC discovery HTTP %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, err
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return oidcDiscoveryDoc{}, errors.New("OIDC discovery missing authorization_endpoint or token_endpoint")
	}

	s.mu.Lock()
	s.discoveryCache[base] = discoveryCacheEntry{doc: doc, fetchedAt: time.Now()}
	s.mu.Unlock()
	return doc, nil
}

func (s *Service) fetchJWKS(ctx context.Context, jwksURI string, forceRefresh bool) (map[string]*rsa.PublicKey, error) {
	if err := appcrypto.ValidateSafeExternalURL(jwksURI); err != nil {
		return nil, fmt.Errorf("invalid JWKS URI: %w", err)
	}
	if !forceRefresh {
		s.mu.RLock()
		if cached, ok := s.jwksCache[jwksURI]; ok && time.Since(cached.fetchedAt) < 15*time.Minute {
			s.mu.RUnlock()
			return cached.keys, nil
		}
		s.mu.RUnlock()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("JWKS fetch HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey, len(payload.Keys))
	for _, k := range payload.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		nBytes, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eBytes, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		eInt := 0
		for _, b := range eBytes {
			eInt = (eInt << 8) | int(b)
		}
		if eInt <= 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: eInt}
	}
	s.mu.Lock()
	s.jwksCache[jwksURI] = jwksCacheEntry{keys: keys, fetchedAt: time.Now()}
	s.mu.Unlock()
	return keys, nil
}

func (s *Service) verifyRS256IDToken(ctx context.Context, token, jwksURI, expectedIss, expectedAud, expectedNonce string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	pldBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported ID Token alg: %s", hdr.Alg)
	}

	keys, err := s.fetchJWKS(ctx, jwksURI, false)
	if err != nil {
		return nil, err
	}
	pub, ok := keys[hdr.Kid]
	if !ok {
		keys, err = s.fetchJWKS(ctx, jwksURI, true)
		if err != nil {
			return nil, err
		}
		pub, ok = keys[hdr.Kid]
	}
	if !ok && len(keys) == 1 {
		for _, only := range keys {
			pub = only
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("JWKS key not found for kid=%q", hdr.Kid)
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, errors.New("RSA signature invalid")
	}

	var claims map[string]any
	if err := json.Unmarshal(pldBytes, &claims); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if exp, ok := claims["exp"].(float64); ok && int64(exp) < now-60 {
		return nil, errors.New("ID Token expired")
	}
	if expectedIss != "" {
		iss := strings.TrimRight(strClaim(claims, "iss"), "/")
		if iss != strings.TrimRight(expectedIss, "/") {
			return nil, fmt.Errorf("issuer mismatch: got %q", iss)
		}
	}
	if expectedAud != "" && !matchesAud(claims["aud"], expectedAud) {
		return nil, errors.New("audience mismatch")
	}
	if expectedNonce != "" {
		if n := strClaim(claims, "nonce"); n != "" && !appcrypto.SafeEqual(n, expectedNonce) {
			return nil, errors.New("nonce mismatch")
		}
	}
	return claims, nil
}

func matchesAud(raw any, expected string) bool {
	switch v := raw.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

// ---- HTTP & Cookie Helpers ----

func (s *Service) postFormJSON(ctx context.Context, endpoint string, form url.Values, extraHeaders map[string]string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "NetPulse-Go-OAuth/1.0")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("HTTP %d non-JSON response", resp.StatusCode)
	}
	if resp.StatusCode >= 400 || out["error"] != nil {
		errDesc := firstNonEmpty(strClaim(out, "error_description"), strClaim(out, "error"), fmt.Sprintf("HTTP %d", resp.StatusCode))
		return nil, errors.New(errDesc)
	}
	return out, nil
}

func (s *Service) getJSONWithBearer(ctx context.Context, endpoint, bearer string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "NetPulse-Go-OAuth/1.0")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func setOAuthCookie(r *http.Request, w http.ResponseWriter, name, value string, maxAge int) {
	parts := []string{
		name + "=" + url.QueryEscape(value),
		"Path=/",
		"HttpOnly",
		"Max-Age=" + strconv.Itoa(maxAge),
	}
	if isRequestHTTPS(r) {
		// Unpartitioned SameSite=None; Secure so top-level OAuth redirect callbacks carry the cookie
		parts = append(parts, "Secure", "SameSite=None")
	} else {
		parts = append(parts, "SameSite=Lax")
	}
	w.Header().Add("Set-Cookie", strings.Join(parts, "; "))
}

func clearOAuthCookie(r *http.Request, w http.ResponseWriter, name string) {
	setOAuthCookie(r, w, name, "", 0)
}

func isRequestHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	return proto == "https"
}

// RenderPopupResultHTML returns minimal HTML that sends the OAuth outcome back to the opener window and closes.
func RenderPopupResultHTML(payload map[string]any) string {
	payload["type"] = "NETPLUS_OAUTH_RESULT"
	rawJSON, _ := json.Marshal(payload)
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)
	safeJSON = strings.ReplaceAll(safeJSON, "\u2028", `\u2028`)
	safeJSON = strings.ReplaceAll(safeJSON, "\u2029", `\u2029`)
	return `<!doctype html><html><head><meta charset="utf-8"><title>OAuth Callback</title></head><body style="font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#0f172a;color:#e2e8f0;margin:0"><p>正在完成身份验证...</p><script>(function(){var p=` + safeJSON + `;try{if(window.opener&&!window.opener.closed){window.opener.postMessage(p,window.location.origin);window.close();return;}}catch(e){}window.location.replace(p.returnTo||'/');})();</script></body></html>`
}

func strClaim(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func boolClaim(m map[string]any, key string) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
