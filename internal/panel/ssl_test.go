package panel

import (
	"context"
	"strings"
	"testing"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

func TestSslAutomaticDeploymentBindings(t *testing.T) {
	dir := t.TempDir()
	cm := crypto.NewManager(dir, "test-master-key-for-ssl-panel-32b")
	st, err := store.OpenWithConfig(dir, "admin", "Pass!12345", 128*1024, cm, store.DBConfig{Driver: store.DriverJSON})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	pm := NewManager(st)
	sm := NewSslManager(st, pm, nil)

	cert, err := sm.CreateSelfSignedCert(SelfSignedCertInput{
		Name:         "test-cert",
		Domains:      []string{"example.com"},
		KeyAlgorithm: "EC-256",
		Days:         90,
	})
	if err != nil {
		t.Fatalf("CreateSelfSignedCert: %v", err)
	}

	// Bind website automatically adds deployment record
	site := store.PanelWebsite{
		ID:            "site-1",
		NodeID:        "local",
		Name:          "Main Site",
		PrimaryDomain: "example.com",
		CertDir:       t.TempDir(),
		SslCertID:     cert.ID,
	}
	_ = sm.SyncWebsiteBinding(context.Background(), site)

	stored, ok := st.GetSslCertificate(cert.ID)
	if !ok || len(stored.Deployments) != 1 {
		t.Fatalf("expected 1 website deployment, got %+v", stored.Deployments)
	}

	// Bind panel HTTPS automatically adds panel deployment record
	sm.SyncPanelHTTPSBinding(cert.ID)
	stored, _ = st.GetSslCertificate(cert.ID)
	if len(stored.Deployments) != 2 {
		t.Fatalf("expected 2 deployments (website + panel), got %d", len(stored.Deployments))
	}

	// Clear panel HTTPS binding removes only panel deployment
	sm.SyncPanelHTTPSBinding("")
	stored, _ = st.GetSslCertificate(cert.ID)
	if len(stored.Deployments) != 1 {
		t.Fatalf("expected 1 deployment after clearing panel binding, got %d", len(stored.Deployments))
	}

	// Remove website deployments clears remaining binding
	sm.RemoveWebsiteDeployments(site.ID)
	stored, _ = st.GetSslCertificate(cert.ID)
	if len(stored.Deployments) != 0 {
		t.Fatalf("expected 0 deployments after removing website, got %d", len(stored.Deployments))
	}
}

func TestRemoteHTTP01ValidationRejected(t *testing.T) {
	dir := t.TempDir()
	cm := crypto.NewManager(dir, "test-master-key-for-ssl-remote-32b")
	st, err := store.OpenWithConfig(dir, "admin", "Pass!12345", 128*1024, cm, store.DBConfig{Driver: store.DriverJSON})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	sm := NewSslManager(st, NewManager(st), nil)
	cert := store.StoredSslCertificate{
		ID:            "cert-remote",
		PrimaryDomain: "remote.example.com",
		Domains:       []string{"remote.example.com"},
		Source:        "acme_http",
		WebrootNodeID: "ssh-node-42",
		WebrootPath:   "/var/www/html",
	}
	acc := store.StoredAcmeAccount{ID: "acc-1", Provider: "letsencrypt"}
	_, err = sm.runAcmeIssueOrRenew(context.Background(), cert, acc, false, false)
	if err == nil || !strings.Contains(err.Error(), "DNS-01") {
		t.Fatalf("expected remote HTTP-01 rejection recommending DNS-01, got: %v", err)
	}
	if list := st.ListSslCertificates(); len(list) != 0 {
		t.Fatalf("expected failed initial ACME issuance not to be persisted, got %d cert(s)", len(list))
	}
}

func TestAcmeKeyAlgorithmDefaultsToEC384(t *testing.T) {
	if got := normalizeKeyAlgorithm(""); got != "EC-384" {
		t.Fatalf("expected default algorithm EC-384, got %s", got)
	}
	if got := acmeKeyLengthFlag(""); got != "ec-384" {
		t.Fatalf("expected default acme keylength ec-384, got %s", got)
	}
	if got := acmeKeyLengthFlag("ec-256"); got != "ec-256" {
		t.Fatalf("expected explicit ec-256 preserved, got %s", got)
	}
	conf := buildDefaultAcmeChallengeConf(80)
	if !strings.Contains(conf, "listen 80 default_server;") || !strings.Contains(conf, "/.well-known/acme-challenge/") {
		t.Fatalf("unexpected default ACME challenge conf: %s", conf)
	}
}

