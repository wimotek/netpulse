package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wimotek/netpulse/internal/api"
	"github.com/wimotek/netpulse/internal/auth"
	"github.com/wimotek/netpulse/internal/bootstrap"
	"github.com/wimotek/netpulse/internal/cloud"
	"github.com/wimotek/netpulse/internal/config"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/server"
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
	"github.com/wimotek/netpulse/internal/tlsmanager"
)

var version = "dev"

func resolvePanelPort(cfg *config.Config, st *store.Store) int {
	if st != nil {
		if p := st.Security().PanelPort; p >= 1 && p <= 65535 {
			return p
		}
	}
	if cfg.HTTPPort >= 1 && cfg.HTTPPort <= 65535 {
		return cfg.HTTPPort
	}
	return 3000
}

func runHealthcheck() int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck config error: %v\n", err)
		return 1
	}
	port := cfg.HTTPPort
	if cm := crypto.NewManager(cfg.DataDir, cfg.AppEncryptionKey); cm != nil {
		dbCfg := store.DBConfig{
			Driver:               cfg.DBDriver,
			DSN:                  cfg.DBDSN,
			BackupDir:            cfg.DBBackupDir,
			BackupEnabled:        cfg.DBBackupEnabled,
			BackupIntervalHours:  cfg.DBBackupIntervalHours,
			BackupRetentionCount: cfg.DBBackupRetentionCount,
			BackupRetentionDays:  cfg.DBBackupRetentionDays,
		}
		if st, sErr := store.OpenWithConfig(cfg.DataDir, cfg.AdminUsername, cfg.AdminPassword, cfg.AuditMaxSizeBytes, cm, dbCfg); sErr == nil {
			port = resolvePanelPort(cfg, st)
			_ = st.Close()
		}
	}
	if port <= 0 {
		port = 3000
	}
	client := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	for _, targetURL := range []string{
		fmt.Sprintf("http://127.0.0.1:%d/api/health", port),
		fmt.Sprintf("https://127.0.0.1:%d/api/health", port),
	} {
		resp, err := client.Get(targetURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return 0
			}
		}
	}
	fmt.Fprintf(os.Stderr, "healthcheck failed on port %d\n", port)
	return 1
}

func handleFastCLI(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "version", "-v", "--version":
		fmt.Printf("netpulse %s\n", version)
		return true
	case "healthcheck":
		os.Exit(runHealthcheck())
		return true
	case "help", "-h", "--help":
		fmt.Println("NetPulse Go Single-Binary Control Console")
		fmt.Println("")
		fmt.Println("Usage:")
		fmt.Println("  netpulse                         Start single-port HTTP/HTTPS panel server")
		fmt.Println("  netpulse version                 Print binary version")
		fmt.Println("  netpulse healthcheck             Probe local /api/health endpoint (exit 0/1)")
		fmt.Println("  netpulse user-info               Display admin username, port, HTTPS, and security entrance")
		fmt.Println("  netpulse set-port <1-65535>      Change panel listening port (emergency / CLI override)")
		fmt.Println("  netpulse disable-https           Disable panel HTTPS on shared port (emergency recovery)")
		fmt.Println("  netpulse reset-entrance          Disable panel security entrance")
		fmt.Println("  netpulse set-entrance <path>     Set custom security entrance (4-64 chars)")
		fmt.Println("  netpulse reset-password [pass]   Reset admin password (random if omitted) & revoke sessions")
		fmt.Println("  netpulse set-user <username>     Update admin username")
		return true
	}
	return false
}

func handleCLI(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	switch cmd {
	case "user-info", "reset-entrance", "set-entrance", "reset-password", "set-user", "disable-https", "set-port":
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
			os.Exit(1)
		}
		cm := crypto.NewManager(cfg.DataDir, cfg.AppEncryptionKey)
		dbCfg := store.DBConfig{
			Driver:               cfg.DBDriver,
			DSN:                  cfg.DBDSN,
			BackupDir:            cfg.DBBackupDir,
			BackupEnabled:        cfg.DBBackupEnabled,
			BackupIntervalHours:  cfg.DBBackupIntervalHours,
			BackupRetentionCount: cfg.DBBackupRetentionCount,
			BackupRetentionDays:  cfg.DBBackupRetentionDays,
		}
		st, err := store.OpenWithConfig(cfg.DataDir, cfg.AdminUsername, cfg.AdminPassword, cfg.AuditMaxSizeBytes, cm, dbCfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening store (%s): %v\n", cfg.DataDir, err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		switch cmd {
		case "user-info":
			sec := st.Security()
			entrance := strings.TrimSpace(sec.SecurityEntrance)
			activePort := resolvePanelPort(cfg, st)
			scheme := "http"
			if sec.PanelHTTPSEnabled {
				scheme = "https"
			}
			fmt.Println("========================================")
			fmt.Printf("NetPulse Version : %s\n", version)
			fmt.Printf("Data Directory   : %s\n", cfg.DataDir)
			fmt.Printf("Admin Username   : %s\n", st.AdminUsername())
			fmt.Printf("Panel Port       : %d (%s single-port)\n", activePort, scheme)
			if sec.PanelHTTPSEnabled {
				fmt.Printf("Panel HTTPS      : enabled (auto-redirect=%v)\n", sec.EffectivePanelHTTPSRedirect())
			} else {
				fmt.Println("Panel HTTPS      : disabled (HTTP only)")
			}
			if entrance != "" {
				fmt.Printf("Security Entrance: /%s\n", entrance)
			} else {
				fmt.Println("Security Entrance: disabled (root /)")
			}
			fmt.Println("========================================")
		case "disable-https":
			sec := st.Security()
			if err := st.UpdatePanelNetwork(resolvePanelPort(cfg, st), false, sec.EffectivePanelHTTPSRedirect()); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to disable panel HTTPS: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("[NetPulse] Panel HTTPS disabled. Restart netpulse service to apply immediately if running.")
		case "set-port":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "Usage: netpulse set-port <1-65535>")
				os.Exit(1)
			}
			newPort, pErr := strconv.Atoi(strings.TrimSpace(args[1]))
			if pErr != nil || newPort < 1 || newPort > 65535 {
				fmt.Fprintf(os.Stderr, "Invalid port %q: must be 1-65535\n", args[1])
				os.Exit(1)
			}
			sec := st.Security()
			if err := st.UpdatePanelNetwork(newPort, sec.PanelHTTPSEnabled, sec.EffectivePanelHTTPSRedirect()); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to save panel port: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[NetPulse] Panel port updated to %d. Restart netpulse service to apply if running.\n", newPort)
		case "reset-entrance":
			if _, err := st.SetSecurityEntrance(""); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to reset security entrance: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("[NetPulse] Security entrance disabled. Restart netpulse service to apply immediately if running.")
		case "set-entrance":
			val := ""
			if len(args) >= 2 {
				val = args[1]
			}
			clean, err := st.SetSecurityEntrance(val)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Invalid security entrance: %v\n", err)
				os.Exit(1)
			}
			if clean == "" {
				fmt.Println("[NetPulse] Security entrance cleared.")
			} else {
				fmt.Printf("[NetPulse] Security entrance set to: /%s\n", clean)
			}
		case "reset-password":
			newPass := ""
			if len(args) >= 2 && strings.TrimSpace(args[1]) != "" {
				newPass = args[1]
				if len(newPass) < 8 || len(newPass) > 128 {
					fmt.Fprintln(os.Stderr, "Password length must be between 8 and 128 characters.")
					os.Exit(1)
				}
			} else {
				newPass = crypto.GenerateToken(12)
			}
			if err := st.UpdateAdminPassword("", newPass); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to update password: %v\n", err)
				os.Exit(1)
			}
			_ = st.ClearAllSessions()
			fmt.Println("========================================")
			fmt.Printf("Admin Username : %s\n", st.AdminUsername())
			fmt.Printf("New Password   : %s\n", newPass)
			fmt.Println("All existing sessions have been revoked.")
			fmt.Println("========================================")
		case "set-user":
			if len(args) < 2 || len(strings.TrimSpace(args[1])) < 3 {
				fmt.Fprintln(os.Stderr, "Usage: netpulse set-user <username> (3-32 chars)")
				os.Exit(1)
			}
			nextUser := strings.TrimSpace(args[1])
			if err := st.UpdateAdminPassword(nextUser, ""); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to update username: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[NetPulse] Admin username updated to: %s\n", nextUser)
		}
		return true
	}
	return false
}

func main() {
	if handleFastCLI(os.Args[1:]) {
		return
	}

	// Pure-Go non-root privilege drop + host docker.sock GID mapping (replaces docker-entrypoint.sh)
	if err := bootstrap.EnsureNonRoot(); err != nil {
		fmt.Fprintf(os.Stderr, "[NetPulse] FATAL bootstrap error: %v\n", err)
		os.Exit(1)
	}

	if handleCLI(os.Args[1:]) {
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid runtime configuration", "error", err)
		os.Exit(1)
	}

	cryptoMgr := crypto.NewManager(cfg.DataDir, cfg.AppEncryptionKey)
	dbCfg := store.DBConfig{
		Driver:               cfg.DBDriver,
		DSN:                  cfg.DBDSN,
		BackupDir:            cfg.DBBackupDir,
		BackupEnabled:        cfg.DBBackupEnabled,
		BackupIntervalHours:  cfg.DBBackupIntervalHours,
		BackupRetentionCount: cfg.DBBackupRetentionCount,
		BackupRetentionDays:  cfg.DBBackupRetentionDays,
	}
	st, err := store.OpenWithConfig(cfg.DataDir, cfg.AdminUsername, cfg.AdminPassword, cfg.AuditMaxSizeBytes, cryptoMgr, dbCfg)
	if err != nil {
		logger.Error("failed to initialize data store", "dataDir", cfg.DataDir, "dbDriver", cfg.DBDriver, "error", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	// If SECURITY_ENTRANCE env var is explicitly set, apply it on boot (supports initial setup or recovery via SECURITY_ENTRANCE=off)
	if cfg.SecurityEntranceSet {
		if _, entErr := st.SetSecurityEntrance(cfg.SecurityEntrance); entErr != nil {
			logger.Warn("ignoring invalid SECURITY_ENTRANCE env var", "error", entErr)
		}
	}

	sec := st.Security()
	activePort := resolvePanelPort(cfg, st)
	panelHTTPSEnabled := sec.PanelHTTPSEnabled
	if cfg.PanelHTTPSSet {
		panelHTTPSEnabled = cfg.PanelHTTPS
	}
	panelHTTPSRedirect := sec.EffectivePanelHTTPSRedirect()

	tlsMgr := tlsmanager.New(
		activePort,
		cfg.DataDir,
		cfg.TLSCertDir,
		cfg.TLSStagedDir,
		cfg.TLSCertFile,
		cfg.TLSKeyFile,
		cfg.TLSAutoSelfSigned,
		cfg.TLSSelfSignedCN,
		cfg.TLSSelfSignedDays,
	)

	guard := auth.NewAntiBotGuard()
	termMgr := terminal.NewManager(st)
	panelMgr := panel.NewManager(st)
	apiServer := api.NewServer(cfg, cryptoMgr, st, tlsMgr, guard, termMgr, panelMgr, version)
	handler := apiServer.Handler()

	srvMgr := server.NewManager(cfg.Host, activePort, panelHTTPSEnabled, panelHTTPSRedirect, handler, tlsMgr, logger)
	apiServer.SetNetworkController(srvMgr)

	adminInit := st.ConsumeAdminInit()
	keyInfo := cryptoMgr.Info()
	activeEntrance := st.Security().SecurityEntrance
	dbStatus := st.DatabaseStatus()
	logger.Info(
		"NetPulse Go runtime initialized",
		"version", version,
		"uid", os.Getuid(),
		"gid", os.Getgid(),
		"dataDir", cfg.DataDir,
		"dbDriver", dbStatus.Driver,
		"dbJournalMode", dbStatus.JournalMode,
		"dbMigratedFromJson", dbStatus.MigratedFromJSON,
		"panelPort", activePort,
		"panelHttpsEnabled", panelHTTPSEnabled,
		"legacyExtraHttpsPort", cfg.HTTPSPort,
		"securityEntranceEnabled", activeEntrance != "",
		"keySource", keyInfo.Source,
		"adminUser", adminInit.Username,
		"adminMode", adminInit.Mode,
	)
	if activeEntrance != "" {
		fmt.Printf("[NetPulse][Security] Security Entrance enabled: /%s\n", activeEntrance)
	}
	if adminInit.GeneratedInitial != "" {
		fmt.Println("========================================================================")
		fmt.Println("[NetPulse][Auth] First-run initial administrator credentials generated:")
		fmt.Printf("  Username: %s\n", adminInit.Username)
		fmt.Printf("  Password: %s\n", adminInit.GeneratedInitial)
		if activeEntrance != "" {
			fmt.Printf("  Entrance: /%s\n", activeEntrance)
		}
		fmt.Println("  (Displayed ONCE. Please sign in and change password in Security Settings.)")
		fmt.Println("========================================================================")
	}

	if err := srvMgr.Start(); err != nil {
		logger.Error("failed to start panel single-port listener", "port", activePort, "error", err)
		os.Exit(1)
	}

	// Optional legacy extra HTTPS_PORT listener only when explicitly configured to a different port
	var extraHTTPS *http.Server
	if cfg.HTTPSPort > 0 && cfg.HTTPSPort != activePort {
		if certErr := tlsMgr.EnsureCertificate(); certErr != nil {
			logger.Warn("optional extra HTTPS_PORT listener skipped because certificate is unavailable", "port", cfg.HTTPSPort, "error", certErr)
		} else {
			addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.HTTPSPort)
			extraHTTPS = &http.Server{
				Addr:              addr,
				Handler:           handler,
				TLSConfig:         tlsMgr.TLSConfig(),
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       120 * time.Second,
			}
			go func() {
				logger.Info("optional legacy HTTPS listener started", "addr", "https://"+addr)
				if serveErr := extraHTTPS.ListenAndServeTLS("", ""); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					logger.Warn("optional legacy HTTPS listener exited", "addr", addr, "error", serveErr)
				}
			}()
		}
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	if err := apiServer.Redis().Reconnect(bgCtx); err != nil {
		logger.Warn("optional Redis backend unavailable; falling back to local store", "error", err)
	}

	sniperScheduler := cloud.NewSniperScheduler(st)
	go sniperScheduler.Start(bgCtx)
	go apiServer.Scheduler().Start(bgCtx)
	logger.Info("background schedulers started (OCI Sniper, Cron, Monitors, Backup Policies)")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	sig := <-sigCh
	logger.Info("shutdown signal received", "signal", sig.String())

	bgCancel()
	apiServer.Redis().Close()
	termMgr.CloseAll()
	panelMgr.CloseAll()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srvMgr.Shutdown(ctx)
	if extraHTTPS != nil {
		_ = extraHTTPS.Shutdown(ctx)
	}
	logger.Info("NetPulse Go exited cleanly")
}
