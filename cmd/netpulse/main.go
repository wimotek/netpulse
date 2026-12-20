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
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
	"github.com/wimotek/netpulse/internal/tlsmanager"
)

var version = "dev"

func runHealthcheck() int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck config error: %v\n", err)
		return 1
	}
	targetURL := ""
	if cfg.HTTPPort > 0 {
		targetURL = fmt.Sprintf("http://127.0.0.1:%d/api/health", cfg.HTTPPort)
	} else if cfg.HTTPSPort > 0 {
		targetURL = fmt.Sprintf("https://127.0.0.1:%d/api/health", cfg.HTTPSPort)
	} else {
		return 1
	}
	client := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get(targetURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return 0
	}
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
		fmt.Println("  netpulse                         Start HTTP/HTTPS panel server")
		fmt.Println("  netpulse version                 Print binary version")
		fmt.Println("  netpulse healthcheck             Probe local /api/health endpoint (exit 0/1)")
		fmt.Println("  netpulse user-info               Display admin username, ports, and security entrance")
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
	case "user-info", "reset-entrance", "set-entrance", "reset-password", "set-user":
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
			os.Exit(1)
		}
		cm := crypto.NewManager(cfg.DataDir, cfg.AppEncryptionKey)
		st, err := store.Open(cfg.DataDir, cfg.AdminUsername, cfg.AdminPassword, cfg.AuditMaxSizeBytes, cm)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening store (%s): %v\n", cfg.DataDir, err)
			os.Exit(1)
		}
		switch cmd {
		case "user-info":
			sec := st.Security()
			entrance := strings.TrimSpace(sec.SecurityEntrance)
			fmt.Println("========================================")
			fmt.Printf("NetPulse Version : %s\n", version)
			fmt.Printf("Data Directory   : %s\n", cfg.DataDir)
			fmt.Printf("Admin Username   : %s\n", st.AdminUsername())
			if cfg.HTTPPort > 0 {
				fmt.Printf("HTTP Port        : %d\n", cfg.HTTPPort)
			} else {
				fmt.Println("HTTP Port        : disabled")
			}
			if cfg.HTTPSPort > 0 {
				fmt.Printf("HTTPS Port       : %d\n", cfg.HTTPSPort)
			} else {
				fmt.Println("HTTPS Port       : disabled")
			}
			if entrance != "" {
				fmt.Printf("Security Entrance: /%s\n", entrance)
			} else {
				fmt.Println("Security Entrance: disabled (root /)")
			}
			fmt.Println("========================================")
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
	st, err := store.Open(cfg.DataDir, cfg.AdminUsername, cfg.AdminPassword, cfg.AuditMaxSizeBytes, cryptoMgr)
	if err != nil {
		logger.Error("failed to initialize data store", "dataDir", cfg.DataDir, "error", err)
		os.Exit(1)
	}

	// If SECURITY_ENTRANCE env var is explicitly set, apply it on boot (supports initial setup or recovery via SECURITY_ENTRANCE=off)
	if cfg.SecurityEntranceSet {
		if _, entErr := st.SetSecurityEntrance(cfg.SecurityEntrance); entErr != nil {
			logger.Warn("ignoring invalid SECURITY_ENTRANCE env var", "error", entErr)
		}
	}

	tlsMgr := tlsmanager.New(
		cfg.HTTPSPort,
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

	adminInit := st.ConsumeAdminInit()
	keyInfo := cryptoMgr.Info()
	activeEntrance := st.Security().SecurityEntrance
	logger.Info(
		"NetPulse Go runtime initialized",
		"version", version,
		"uid", os.Getuid(),
		"gid", os.Getgid(),
		"dataDir", cfg.DataDir,
		"httpPort", cfg.HTTPPort,
		"httpsPort", cfg.HTTPSPort,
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
		fmt.Println("[NetPlus][Auth] First-run initial administrator credentials generated:")
		fmt.Printf("  Username: %s\n", adminInit.Username)
		fmt.Printf("  Password: %s\n", adminInit.GeneratedInitial)
		if activeEntrance != "" {
			fmt.Printf("  Entrance: /%s\n", activeEntrance)
		}
		fmt.Println("  (Displayed ONCE. Please sign in and change password in Security Settings.)")
		fmt.Println("========================================================================")
	}

	var servers []*http.Server
	errCh := make(chan error, 2)

	if cfg.HTTPPort > 0 {
		addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.HTTPPort)
		httpSrv := &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		servers = append(servers, httpSrv)
		go func() {
			logger.Info("HTTP listener started", "addr", "http://"+addr)
			if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("HTTP server (%s): %w", addr, serveErr)
			}
		}()
	}

	if cfg.HTTPSPort > 0 {
		if certErr := tlsMgr.EnsureCertificate(); certErr != nil {
			if cfg.HTTPPort <= 0 {
				logger.Error("HTTP is disabled and HTTPS certificate setup failed", "error", certErr)
				os.Exit(1)
			}
			logger.Warn("HTTPS listener skipped because certificate is unavailable", "error", certErr)
		} else {
			addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.HTTPSPort)
			httpsSrv := &http.Server{
				Addr:              addr,
				Handler:           handler,
				TLSConfig:         tlsMgr.TLSConfig(),
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       120 * time.Second,
			}
			servers = append(servers, httpsSrv)
			tlsMgr.SetListening(true)
			go func() {
				logger.Info("HTTPS listener started", "addr", "https://"+addr)
				if serveErr := httpsSrv.ListenAndServeTLS("", ""); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					tlsMgr.SetListening(false)
					errCh <- fmt.Errorf("HTTPS server (%s): %w", addr, serveErr)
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

	select {
	case sig := <-sigCh:
		logger.Info("shutdown signal received", "signal", sig.String())
	case srvErr := <-errCh:
		logger.Error("fatal listener error", "error", srvErr)
	}

	bgCancel()
	apiServer.Redis().Close()
	termMgr.CloseAll()
	panelMgr.CloseAll()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(ctx)
	}
	logger.Info("NetPulse Go exited cleanly")
}
