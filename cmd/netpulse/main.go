package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wimotek/netpulse/internal/api"
	"github.com/wimotek/netpulse/internal/auth"
	"github.com/wimotek/netpulse/internal/cloud"
	"github.com/wimotek/netpulse/internal/config"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
	"github.com/wimotek/netpulse/internal/tlsmanager"
)

var version = "dev"

func main() {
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
	logger.Info(
		"NetPulse Go runtime initialized",
		"version", version,
		"uid", os.Getuid(),
		"gid", os.Getgid(),
		"dataDir", cfg.DataDir,
		"httpPort", cfg.HTTPPort,
		"httpsPort", cfg.HTTPSPort,
		"keySource", keyInfo.Source,
		"adminUser", adminInit.Username,
		"adminMode", adminInit.Mode,
	)
	if adminInit.GeneratedInitial != "" {
		fmt.Println("========================================================================")
		fmt.Println("[NetPlus][Auth] First-run initial administrator credentials generated:")
		fmt.Printf("  Username: %s\n", adminInit.Username)
		fmt.Printf("  Password: %s\n", adminInit.GeneratedInitial)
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
