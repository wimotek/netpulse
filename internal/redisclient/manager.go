package redisclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/wimotek/netpulse/internal/store"
)

// Status describes live Redis backend health and telemetry.
type Status struct {
	Enabled        bool   `json:"enabled"`
	Connected      bool   `json:"connected"`
	Mode           string `json:"mode"` // "redis" | "memory"
	ServerVersion  string `json:"serverVersion,omitempty"`
	UsedMemory     string `json:"usedMemory,omitempty"`
	ConnectedClients string `json:"connectedClients,omitempty"`
	KeyCount       int64  `json:"keyCount,omitempty"`
	LatencyMs      int64  `json:"latencyMs,omitempty"`
	LastError      string `json:"lastError,omitempty"`
	CheckedAt      string `json:"checkedAt"`
}

// Manager wraps an optional go-redis/v9 client with automatic fallback to local store.
type Manager struct {
	store     *store.Store
	mu        sync.RWMutex
	client    *redis.Client
	connected bool
	lastErr   string
	keyPrefix string
}

func NewManager(st *store.Store) *Manager {
	return &Manager{
		store:     st,
		keyPrefix: "netpulse:",
	}
}

// Reconnect reloads Redis settings from store and establishes (or closes) the Redis connection.
func (m *Manager) Reconnect(ctx context.Context) error {
	cfg := m.store.GetRedisConfig()
	pass := m.store.GetRedisPassword()

	m.mu.Lock()
	if m.client != nil {
		_ = m.client.Close()
		m.client = nil
	}
	m.connected = false
	m.lastErr = ""
	if cfg.KeyPrefix != "" {
		m.keyPrefix = cfg.KeyPrefix
	} else {
		m.keyPrefix = "netpulse:"
	}
	m.mu.Unlock()

	if !cfg.Enabled {
		return nil
	}

	opts := buildOptions(cfg, pass)
	cli := redis.NewClient(opts)
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := cli.Ping(pingCtx).Err(); err != nil {
		_ = cli.Close()
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	m.client = cli
	m.connected = true
	m.lastErr = ""
	m.mu.Unlock()
	return nil
}

// Close shuts down the active Redis connection cleanly.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		_ = m.client.Close()
		m.client = nil
	}
	m.connected = false
}

// TestConnection tests arbitrary (or persisted) Redis settings without mutating the live client.
func (m *Manager) TestConnection(ctx context.Context, cfg store.StoredRedisConfig, password string) (Status, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return Status{}, errors.New("Redis host is required")
	}
	cli := redis.NewClient(buildOptions(cfg, password))
	defer cli.Close()

	tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := cli.Ping(tCtx).Err(); err != nil {
		return Status{
			Enabled:   cfg.Enabled,
			Connected: false,
			Mode:      "memory",
			LastError: err.Error(),
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
		}, err
	}
	lat := time.Since(start).Milliseconds()
	infoStr, _ := cli.Info(tCtx, "server", "memory", "clients").Result()
	dbSize, _ := cli.DBSize(tCtx).Result()

	return Status{
		Enabled:          cfg.Enabled,
		Connected:        true,
		Mode:             "redis",
		ServerVersion:    extractInfoField(infoStr, "redis_version"),
		UsedMemory:       extractInfoField(infoStr, "used_memory_human"),
		ConnectedClients: extractInfoField(infoStr, "connected_clients"),
		KeyCount:         dbSize,
		LatencyMs:        lat,
		CheckedAt:        time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// InspectStatus queries live health of the active Redis client.
func (m *Manager) InspectStatus(ctx context.Context) Status {
	cfg := m.store.GetRedisConfig()
	m.mu.RLock()
	cli := m.client
	lastErr := m.lastErr
	m.mu.RUnlock()

	st := Status{
		Enabled:   cfg.Enabled,
		Connected: false,
		Mode:      "memory",
		LastError: lastErr,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if !cfg.Enabled || cli == nil {
		return st
	}
	pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	if err := cli.Ping(pCtx).Err(); err != nil {
		st.LastError = err.Error()
		return st
	}
	st.LatencyMs = time.Since(start).Milliseconds()
	st.Connected = true
	st.Mode = "redis"
	infoStr, _ := cli.Info(pCtx, "server", "memory", "clients").Result()
	st.ServerVersion = extractInfoField(infoStr, "redis_version")
	st.UsedMemory = extractInfoField(infoStr, "used_memory_human")
	st.ConnectedClients = extractInfoField(infoStr, "connected_clients")
	st.KeyCount, _ = cli.DBSize(pCtx).Result()
	return st
}

// FlushCache deletes keys under `<keyPrefix>cache:*` without touching unrelated Redis databases.
func (m *Manager) FlushCache(ctx context.Context) (int64, error) {
	m.mu.RLock()
	cli := m.client
	prefix := m.keyPrefix
	m.mu.RUnlock()
	if cli == nil {
		return 0, errors.New("Redis is not connected")
	}
	pattern := prefix + "cache:*"
	var cursor uint64
	var deleted int64
	for {
		keys, next, err := cli.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return deleted, err
		}
		if len(keys) > 0 {
			n, _ := cli.Del(ctx, keys...).Result()
			deleted += n
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return deleted, nil
}

// CacheSet stores a short-lived cache value in Redis when enabled and connected.
func (m *Manager) CacheSet(ctx context.Context, key, val string, ttl time.Duration) {
	m.mu.RLock()
	cli := m.client
	prefix := m.keyPrefix
	m.mu.RUnlock()
	if cli == nil {
		return
	}
	_ = cli.Set(ctx, prefix+"cache:"+key, val, ttl).Err()
}

// CacheGet reads a cache value from Redis when connected.
func (m *Manager) CacheGet(ctx context.Context, key string) (string, bool) {
	m.mu.RLock()
	cli := m.client
	prefix := m.keyPrefix
	m.mu.RUnlock()
	if cli == nil {
		return "", false
	}
	val, err := cli.Get(ctx, prefix+"cache:"+key).Result()
	if err != nil {
		return "", false
	}
	return val, true
}

func buildOptions(cfg store.StoredRedisConfig, password string) *redis.Options {
	port := cfg.Port
	if port <= 0 {
		port = 6379
	}
	opts := &redis.Options{
		Addr:         net.JoinHostPort(strings.TrimSpace(cfg.Host), strconv.Itoa(port)),
		Username:     strings.TrimSpace(cfg.Username),
		Password:     password,
		DB:           cfg.DB,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  4 * time.Second,
		WriteTimeout: 4 * time.Second,
	}
	if cfg.TLS {
		opts.TLSConfig = &tls.Config{
			ServerName: strings.TrimSpace(cfg.Host),
			MinVersion: tls.VersionTLS12,
		}
	}
	return opts
}

func extractInfoField(info, key string) string {
	prefix := key + ":"
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// FormatSummary returns a human-readable connection description for audit logs.
func FormatSummary(cfg store.StoredRedisConfig) string {
	return fmt.Sprintf("enabled=%v host=%s:%d db=%d tls=%v", cfg.Enabled, cfg.Host, cfg.Port, cfg.DB, cfg.TLS)
}
