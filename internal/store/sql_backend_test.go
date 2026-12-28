package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

func TestSQLiteDualModeLifecycleAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	cm := crypto.NewManager(dir, "test-master-key-for-sqlite-store-32b")
	cfg := DBConfig{
		Driver:               DriverSQLite,
		BackupDir:            filepath.Join(dir, "db-snapshots"),
		BackupEnabled:        true,
		BackupIntervalHours:  24,
		BackupRetentionCount: 2,
		BackupRetentionDays:  30,
	}
	st, err := OpenWithConfig(dir, "admin", "StrongPass!123", 128*1024, cm, cfg)
	if err != nil {
		t.Fatalf("OpenWithConfig sqlite failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	if st.DBDriver() != DriverSQLite {
		t.Fatalf("expected driver sqlite, got %s", st.DBDriver())
	}
	if _, ok := st.VerifyAdmin("admin", "StrongPass!123"); !ok {
		t.Fatalf("admin credential verification failed")
	}

	// Session persistence across reopen
	sess := st.CreateSession("admin", "127.0.0.1", "password")
	if _, ok := st.ValidateSession(sess.Token); !ok {
		t.Fatalf("created session should be valid")
	}

	// Concurrent writes (audit logs + security config updates) must never fail with SQLITE_BUSY
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st.AppendAudit(AuditLogEntry{
				Category: "system",
				Severity: "info",
				Action:   "CONCURRENT_TEST",
				Actor:    "tester",
				IP:       "127.0.0.1",
				Details:  fmt.Sprintf("worker-%d", idx),
			})
		}(i)
	}
	wg.Wait()

	entries, stats := st.ListAudit(50, "system", "all", "CONCURRENT_TEST")
	if len(entries) != 20 || stats.TotalEntries < 20 {
		t.Fatalf("expected 20 audit entries, got len=%d total=%d", len(entries), stats.TotalEntries)
	}

	// Online snapshot via VACUUM INTO
	ctx := context.Background()
	snap1, err := st.CreateDatabaseSnapshot(ctx, 2, 30)
	if err != nil {
		t.Fatalf("CreateDatabaseSnapshot failed: %v", err)
	}
	if snap1.Method != "sqlite_vacuum_into" || snap1.SizeBytes <= 0 {
		t.Fatalf("unexpected snapshot info: %+v", snap1)
	}

	// Verify reopening recovers state and session
	if err := st.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	st2, err := OpenWithConfig(dir, "", "", 128*1024, cm, cfg)
	if err != nil {
		t.Fatalf("reopen sqlite failed: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if _, ok := st2.ValidateSession(sess.Token); !ok {
		t.Fatalf("session did not persist across SQLite reopen")
	}
	st2.DeleteSession(sess.Token)
	if _, ok := st2.ValidateSession(sess.Token); ok {
		t.Fatalf("deleted session should be invalid")
	}
}

func TestLegacyJSONAutoMigrationToSQLite(t *testing.T) {
	dir := t.TempDir()
	cm := crypto.NewManager(dir, "test-master-key-for-migration-32b")
	hash, err := crypto.HashPassword("MigratedPass!99")
	if err != nil {
		t.Fatalf("hash failed: %v", err)
	}
	legacyState := map[string]any{
		"admin": map[string]any{
			"username":     "rootadmin",
			"passwordHash": hash,
			"updatedAt":    time.Now().UTC().Format(time.RFC3339),
		},
		"security": map[string]any{
			"securityEntrance": "secret-door",
		},
	}
	buf, _ := json.Marshal(legacyState)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), buf, 0o600); err != nil {
		t.Fatalf("write legacy state.json failed: %v", err)
	}

	st, err := OpenWithConfig(dir, "", "", 128*1024, cm, DBConfig{Driver: DriverSQLite})
	if err != nil {
		t.Fatalf("OpenWithConfig migration failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	status := st.DatabaseStatus()
	if !status.MigratedFromJSON {
		t.Fatalf("expected MigratedFromJSON=true")
	}
	if st.Security().SecurityEntrance != "secret-door" {
		t.Fatalf("expected migrated securityEntrance, got %q", st.Security().SecurityEntrance)
	}
	if _, ok := st.VerifyAdmin("rootadmin", "MigratedPass!99"); !ok {
		t.Fatalf("migrated admin login failed")
	}
}

func TestPruneDatabaseSnapshotsCountAndDays(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	mk := func(name string, ageDays int) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		ts := now.AddDate(0, 0, -ageDays)
		_ = os.Chtimes(p, ts, ts)
	}
	mk("netpulse-sqlite-old-1.db", 60)
	mk("netpulse-sqlite-old-2.db", 45)
	mk("netpulse-sqlite-fresh-1.db", 5)
	mk("netpulse-sqlite-fresh-2.db", 1)

	pruneDatabaseSnapshots(dir, 3, 30)
	left := listDatabaseSnapshots(dir)
	if len(left) != 2 {
		t.Fatalf("expected 2 fresh snapshots left, got %d: %+v", len(left), left)
	}

	// Always retain at least the single newest snapshot even if older than keepDays
	oldDir := t.TempDir()
	oldFile := filepath.Join(oldDir, "netpulse-sqlite-only.db")
	_ = os.WriteFile(oldFile, []byte("ok"), 0o600)
	oldTime := now.AddDate(0, 0, -120)
	_ = os.Chtimes(oldFile, oldTime, oldTime)
	pruneDatabaseSnapshots(oldDir, 1, 7)
	if len(listDatabaseSnapshots(oldDir)) != 1 {
		t.Fatalf("expected newest snapshot to always be retained")
	}
}
