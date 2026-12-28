package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

func TestPruneScheduledRetentionCountAndDays(t *testing.T) {
	dir := t.TempDir()
	cm := crypto.NewManager(dir, "test-master-key-for-backup-tests-32b")
	st, err := store.OpenWithConfig(dir, "admin", "Pass!12345", 128*1024, cm, store.DBConfig{Driver: store.DriverJSON})
	if err != nil {
		t.Fatalf("store open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	mgr := NewManager(st, cm, nil)
	now := time.Now().UTC()
	addArchive := func(id, name string, ageDays int) {
		fp := filepath.Join(mgr.EffectiveBackupDir(), id+".json")
		_ = os.MkdirAll(filepath.Dir(fp), 0o700)
		_ = os.WriteFile(fp, []byte("{}"), 0o600)
		_, _ = st.AddBackupArchive(store.BackupArchiveRecord{
			ID:        id,
			Name:      name,
			Kind:      "full_state",
			Filename:  id + ".json",
			FilePath:  fp,
			Trigger:   "scheduled",
			CreatedAt: now.AddDate(0, 0, -ageDays).Format(time.RFC3339),
			CreatedBy: "scheduler",
		})
	}

	addArchive("bk-1", "daily", 1)
	addArchive("bk-2", "daily", 5)
	addArchive("bk-3", "daily", 15)
	addArchive("bk-4", "daily", 45)
	addArchive("bk-5", "daily", 90)

	// keepCount=4 keeps newest 4, then keepDays=30 prunes bk-4 (45d) leaving 3
	mgr.pruneScheduledRetention("daily", 4, 30)
	remaining := st.ListBackupArchives()
	if len(remaining) != 3 {
		t.Fatalf("expected 3 archives remaining, got %d", len(remaining))
	}

	// Even when all remaining archives are older than keepDays, always keep newest 1
	mgr.pruneScheduledRetention("single-old", 1, 7)
	addArchive("bk-only", "single-old", 120)
	mgr.pruneScheduledRetention("single-old", 5, 7)
	found := false
	for _, a := range st.ListBackupArchives() {
		if a.ID == "bk-only" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected newest archive bk-only to always be retained")
	}
}
