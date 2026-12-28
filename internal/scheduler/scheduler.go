package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/wimotek/netpulse/internal/cloud"
	"github.com/wimotek/netpulse/internal/dns"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/store"
)

var stdCronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)

// ValidateCronExpression verifies a standard 5-field cron expression or descriptor (@hourly, @daily, etc.).
func ValidateCronExpression(expr string) error {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return errors.New("cron expression is required")
	}
	_, err := stdCronParser.Parse(trimmed)
	return err
}

// NextCronRun calculates the next RFC3339 trigger timestamp after from.
func NextCronRun(expr string, from time.Time) (string, error) {
	sched, err := stdCronParser.Parse(strings.TrimSpace(expr))
	if err != nil {
		return "", err
	}
	return sched.Next(from.UTC()).UTC().Format(time.RFC3339), nil
}

// Scheduler coordinates cron jobs, availability monitors, scheduled backups, and container auto-updates in one unified goroutine.
type Scheduler struct {
	store                  *store.Store
	monitor                *MonitorService
	notifier               *notifier.Service
	backupRunner           func(ctx context.Context, scheduleID string)
	containerUpdateRunner  func(ctx context.Context, nodeID string)
	sslRenewRunner         func(ctx context.Context)
	dbBackupRunner         func(ctx context.Context)
	dbBackupInterval       time.Duration
	mu                     sync.Mutex
	runningJobs            map[string]bool
	runningMon             map[string]bool
	runningSslRenew        bool
	runningDBBackup        bool
	lastBackupMin          map[string]string
	lastContainerUpdateMin map[string]string
	lastSslRenewCheck      time.Time
	lastDBBackupCheck      time.Time
}

func NewScheduler(st *store.Store, mon *MonitorService, notif *notifier.Service) *Scheduler {
	return &Scheduler{
		store:                  st,
		monitor:                mon,
		notifier:               notif,
		runningJobs:            make(map[string]bool),
		runningMon:             make(map[string]bool),
		lastBackupMin:          make(map[string]string),
		lastContainerUpdateMin: make(map[string]string),
	}
}

// SetBackupRunner registers the scheduled backup execution callback (avoiding circular imports).
func (s *Scheduler) SetBackupRunner(fn func(ctx context.Context, scheduleID string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.backupRunner = fn
}

// SetContainerUpdateRunner registers the scheduled Docker container auto-update callback (avoiding circular imports).
func (s *Scheduler) SetContainerUpdateRunner(fn func(ctx context.Context, nodeID string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.containerUpdateRunner = fn
}

// SetSslRenewRunner registers the periodic SSL auto-renewal callback.
func (s *Scheduler) SetSslRenewRunner(fn func(ctx context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sslRenewRunner = fn
}

// SetDBBackupRunner registers the periodic online control-plane database snapshot callback.
func (s *Scheduler) SetDBBackupRunner(interval time.Duration, fn func(ctx context.Context)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if interval < time.Minute {
		interval = 24 * time.Hour
	}
	s.dbBackupInterval = interval
	s.dbBackupRunner = fn
}

// Start runs the background scheduler loop until ctx is canceled.
func (s *Scheduler) Start(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.tickCronJobs(ctx, now.UTC())
			s.tickMonitors(ctx, now.UTC())
			s.tickBackupSchedules(ctx, now.UTC())
			s.tickContainerAutoUpdates(ctx, now.UTC())
			s.tickSslAutoRenew(ctx, now.UTC())
			s.tickDBAutoBackup(ctx, now.UTC())
		}
	}
}

func (s *Scheduler) tickCronJobs(ctx context.Context, now time.Time) {
	jobs := s.store.ListCronJobs()
	for _, job := range jobs {
		if !job.Enabled || job.Type == "backup_schedule" {
			continue
		}
		if job.NextRunAt == "" {
			if next, err := NextCronRun(job.Expression, now); err == nil {
				job.NextRunAt = next
				_ = s.store.SaveCronJob(job)
			}
			continue
		}
		nextTime, err := time.Parse(time.RFC3339, job.NextRunAt)
		if err != nil {
			if next, nErr := NextCronRun(job.Expression, now); nErr == nil {
				job.NextRunAt = next
				_ = s.store.SaveCronJob(job)
			}
			continue
		}
		if !now.Before(nextTime) {
			jobID := job.ID
			go func() {
				if _, runErr := s.RunCronJobNow(ctx, jobID, "scheduler", "127.0.0.1"); runErr != nil {
					slog.Warn("scheduled cron job failed", "jobId", jobID, "error", runErr)
				}
			}()
		}
	}
}

func (s *Scheduler) tickMonitors(ctx context.Context, now time.Time) {
	if s.monitor == nil {
		return
	}
	monitors := s.store.ListMonitors()
	for _, mon := range monitors {
		if !mon.Enabled {
			continue
		}
		interval := time.Duration(mon.IntervalSeconds) * time.Second
		if interval < 15*time.Second {
			interval = 60 * time.Second
		}
		due := mon.LastCheckedAt == ""
		if !due {
			if lastT, err := time.Parse(time.RFC3339, mon.LastCheckedAt); err != nil || now.Sub(lastT) >= interval {
				due = true
			}
		}
		if !due {
			continue
		}
		s.mu.Lock()
		if s.runningMon[mon.ID] {
			s.mu.Unlock()
			continue
		}
		s.runningMon[mon.ID] = true
		s.mu.Unlock()

		monID := mon.ID
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.runningMon, monID)
				s.mu.Unlock()
			}()
			_, _ = s.monitor.RunMonitorCheck(ctx, monID)
		}()
	}
}

func (s *Scheduler) tickBackupSchedules(ctx context.Context, now time.Time) {
	s.mu.Lock()
	runner := s.backupRunner
	s.mu.Unlock()
	if runner == nil {
		return
	}

	minuteKey := now.Format("2006-01-02T15:04")
	prevMinute := now.Truncate(time.Minute).Add(-time.Second)

	for _, sc := range s.store.ListBackupSchedules() {
		if !sc.Enabled || strings.TrimSpace(sc.CronExpression) == "" {
			continue
		}
		parsed, err := stdCronParser.Parse(strings.TrimSpace(sc.CronExpression))
		if err != nil {
			continue
		}
		next := parsed.Next(prevMinute)
		if next.Format("2006-01-02T15:04") != minuteKey {
			continue
		}
		s.mu.Lock()
		if s.lastBackupMin[sc.ID] == minuteKey {
			s.mu.Unlock()
			continue
		}
		s.lastBackupMin[sc.ID] = minuteKey
		s.mu.Unlock()

		scID := sc.ID
		go runner(ctx, scID)
	}
}

func (s *Scheduler) tickContainerAutoUpdates(ctx context.Context, now time.Time) {
	s.mu.Lock()
	runner := s.containerUpdateRunner
	s.mu.Unlock()
	if runner == nil {
		return
	}

	minuteKey := now.Format("2006-01-02T15:04")
	prevMinute := now.Truncate(time.Minute).Add(-time.Second)

	for _, nodeID := range s.store.ListContainerPrefsNodeIDs() {
		prefs := s.store.GetContainerPrefs(nodeID)
		cfg := prefs.AutoUpdateConfig
		if !cfg.Enabled || len(prefs.AutoUpdate) == 0 || strings.TrimSpace(cfg.CronExpression) == "" {
			continue
		}
		parsed, err := stdCronParser.Parse(strings.TrimSpace(cfg.CronExpression))
		if err != nil {
			continue
		}
		next := parsed.Next(prevMinute)
		if next.Format("2006-01-02T15:04") != minuteKey {
			continue
		}
		s.mu.Lock()
		if s.lastContainerUpdateMin[nodeID] == minuteKey {
			s.mu.Unlock()
			continue
		}
		s.lastContainerUpdateMin[nodeID] = minuteKey
		s.mu.Unlock()

		targetNode := nodeID
		go runner(ctx, targetNode)
	}
}

func (s *Scheduler) tickSslAutoRenew(ctx context.Context, now time.Time) {
	s.mu.Lock()
	runner := s.sslRenewRunner
	if runner == nil || s.runningSslRenew {
		s.mu.Unlock()
		return
	}
	if !s.lastSslRenewCheck.IsZero() && now.Sub(s.lastSslRenewCheck) < 6*time.Hour {
		s.mu.Unlock()
		return
	}
	s.runningSslRenew = true
	s.lastSslRenewCheck = now
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.runningSslRenew = false
			s.mu.Unlock()
		}()
		runner(ctx)
	}()
}

func (s *Scheduler) tickDBAutoBackup(ctx context.Context, now time.Time) {
	s.mu.Lock()
	runner := s.dbBackupRunner
	interval := s.dbBackupInterval
	if runner == nil || s.runningDBBackup {
		s.mu.Unlock()
		return
	}
	if interval < time.Minute {
		interval = 24 * time.Hour
	}
	if !s.lastDBBackupCheck.IsZero() && now.Sub(s.lastDBBackupCheck) < interval {
		s.mu.Unlock()
		return
	}
	s.runningDBBackup = true
	s.lastDBBackupCheck = now
	s.mu.Unlock()

	go func() {
		defer func() {
			s.mu.Lock()
			s.runningDBBackup = false
			s.mu.Unlock()
		}()
		runner(ctx)
	}()
}

// RunCronJobNow executes a cron job immediately and updates its run metadata & nextRunAt.
func (s *Scheduler) RunCronJobNow(ctx context.Context, jobID, actor, ip string) (store.CronJob, error) {
	job, ok := s.store.GetCronJob(jobID)
	if !ok {
		return store.CronJob{}, errors.New("cron job not found")
	}

	s.mu.Lock()
	if s.runningJobs[jobID] {
		s.mu.Unlock()
		return job, errors.New("cron job is already running")
	}
	s.runningJobs[jobID] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.runningJobs, jobID)
		s.mu.Unlock()
	}()

	now := time.Now().UTC()
	job.LastStatus = "running"
	job.LastRunAt = now.Format(time.RFC3339)
	job.UpdatedAt = job.LastRunAt
	_ = s.store.SaveCronJob(job)

	var status, summary string
	switch job.Type {
	case "dns_batch_sync":
		status, summary = s.execDnsBatchSync(ctx, job, actor, ip)
	case "oci_ip_dns_policy":
		status, summary = s.execIpDnsPolicy(ctx, job, actor, ip)
	case "oci_sniper_sweep":
		status, summary = s.execOciSniperSweep(ctx, job, actor, ip)
	case "monitor_sweep":
		status, summary = s.execMonitorSweep(ctx, job)
	case "cloud_ip_refresh":
		status, summary = s.execCloudIPRefresh(ctx, job)
	case "audit_cleanup":
		stats := s.store.EnforceAuditCap()
		status = "success"
		summary = fmt.Sprintf("Audit log size %d/%d bytes (%d entries)", stats.FileSizeBytes, stats.MaxSizeBytes, stats.TotalEntries)
	case "docker_auto_update":
		s.mu.Lock()
		runner := s.containerUpdateRunner
		s.mu.Unlock()
		if runner == nil {
			status = "failed"
			summary = "Container auto-update runner not initialized"
			break
		}
		targets := job.TargetIDs
		if len(targets) == 0 {
			targets = s.store.ListContainerPrefsNodeIDs()
		}
		if len(targets) == 0 {
			targets = []string{"local"}
		}
		for _, nodeID := range targets {
			runner(ctx, nodeID)
		}
		status = "success"
		summary = fmt.Sprintf("Triggered container auto-update on %d node(s)", len(targets))
	case "backup_schedule":
		s.mu.Lock()
		runner := s.backupRunner
		s.mu.Unlock()
		if runner == nil {
			status = "failed"
			summary = "Backup runner not initialized"
			break
		}
		if len(job.TargetIDs) == 0 {
			status = "failed"
			summary = "No backup schedule target ID configured"
			break
		}
		for _, scID := range job.TargetIDs {
			runner(ctx, scID)
		}
		status = "success"
		summary = fmt.Sprintf("Triggered %d backup schedule(s)", len(job.TargetIDs))
	default:
		status = "failed"
		summary = "Unsupported cron job type: " + job.Type
	}

	finished := time.Now().UTC()
	job.LastStatus = status
	job.LastSummary = summary
	job.RunCount++
	job.UpdatedAt = finished.Format(time.RFC3339)
	if next, err := NextCronRun(job.Expression, finished); err == nil {
		job.NextRunAt = next
	}
	_ = s.store.SaveCronJob(job)

	sev := "success"
	if status == "partial" {
		sev = "warning"
	} else if status == "failed" {
		sev = "error"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cron",
		Severity: sev,
		Action:   "CRON_JOB_EXECUTED",
		Actor:    actor,
		IP:       ip,
		Target:   job.Name,
		Details:  fmt.Sprintf("[%s] %s", status, summary),
	})
	return job, nil
}

func (s *Scheduler) execDnsBatchSync(ctx context.Context, job store.CronJob, actor, ip string) (string, string) {
	ruleIDs := job.TargetIDs
	if len(ruleIDs) == 0 {
		for _, r := range s.store.ListDnsRules() {
			if r.Enabled {
				ruleIDs = append(ruleIDs, r.ID)
			}
		}
	}
	if len(ruleIDs) == 0 {
		return "success", "No enabled DNS sync rules to execute"
	}
	okCount := 0
	failCount := 0
	for _, rid := range ruleIDs {
		rep := dns.ExecuteDnsSyncRule(ctx, s.store, rid, actor, ip)
		if rep != nil && (rep.Status == "synced" || rep.Status == "dry_run") {
			okCount++
		} else {
			failCount++
		}
	}
	summary := fmt.Sprintf("Synced %d/%d DNS rule(s) (%d failed)", okCount, len(ruleIDs), failCount)
	if failCount == 0 {
		return "success", summary
	}
	if s.notifier != nil {
		go s.notifier.EmitEvent(context.Background(), notifier.EmitInput{
			Event:    "dns_sync_fail",
			Severity: "error",
			Title:    "定时 DNS 批量同步存在失败项",
			Message:  fmt.Sprintf("任务：%s\n结果：%s", job.Name, summary),
			Source:   "cron:" + job.ID,
			Actor:    actor,
			IP:       ip,
		})
	}
	if okCount > 0 {
		return "partial", summary
	}
	return "failed", summary
}

func (s *Scheduler) execIpDnsPolicy(ctx context.Context, job store.CronJob, actor, ip string) (string, string) {
	policy := job.IPPolicy
	if policy == nil {
		return s.execDnsBatchSync(ctx, job, actor, ip)
	}
	hosts := s.resolvePolicyHosts(*policy)
	if len(hosts) == 0 {
		return "success", "No matching cloud hosts for IP/DNS policy"
	}

	okCount := 0
	failCount := 0
	var notes []string

	for _, host := range hosts {
		hostErr := s.applyPolicyToHost(ctx, host, *policy, actor, ip)
		if hostErr != nil {
			failCount++
			notes = append(notes, fmt.Sprintf("%s: %v", host.Name, hostErr))
		} else {
			okCount++
			notes = append(notes, host.Name+": OK")
		}
	}
	summary := fmt.Sprintf("Policy [%s] processed %d/%d host(s): %s", policy.Action, okCount, len(hosts), strings.Join(notes, "; "))
	if len(summary) > 320 {
		summary = summary[:320] + "..."
	}
	if policy.NotifyOnComplete && s.notifier != nil {
		go s.notifier.EmitEvent(context.Background(), notifier.EmitInput{
			Event:    "ip_changed",
			Severity: "info",
			Title:    "定时 IP/DNS 策略执行完成：" + job.Name,
			Message:  summary,
			Source:   "cron:" + job.ID,
			Actor:    actor,
			IP:       ip,
		})
	}
	if failCount == 0 {
		return "success", summary
	}
	if okCount > 0 {
		return "partial", summary
	}
	return "failed", summary
}

func (s *Scheduler) resolvePolicyHosts(policy store.CronIpSyncPolicy) []store.StoredCloudHost {
	all := s.store.ListCloudHosts()
	switch policy.Scope {
	case "hosts":
		set := make(map[string]bool, len(policy.TargetHostIDs))
		for _, id := range policy.TargetHostIDs {
			set[id] = true
		}
		var out []store.StoredCloudHost
		for _, h := range all {
			if set[h.ID] {
				out = append(out, h)
			}
		}
		return out
	case "group":
		set := make(map[string]bool, len(policy.TargetGroups))
		for _, g := range policy.TargetGroups {
			set[strings.ToLower(strings.TrimSpace(g))] = true
		}
		var out []store.StoredCloudHost
		for _, h := range all {
			if set[strings.ToLower(strings.TrimSpace(h.GroupName))] {
				out = append(out, h)
			}
		}
		return out
	default:
		return all
	}
}

func (s *Scheduler) applyPolicyToHost(ctx context.Context, host store.StoredCloudHost, policy store.CronIpSyncPolicy, actor, ip string) error {
	if policy.Action != "sync_dns_only" {
		if host.Provider == "oci" && host.OciProfileID != "" {
			prof, ok := s.store.GetOciProfile(host.OciProfileID)
			if !ok {
				return errors.New("OCI profile not found")
			}
			privKey := s.store.GetOciPrivateKey(prof.ID)
			switch policy.Action {
			case "swap_ipv4", "rotate_dual_stack":
				if host.OciPrimaryPrivateIPID != "" {
					_, newIP, pubID, lifetime, err := cloud.OciSwapPublicIPv4(ctx, prof, privKey, host.OciPrimaryPrivateIPID)
					if err != nil {
						return err
					}
					host.IPv4 = newIP
					host.OciPublicIPID = pubID
					host.OciPublicIPLifetime = lifetime
				}
				if policy.Action == "rotate_dual_stack" && host.OciVnicID != "" {
					_, newV6, err := cloud.OciAddIPv6ToVnic(ctx, prof, privKey, host.OciVnicID, "")
					if err == nil && newV6 != "" {
						host.IPv6List = append(host.IPv6List, newV6)
					}
				}
			case "add_ipv6":
				if host.OciVnicID != "" {
					count := max(1, policy.IPv6Count)
					for i := 0; i < count; i++ {
						_, newV6, err := cloud.OciAddIPv6ToVnic(ctx, prof, privKey, host.OciVnicID, "")
						if err != nil {
							return err
						}
						if newV6 != "" {
							host.IPv6List = append(host.IPv6List, newV6)
						}
					}
				}
			case "swap_all_ipv6":
				if host.OciVnicID != "" {
					vnic, err := cloud.InspectOciVnicIPs(ctx, prof, privKey, host.OciVnicID)
					if err == nil {
						for _, v6 := range vnic.IPv6s {
							if v6.ID != "" {
								_ = cloud.OciDeleteIPv6(ctx, prof, privKey, v6.ID)
							}
						}
					}
					count := max(1, policy.IPv6Count)
					var nextList []string
					for i := 0; i < count; i++ {
						_, newV6, err := cloud.OciAddIPv6ToVnic(ctx, prof, privKey, host.OciVnicID, "")
						if err == nil && newV6 != "" {
							nextList = append(nextList, newV6)
						}
					}
					if len(nextList) > 0 {
						host.IPv6List = nextList
					}
				}
			case "delete_excess_ipv6":
				if host.OciVnicID != "" {
					keep := max(1, policy.IPv6Count)
					vnic, err := cloud.InspectOciVnicIPs(ctx, prof, privKey, host.OciVnicID)
					if err == nil && len(vnic.IPv6s) > keep {
						for _, v6 := range vnic.IPv6s[keep:] {
							if v6.ID != "" {
								_ = cloud.OciDeleteIPv6(ctx, prof, privKey, v6.ID)
							}
						}
						var nextList []string
						for _, v6 := range vnic.IPv6s[:keep] {
							nextList = append(nextList, v6.IPAddress)
						}
						host.IPv6List = nextList
					}
				}
			}
			host.IPv6List = store.SanitizeIPv6List(host.IPv6List)
			_, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
				h.IPv4 = host.IPv4
				h.IPv6List = host.IPv6List
				h.OciPublicIPID = host.OciPublicIPID
				h.OciPublicIPLifetime = host.OciPublicIPLifetime
				return nil
			})
		} else if host.CloudAccountID != "" {
			acc, ok := s.store.GetCloudAccount(host.CloudAccountID)
			if !ok {
				return errors.New("cloud account not found")
			}
			sec := s.store.GetCloudAccountSecrets(acc.ID)
			switch policy.Action {
			case "swap_ipv4", "rotate_dual_stack":
				_, newIP, allocID, assocID, err := cloud.CloudHostSwapIPv4(ctx, acc, sec, host)
				if err != nil {
					return err
				}
				host.IPv4 = newIP
				host.CloudEipAllocationID = allocID
				host.CloudAllocationAssociationID = assocID
				_, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
					h.IPv4 = newIP
					h.CloudEipAllocationID = allocID
					h.CloudAllocationAssociationID = assocID
					return nil
				})
			case "add_ipv6":
				newV6, err := cloud.CloudHostAddIPv6(ctx, acc, sec, host, "")
				if err != nil {
					return err
				}
				host.IPv6List = store.SanitizeIPv6List(append(host.IPv6List, newV6))
				_, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
					h.IPv6List = host.IPv6List
					return nil
				})
			}
		}
	}

	if policy.SyncDnsAfter || policy.Action == "sync_dns_only" {
		linkedIDs := store.GetHostLinkedRuleIDs(host)
		for _, rid := range linkedIDs {
			dns.ExecuteDnsSyncRule(ctx, s.store, rid, actor, ip)
		}
	}
	return nil
}

func (s *Scheduler) execOciSniperSweep(ctx context.Context, job store.CronJob, actor, ip string) (string, string) {
	ids := job.TargetIDs
	if len(ids) == 0 {
		for _, t := range s.store.ListSniperTasks() {
			if t.Status == "running" {
				ids = append(ids, t.ID)
			}
		}
	}
	if len(ids) == 0 {
		return "success", "No running OCI sniper tasks to sweep"
	}
	okCount := 0
	for _, tid := range ids {
		res := cloud.RunOciSniperAttempt(ctx, s.store, tid, actor, ip)
		if res.OK {
			okCount++
		}
	}
	return "success", fmt.Sprintf("Swept %d OCI sniper task(s) (%d provisioned)", len(ids), okCount)
}

func (s *Scheduler) execMonitorSweep(ctx context.Context, job store.CronJob) (string, string) {
	if s.monitor == nil {
		return "failed", "Monitor service not initialized"
	}
	if len(job.TargetIDs) == 0 {
		results := s.monitor.RunAllChecks(ctx)
		up := 0
		for _, r := range results {
			if r.Status == "up" {
				up++
			}
		}
		return "success", fmt.Sprintf("Checked %d monitor(s): %d up", len(results), up)
	}
	up := 0
	for _, id := range job.TargetIDs {
		if m, err := s.monitor.RunMonitorCheck(ctx, id); err == nil && m.Status == "up" {
			up++
		}
	}
	return "success", fmt.Sprintf("Checked %d targeted monitor(s): %d up", len(job.TargetIDs), up)
}

func (s *Scheduler) execCloudIPRefresh(ctx context.Context, job store.CronJob) (string, string) {
	hosts := s.store.ListCloudHosts()
	filter := make(map[string]bool, len(job.TargetIDs))
	for _, id := range job.TargetIDs {
		filter[id] = true
	}
	refreshed := 0
	failed := 0
	for _, h := range hosts {
		if len(filter) > 0 && !filter[h.ID] {
			continue
		}
		if h.Provider == "oci" && h.OciProfileID != "" && h.OciVnicID != "" {
			prof, ok := s.store.GetOciProfile(h.OciProfileID)
			if !ok {
				failed++
				continue
			}
			vnic, err := cloud.InspectOciVnicIPs(ctx, prof, s.store.GetOciPrivateKey(prof.ID), h.OciVnicID)
			if err != nil {
				failed++
				continue
			}
			var v6s []string
			for _, v := range vnic.IPv6s {
				v6s = append(v6s, v.IPAddress)
			}
			_, _ = s.store.UpdateCloudHost(h.ID, func(dst *store.StoredCloudHost) error {
				if vnic.PublicIP != "" {
					dst.IPv4 = vnic.PublicIP
				}
				if len(v6s) > 0 {
					dst.IPv6List = store.SanitizeIPv6List(v6s)
				}
				return nil
			})
			refreshed++
		} else if h.CloudAccountID != "" {
			acc, ok := s.store.GetCloudAccount(h.CloudAccountID)
			if !ok {
				failed++
				continue
			}
			detail, err := cloud.GetCloudHostDetail(ctx, acc, s.store.GetCloudAccountSecrets(acc.ID), h)
			if err != nil {
				failed++
				continue
			}
			_, _ = s.store.UpdateCloudHost(h.ID, func(dst *store.StoredCloudHost) error {
				if detail.PublicIP != "" {
					dst.IPv4 = detail.PublicIP
				}
				if len(detail.IPv6List) > 0 {
					dst.IPv6List = store.SanitizeIPv6List(detail.IPv6List)
				}
				return nil
			})
			refreshed++
		}
	}
	summary := fmt.Sprintf("Refreshed %d cloud host(s) (%d failed)", refreshed, failed)
	if failed == 0 {
		return "success", summary
	}
	if refreshed > 0 {
		return "partial", summary
	}
	return "failed", summary
}
