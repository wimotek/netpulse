package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var placeholderADRe = regexp.MustCompile(`(?i)^AD-\d+$`)

// AutoResolveResult mirrors the /api/oci/sniper/auto-resolve JSON payload.
type AutoResolveResult struct {
	OK                  bool               `json:"ok"`
	Error               string             `json:"error,omitempty"`
	Region              string             `json:"region,omitempty"`
	CompartmentOCID     string             `json:"compartmentOcid,omitempty"`
	SubnetOCID          string             `json:"subnetOcid,omitempty"`
	SubnetName          string             `json:"subnetName,omitempty"`
	Subnets             []OciSubnetSummary `json:"subnets,omitempty"`
	AvailabilityDomains []string           `json:"availabilityDomains,omitempty"`
	Images              []OciImageSummary  `json:"images,omitempty"`
	RecommendedImage    *OciImageSummary   `json:"recommendedImage,omitempty"`
}

// SniperAttemptResult mirrors the runOciSniperAttempt response.
type SniperAttemptResult struct {
	OK      bool   `json:"ok"`
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// SniperScriptOutput holds exported bash or python standalone sniper scripts.
type SniperScriptOutput struct {
	Filename string `json:"filename"`
	Script   string `json:"script"`
}

func isPlaceholderADList(ads []string) bool {
	if len(ads) == 0 {
		return true
	}
	for _, a := range ads {
		trim := strings.TrimSpace(a)
		if strings.Contains(trim, ":") || !placeholderADRe.MatchString(trim) {
			return false
		}
	}
	return true
}

func clampInt(val, minVal, maxVal int) int {
	if val < minVal {
		return minVal
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

func computeAdaptiveDelay(task *store.StoredOciSniperTask, outcome string, retryAfterSec int) (nextISO string, appliedSec int, actualWaitSec int) {
	adaptive := task.AdaptiveEnabled()
	minSec := clampInt(nonZero(task.MinIntervalSeconds, 20), 10, 300)
	maxSec := clampInt(nonZero(task.MaxIntervalSeconds, 120), minSec, 600)
	stepUp := clampInt(nonZero(task.StepUp429Seconds, 15), 5, 120)
	stepDown := clampInt(nonZero(task.StepDownOkSeconds, 5), 1, 60)
	baseSec := clampInt(nonZero(task.IntervalSeconds, 30), minSec, maxSec)
	currentSec := task.CurrentIntervalSeconds
	if currentSec < minSec {
		currentSec = baseSec
	}

	if adaptive {
		switch outcome {
		case "429":
			task.Consecutive429Count++
			task.ConsecutiveOkCount = 0
			stepped := min(maxSec, currentSec+stepUp)
			if retryAfterSec > stepped {
				stepped = retryAfterSec
			}
			currentSec = min(maxSec, stepped)
		case "ok_ooc":
			task.Consecutive429Count = 0
			task.ConsecutiveOkCount++
			if task.ConsecutiveOkCount >= 2 && currentSec > minSec {
				currentSec = max(minSec, currentSec-stepDown)
				task.ConsecutiveOkCount = 0
			}
		}
		task.CurrentIntervalSeconds = currentSec
	} else {
		if outcome == "429" {
			backoff := nonZero(task.BackoffOn429Seconds, 60)
			currentSec = max(baseSec, max(backoff, retryAfterSec))
		} else {
			currentSec = baseSec
		}
		task.CurrentIntervalSeconds = currentSec
	}

	jitterPct := clampInt(task.JitterPercent, 0, 50)
	jitterFactor := 1.0 + ((rand.Float64()*2.0 - 1.0) * float64(jitterPct) / 100.0)
	actualWaitSec = max(10, int(math.Round(float64(currentSec)*jitterFactor)))
	nextISO = time.Now().UTC().Add(time.Duration(actualWaitSec) * time.Second).Format(time.RFC3339)
	return nextISO, currentSec, actualWaitSec
}

func computeNextAttemptISO(intervalSec, jitterPct int) string {
	base := max(15, intervalSec)
	jp := clampInt(jitterPct, 0, 50)
	factor := 1.0 + ((rand.Float64()*2.0 - 1.0) * float64(jp) / 100.0)
	waitSec := max(10, int(math.Round(float64(base)*factor)))
	return time.Now().UTC().Add(time.Duration(waitSec) * time.Second).Format(time.RFC3339)
}

func nonZero(v, fallback int) int {
	if v == 0 {
		return fallback
	}
	return v
}

// AutoResolveSniperParams queries live OCI Identity, VirtualNetwork, and Compute Images APIs (zero main.tf).
func AutoResolveSniperParams(ctx context.Context, st *store.Store, profile store.StoredOciProfile, privateKeyPEM, shape, osHint string, assignIPv6 bool) AutoResolveResult {
	compID := profile.CompartmentOCID
	if compID == "" {
		compID = profile.TenancyOCID
	}
	discovered, err := DiscoverOciResources(ctx, profile.Region, profile.TenancyOCID, profile.UserOCID, compID, privateKeyPEM)
	if err != nil {
		return AutoResolveResult{OK: false, Error: err.Error()}
	}

	resolvedComp := profile.CompartmentOCID
	if resolvedComp == "" && len(discovered.Compartments) > 0 {
		resolvedComp = discovered.Compartments[0].ID
	}
	if resolvedComp == "" {
		resolvedComp = profile.TenancyOCID
	}

	var bestSubnet *OciSubnetSummary
	for i := range discovered.Subnets {
		if discovered.Subnets[i].ID == profile.SubnetOCID {
			bestSubnet = &discovered.Subnets[i]
			break
		}
	}
	if bestSubnet == nil && assignIPv6 {
		for i := range discovered.Subnets {
			if discovered.Subnets[i].IsPublic && discovered.Subnets[i].IPv6CIDRBlock != "" {
				bestSubnet = &discovered.Subnets[i]
				break
			}
		}
	}
	if bestSubnet == nil {
		for i := range discovered.Subnets {
			if discovered.Subnets[i].IsPublic {
				bestSubnet = &discovered.Subnets[i]
				break
			}
		}
	}
	if bestSubnet == nil && len(discovered.Subnets) > 0 {
		bestSubnet = &discovered.Subnets[0]
	}

	profileCopy := profile
	profileCopy.CompartmentOCID = resolvedComp
	images, _ := ListOciImages(ctx, profileCopy, privateKeyPEM, shape)

	var recommended *OciImageSummary
	if len(images) > 0 {
		hint := strings.ToLower(osHint)
		pick := func(pred func(OciImageSummary) bool) *OciImageSummary {
			for i := range images {
				if pred(images[i]) {
					cp := images[i]
					return &cp
				}
			}
			return nil
		}
		switch {
		case strings.Contains(hint, "debian"):
			recommended = pick(func(img OciImageSummary) bool { return strings.Contains(strings.ToLower(img.DisplayName), "debian") })
		case strings.Contains(hint, "oracle"):
			recommended = pick(func(img OciImageSummary) bool {
				dn := strings.ToLower(img.DisplayName)
				return strings.Contains(dn, "oracle") && strings.Contains(dn, "linux")
			})
		case strings.Contains(hint, "22.04"):
			recommended = pick(func(img OciImageSummary) bool {
				dn := strings.ToLower(img.DisplayName)
				return strings.Contains(dn, "ubuntu") && strings.Contains(dn, "22.04")
			})
		default:
			recommended = pick(func(img OciImageSummary) bool {
				dn := strings.ToLower(img.DisplayName)
				return strings.Contains(dn, "ubuntu") && strings.Contains(dn, "24.04")
			})
			if recommended == nil {
				recommended = pick(func(img OciImageSummary) bool {
					dn := strings.ToLower(img.DisplayName)
					return strings.Contains(dn, "ubuntu") && strings.Contains(dn, "22.04")
				})
			}
		}
		if recommended == nil {
			cp := images[0]
			recommended = &cp
		}
	}

	// Persist newly discovered fields back to the OCI profile
	if st != nil {
		_, _ = st.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
			dirty := false
			if p.CompartmentOCID == "" && resolvedComp != "" {
				p.CompartmentOCID = resolvedComp
				dirty = true
			}
			if len(discovered.AvailabilityDomains) > 0 {
				p.AvailabilityDomains = discovered.AvailabilityDomains
				dirty = true
			}
			if p.SubnetOCID == "" && bestSubnet != nil && bestSubnet.ID != "" {
				p.SubnetOCID = bestSubnet.ID
				dirty = true
			}
			if discovered.HomeRegion != "" && p.HomeRegion == "" {
				p.HomeRegion = discovered.HomeRegion
				dirty = true
			}
			if dirty {
				p.Status = "active"
				p.LastCheckedAt = time.Now().UTC().Format(time.RFC3339)
			}
			return nil
		})
	}

	subnetOCID := profile.SubnetOCID
	subnetName := ""
	if bestSubnet != nil {
		subnetOCID = bestSubnet.ID
		subnetName = bestSubnet.DisplayName
	}

	return AutoResolveResult{
		OK:                  true,
		Region:              profile.Region,
		CompartmentOCID:     resolvedComp,
		SubnetOCID:          subnetOCID,
		SubnetName:          subnetName,
		Subnets:             discovered.Subnets,
		AvailabilityDomains: discovered.AvailabilityDomains,
		Images:              images,
		RecommendedImage:    recommended,
	}
}

// RunOciSniperAttempt executes one LaunchInstance attempt for the specified sniper task.
func RunOciSniperAttempt(ctx context.Context, st *store.Store, taskID, actor, ip string) SniperAttemptResult {
	task, ok := st.GetSniperTask(taskID)
	if !ok {
		return SniperAttemptResult{OK: false, Code: 404, Message: "Sniper task not found"}
	}

	profile, foundProfile := st.GetOciProfile(task.ProfileID)
	if !foundProfile {
		allProfiles := st.ListOciProfiles()
		var ready []store.StoredOciProfile
		for _, p := range allProfiles {
			if st.GetOciPrivateKey(p.ID) != "" {
				ready = append(ready, p)
			}
		}
		var sole *store.StoredOciProfile
		if len(ready) == 1 {
			sole = &ready[0]
		} else if len(allProfiles) == 1 {
			sole = &allProfiles[0]
		}
		if sole != nil {
			profile = *sole
			task.ProfileID = sole.ID
			_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
				t.ProfileID = sole.ID
				return nil
			})
		} else {
			msg := fmt.Sprintf("关联的 OCI 区域凭据不存在（ID: %s），请点击该任务的「编辑」重新选择有效的 OCI 账号并保存。", nonEmptyStr(task.ProfileID, "未绑定"))
			_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
				t.Status = "failed"
				t.LastMessage = msg
				return nil
			})
			return SniperAttemptResult{OK: false, Code: 404, Message: msg}
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	pem, hasEncKey, pemErr := st.InspectOciPrivateKey(profile.ID)
	if pemErr != nil || pem == "" || !strings.Contains(pem, "BEGIN") {
		var msg string
		switch {
		case hasEncKey && pemErr != nil:
			msg = fmt.Sprintf("未发送 LaunchInstance 请求：OCI 私钥解密失败（%v）。这通常发生在 APP_ENCRYPTION_KEY 变更或数据迁移后，请在「云账号凭据 (%q)」中重新上传 PEM 私钥。", pemErr, profile.Name)
		case !hasEncKey:
			msg = fmt.Sprintf("未发送 LaunchInstance 请求：云账号凭据 (%q / %s) 尚未保存 OCI API PEM 私钥，请上传后再执行抢机。", profile.Name, profile.Region)
		default:
			msg = fmt.Sprintf("未发送 LaunchInstance 请求：云账号凭据 (%q / %s) 中的私钥格式无效（缺少 PEM BEGIN 头），请重新上传。", profile.Name, profile.Region)
		}
		_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
			t.Attempts++
			t.LastAttemptAt = now
			t.LastResponseCode = 412
			t.LastMessage = msg
			if t.Status == "running" {
				t.NextAttemptAt = computeNextAttemptISO(t.IntervalSeconds, t.JitterPercent)
			} else {
				t.NextAttemptAt = ""
			}
			return nil
		})
		st.AppendAudit(store.AuditLogEntry{
			Category: "oci",
			Severity: "warning",
			Action:   "OCI_SNIPER_KEY_ERROR",
			Actor:    actor,
			IP:       ip,
			Target:   fmt.Sprintf("%s (%s)", task.Name, profile.Region),
			Details:  msg,
		})
		return SniperAttemptResult{OK: false, Code: 412, Message: msg}
	}

	needsAutoResolve := !IsValidOCID(profile.SubnetOCID) || !IsValidOCID(task.ImageOCID) ||
		(isPlaceholderADList(task.AvailabilityDomains) && isPlaceholderADList(profile.AvailabilityDomains))

	if needsAutoResolve {
		resolved := AutoResolveSniperParams(ctx, st, profile, pem, task.Shape, task.OsPreset, task.AssignIPv6)
		if !resolved.OK {
			msg := "免 main.tf 自动解析参数失败：" + resolved.Error
			_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
				t.Attempts++
				t.LastAttemptAt = now
				t.LastResponseCode = 424
				t.LastMessage = msg
				if t.Status == "running" {
					t.NextAttemptAt = computeNextAttemptISO(t.IntervalSeconds, t.JitterPercent)
				} else {
					t.NextAttemptAt = ""
				}
				return nil
			})
			return SniperAttemptResult{OK: false, Code: 424, Message: msg}
		}
		if refreshedProf, ok := st.GetOciProfile(profile.ID); ok {
			profile = refreshedProf
		}
		if len(resolved.AvailabilityDomains) > 0 && isPlaceholderADList(task.AvailabilityDomains) {
			task.AvailabilityDomains = resolved.AvailabilityDomains
		}
		if !IsValidOCID(task.ImageOCID) && resolved.RecommendedImage != nil && resolved.RecommendedImage.ID != "" {
			task.ImageOCID = resolved.RecommendedImage.ID
			task.OsPreset = resolved.RecommendedImage.DisplayName
		}
		_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
			t.AvailabilityDomains = task.AvailabilityDomains
			t.ImageOCID = task.ImageOCID
			t.OsPreset = task.OsPreset
			return nil
		})
	}

	if !IsValidOCID(profile.SubnetOCID) {
		msg := fmt.Sprintf("区域 %s 未找到可用子网 (Subnet OCID)，请先在 Oracle 控制台创建 VCN/公网子网后重试。", profile.Region)
		_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
			t.LastMessage = msg
			return nil
		})
		return SniperAttemptResult{OK: false, Code: 400, Message: msg}
	}
	if !IsValidOCID(task.ImageOCID) {
		msg := fmt.Sprintf("区域 %s 未能自动匹配到 %s 可用的官方镜像 OCID。", profile.Region, task.Shape)
		_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
			t.LastMessage = msg
			return nil
		})
		return SniperAttemptResult{OK: false, Code: 400, Message: msg}
	}

	creds, err := BuildOciCredsFromProfile(profile, pem)
	if err != nil {
		msg := "OCI 私钥或凭据无效：" + err.Error()
		_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
			t.LastResponseCode = 400
			t.LastMessage = msg
			return nil
		})
		return SniperAttemptResult{OK: false, Code: 400, Message: msg}
	}

	adList := task.AvailabilityDomains
	if len(adList) == 0 {
		adList = profile.AvailabilityDomains
	}
	adTarget := "AD-1"
	if len(adList) > 0 {
		adTarget = adList[task.Attempts%len(adList)]
	}

	payload := map[string]any{
		"compartmentId":      creds.CompartmentOCID,
		"availabilityDomain": adTarget,
		"displayName":        task.DisplayName,
		"shape":              task.Shape,
		"createVnicDetails": map[string]any{
			"subnetId":       profile.SubnetOCID,
			"assignPublicIp": task.AssignPublicIP,
			"assignIpv6Ip":   task.AssignIPv6,
		},
		"sourceDetails": map[string]any{
			"sourceType":          "image",
			"imageId":             task.ImageOCID,
			"bootVolumeSizeInGBs": task.BootVolumeSizeInGBs,
		},
		"metadata": map[string]any{},
	}
	if task.Shape == "VM.Standard.A1.Flex" {
		payload["shapeConfig"] = map[string]any{
			"ocpus":       task.OCPUs,
			"memoryInGBs": task.MemoryInGBs,
		}
	}
	if strings.TrimSpace(task.SSHPublicKey) != "" {
		payload["metadata"] = map[string]any{"ssh_authorized_keys": strings.TrimSpace(task.SSHPublicKey)}
	}

	res := OciAPIRequest(ctx, creds, "iaas", http.MethodPost, "/20160918/instances/", payload, true)

	if res.OK {
		var launched struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(res.Body, &launched)
		msg := fmt.Sprintf("Allocated %s in %s/%s (%s)", task.Shape, profile.Region, adTarget, launched.ID)
		_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
			t.Attempts++
			t.LastAttemptAt = now
			t.LastResponseCode = res.Status
			t.CreatedInstanceID = launched.ID
			t.LastMessage = msg
			if t.AutoStopOnSuccess {
				t.Status = "succeeded"
				t.NextAttemptAt = ""
			}
			return nil
		})
		_, _ = st.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
			p.InstanceCount++
			p.Status = "active"
			p.LastCheckedAt = now
			return nil
		})
		st.AppendAudit(store.AuditLogEntry{
			Category: "oci",
			Severity: "success",
			Action:   "OCI_ARM_ALLOCATED",
			Actor:    actor,
			IP:       ip,
			Target:   fmt.Sprintf("%s (%s)", task.Name, profile.Region),
			Details:  msg,
		})
		return SniperAttemptResult{OK: true, Code: res.Status, Message: msg}
	}

	ociErr := nonEmptyStr(res.Error, fmt.Sprintf("HTTP %d", res.Status))
	lowerErr := strings.ToLower(ociErr)
	isServiceLimit := res.Status == 400 && (strings.Contains(lowerErr, "service limit") || strings.Contains(lowerErr, "limitexceeded") || strings.Contains(lowerErr, "limit exceeded"))
	isOutOfCapacity := (res.Status == 500 || res.Status == 502 || res.Status == 503) && (strings.Contains(lowerErr, "out of host capacity") || strings.Contains(lowerErr, "capacity"))

	var finalMsg string
	_, _ = st.UpdateSniperTask(task.ID, func(t *store.StoredOciSniperTask) error {
		t.Attempts++
		t.LastAttemptAt = now
		t.LastResponseCode = res.Status

		switch {
		case res.Status == 429 || strings.Contains(lowerErr, "toomanyrequests"):
			nextISO, appliedSec, waitSec := computeAdaptiveDelay(t, "429", 0)
			t.LastMessage = fmt.Sprintf("[%s] HTTP 429 触发限流，已动态升频至 %ds（本次等待 %ds）· %s", adTarget, appliedSec, waitSec, ociErr)
			if t.Status == "running" {
				t.NextAttemptAt = nextISO
			} else {
				t.NextAttemptAt = ""
			}
		case isOutOfCapacity && t.RetryOnOutOfCapacity:
			nextISO, appliedSec, waitSec := computeAdaptiveDelay(t, "ok_ooc", 0)
			t.LastMessage = fmt.Sprintf("[%s] HTTP %d: %s（无 429 限流，当前间隔 %ds，下次等待 %ds）", adTarget, res.Status, ociErr, appliedSec, waitSec)
			if t.Status == "running" {
				t.NextAttemptAt = nextISO
			} else {
				t.NextAttemptAt = ""
			}
		case isServiceLimit:
			t.Status = "paused"
			t.NextAttemptAt = ""
			t.LastMessage = fmt.Sprintf("[%s] HTTP 400 配额已达上限 (%s) — 可能已成功刷出机器或免费额度已满，任务已自动停止，请登录 OCI 后台检查 CPU / 内存 / 硬盘占用！", adTarget, ociErr)
		case res.Status == 401 || res.Status == 404:
			t.Status = "failed"
			t.NextAttemptAt = ""
			t.LastMessage = fmt.Sprintf("[%s] HTTP %d: %s", adTarget, res.Status, ociErr)
		default:
			nextISO, _, waitSec := computeAdaptiveDelay(t, "other", 0)
			t.LastMessage = fmt.Sprintf("[%s] HTTP %d: %s（下次等待 %ds）", adTarget, res.Status, ociErr, waitSec)
			if t.Status == "running" {
				t.NextAttemptAt = nextISO
			} else {
				t.NextAttemptAt = ""
			}
		}

		if t.MaxAttempts > 0 && t.Attempts >= t.MaxAttempts && t.Status == "running" {
			t.Status = "paused"
			t.NextAttemptAt = ""
		}
		finalMsg = t.LastMessage
		return nil
	})

	if res.Status == 401 || res.Status == 404 {
		_, _ = st.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
			p.Status = "error"
			return nil
		})
	}

	sev := "warning"
	if res.Status == 500 {
		sev = "info"
	} else if res.Status == 0 {
		sev = "error"
	}
	st.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: sev,
		Action:   "OCI_SNIPER_ATTEMPT",
		Actor:    actor,
		IP:       ip,
		Target:   fmt.Sprintf("%s (%s/%s)", task.Name, profile.Region, adTarget),
		Details:  finalMsg,
	})
	return SniperAttemptResult{OK: false, Code: res.Status, Message: finalMsg}
}

// SniperScheduler runs due OCI ARM sniper tasks concurrently in the background with per-task deduplication.
type SniperScheduler struct {
	store    *store.Store
	mu       sync.Mutex
	inFlight map[string]bool
}

func NewSniperScheduler(st *store.Store) *SniperScheduler {
	return &SniperScheduler{
		store:    st,
		inFlight: make(map[string]bool),
	}
}

// Start runs the background polling loop until ctx is cancelled.
func (s *SniperScheduler) Start(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sweep(ctx)
		}
	}
}

func (s *SniperScheduler) sweep(ctx context.Context) {
	now := time.Now().UTC()
	tasks := s.store.ListSniperTasks()
	for _, t := range tasks {
		if t.Status != "running" {
			continue
		}
		if t.NextAttemptAt != "" {
			if nextT, err := time.Parse(time.RFC3339, t.NextAttemptAt); err == nil && nextT.After(now) {
				continue
			}
		}
		s.mu.Lock()
		if s.inFlight[t.ID] {
			s.mu.Unlock()
			continue
		}
		s.inFlight[t.ID] = true
		s.mu.Unlock()

		taskID := t.ID
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.inFlight, taskID)
				s.mu.Unlock()
			}()
			runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			res := RunOciSniperAttempt(runCtx, s.store, taskID, "oci-sniper-scheduler", "127.0.0.1")
			if res.OK {
				slog.Info("OCI ARM Sniper allocated instance", "taskId", taskID, "message", res.Message)
			}
		}()
	}
}

// GenerateStandaloneOciScript renders a self-contained Bash or Python sniper script.
func GenerateStandaloneOciScript(profile store.StoredOciProfile, task store.StoredOciSniperTask, format string) SniperScriptOutput {
	ads := task.AvailabilityDomains
	if len(ads) == 0 {
		ads = profile.AvailabilityDomains
	}
	if isPlaceholderADList(ads) {
		ads = []string{}
	}
	safeName := regexp.MustCompile(`[^a-zA-Z0-9_-]`).ReplaceAllString(task.DisplayName, "-")
	if safeName == "" {
		safeName = "oci-arm"
	}

	if format == "python" {
		adsJSON, _ := json.Marshal(ads)
		script := fmt.Sprintf(`#!/usr/bin/env python3
"""
NetPulse Go Generated OCI ARM Instance Sniper (Python oci SDK)
Profile: %s (%s)
Task: %s
Install: pip install oci
"""
import random, time, oci

REGION = %q
COMPARTMENT_ID = %q
SUBNET_ID = %q
IMAGE_ID = %q
DISPLAY_NAME = %q
SHAPE = %q
OCPUS = %d
MEMORY_GB = %d
BOOT_GB = %d
SSH_PUBLIC_KEY = %q
AVAILABILITY_DOMAINS = %s
MIN_INTERVAL_SEC = %d
INITIAL_INTERVAL_SEC = %d
MAX_INTERVAL_SEC = %d
STEP_UP_429_SEC = %d
STEP_DOWN_OK_SEC = %d
JITTER_PCT = %d

def auto_discover(config):
    identity = oci.identity.IdentityClient(config)
    vnet = oci.core.VirtualNetworkClient(config)
    compute = oci.core.ComputeClient(config)
    comp_id = COMPARTMENT_ID or config["tenancy"]
    ads = list(AVAILABILITY_DOMAINS) or [ad.name for ad in identity.list_availability_domains(comp_id).data]
    subnet_id = SUBNET_ID
    if not subnet_id:
        subnets = vnet.list_subnets(comp_id).data
        pub = [s for s in subnets if not s.prohibit_public_ip_on_vnic]
        subnet_id = (pub or subnets)[0].id
    image_id = IMAGE_ID
    if not image_id:
        imgs = compute.list_images(comp_id, shape=SHAPE, sort_by="TIMECREATED", sort_order="DESC").data
        pref = next((i for i in imgs if "ubuntu" in i.display_name.lower() and "24.04" in i.display_name.lower()), imgs[0])
        image_id = pref.id
    return comp_id, ads, subnet_id, image_id

def main():
    cfg = oci.config.from_file("~/.oci/config", "DEFAULT")
    cfg["region"] = REGION
    comp_id, ads, subnet_id, image_id = auto_discover(cfg)
    compute = oci.core.ComputeClient(cfg)
    attempt, sleep_sec, ok_streak = 0, INITIAL_INTERVAL_SEC, 0
    while True:
        ad = ads[attempt %% len(ads)]
        attempt += 1
        try:
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=comp_id,
                availability_domain=ad,
                display_name=DISPLAY_NAME,
                shape=SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(ocpus=OCPUS, memory_in_gbs=MEMORY_GB) if SHAPE == "VM.Standard.A1.Flex" else None,
                create_vnic_details=oci.core.models.CreateVnicDetails(subnet_id=subnet_id, assign_public_ip=%s, assign_ipv6_ip=%s),
                source_details=oci.core.models.InstanceSourceViaImageDetails(image_id=image_id, boot_volume_size_in_gbs=BOOT_GB),
                metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY} if SSH_PUBLIC_KEY else {},
            )
            resp = compute.launch_instance(details)
            print(f"[SUCCESS] Allocated {resp.data.id} in {REGION}/{ad}")
            break
        except oci.exceptions.ServiceError as e:
            if e.status == 429:
                ok_streak = 0
                sleep_sec = min(MAX_INTERVAL_SEC, sleep_sec + STEP_UP_429_SEC)
            elif e.status == 400 and "limit" in (e.message or "").lower():
                print(f"[STOP] Service limit reached: {e.message}")
                break
            else:
                ok_streak += 1
                if ok_streak >= 2 and sleep_sec > MIN_INTERVAL_SEC:
                    sleep_sec = max(MIN_INTERVAL_SEC, sleep_sec - STEP_DOWN_OK_SEC)
                    ok_streak = 0
            wait = max(10, round(sleep_sec * (1 + random.uniform(-JITTER_PCT, JITTER_PCT) / 100.0)))
            print(f"[#{attempt} {ad}] HTTP {e.status}: {e.message} -> sleeping {wait}s")
            time.sleep(wait)

if __name__ == "__main__":
    main()
`,
			profile.Name, profile.Region, task.Name,
			profile.Region, profile.CompartmentOCID, profile.SubnetOCID, task.ImageOCID,
			task.DisplayName, task.Shape, task.OCPUs, task.MemoryInGBs, task.BootVolumeSizeInGBs,
			task.SSHPublicKey, string(adsJSON),
			nonZero(task.MinIntervalSeconds, 20), nonZero(task.IntervalSeconds, 30), nonZero(task.MaxIntervalSeconds, 120),
			nonZero(task.StepUp429Seconds, 15), nonZero(task.StepDownOkSeconds, 5), task.JitterPercent,
			pyBool(task.AssignPublicIP), pyBool(task.AssignIPv6),
		)
		return SniperScriptOutput{
			Filename: fmt.Sprintf("netpulse-oci-sniper-%s.py", safeName),
			Script:   script,
		}
	}

	shapeCfgFlag := ""
	if task.Shape == "VM.Standard.A1.Flex" {
		shapeCfgFlag = fmt.Sprintf(`--shape-config '{"ocpus":%d,"memoryInGBs":%d}'`, task.OCPUs, task.MemoryInGBs)
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
# NetPulse Go Generated OCI ARM Instance Sniper (OCI CLI)
# Profile: %s (%s) | Task: %s
set -euo pipefail

REGION=%q
COMPARTMENT_ID=%q
SUBNET_ID=%q
IMAGE_ID=%q
DISPLAY_NAME=%q
SHAPE=%q
BOOT_GB=%d
SLEEP_SEC=%d
MIN_SEC=%d
MAX_SEC=%d

if [ -z "$SUBNET_ID" ]; then
  SUBNET_ID=$(oci network subnet list --region "$REGION" --compartment-id "$COMPARTMENT_ID" --query 'data[?"prohibit-public-ip-on-vnic"==`+"`false`"+`].id | [0]' --raw-output)
fi
if [ -z "$IMAGE_ID" ]; then
  IMAGE_ID=$(oci compute image list --region "$REGION" --compartment-id "$COMPARTMENT_ID" --shape "$SHAPE" --sort-by TIMECREATED --sort-order DESC --query 'data[0].id' --raw-output)
fi

mapfile -t ADS < <(oci iam availability-domain list --region "$REGION" --compartment-id "$COMPARTMENT_ID" --query 'data[].name' --raw-output | tr -d '[]," ' | sed '/^$/d')
ATTEMPT=0
while true; do
  AD="${ADS[$((ATTEMPT %% ${#ADS[@]}))]}"
  ATTEMPT=$((ATTEMPT + 1))
  echo "[#$ATTEMPT] Launching $SHAPE in $REGION/$AD..."
  if oci compute instance launch \
    --region "$REGION" \
    --compartment-id "$COMPARTMENT_ID" \
    --availability-domain "$AD" \
    --display-name "$DISPLAY_NAME" \
    --shape "$SHAPE" %s \
    --subnet-id "$SUBNET_ID" \
    --image-id "$IMAGE_ID" \
    --boot-volume-size-in-gbs "$BOOT_GB" \
    --assign-public-ip %t; then
    echo "[SUCCESS] Instance allocated in $REGION/$AD!"
    exit 0
  fi
  sleep "$SLEEP_SEC"
done
`,
		profile.Name, profile.Region, task.Name,
		profile.Region, nonEmptyStr(profile.CompartmentOCID, profile.TenancyOCID),
		profile.SubnetOCID, task.ImageOCID, task.DisplayName, task.Shape,
		task.BootVolumeSizeInGBs, nonZero(task.IntervalSeconds, 30),
		nonZero(task.MinIntervalSeconds, 20), nonZero(task.MaxIntervalSeconds, 120),
		shapeCfgFlag, task.AssignPublicIP,
	)
	return SniperScriptOutput{
		Filename: fmt.Sprintf("netpulse-oci-sniper-%s.sh", safeName),
		Script:   script,
	}
}
