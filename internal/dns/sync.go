package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

// RecordSyncResult mirrors DnsRecordSyncResult in server/services/dnsSync.ts.
type RecordSyncResult struct {
	RecordType string `json:"recordType"` // A | AAAA
	FQDN       string `json:"fqdn"`
	Address    string `json:"address"`
	OK         bool   `json:"ok"`
	DryRun     bool   `json:"dryRun"`
	Message    string `json:"message"`
}

// RuleSyncReport mirrors DnsRuleSyncReport in server/services/dnsSync.ts.
type RuleSyncReport struct {
	RuleID       string             `json:"ruleId"`
	RuleName     string             `json:"ruleName"`
	ProviderType string             `json:"providerType"`
	Status       string             `json:"status"` // synced | partial | failed | dry_run
	Results      []RecordSyncResult `json:"results"`
	Timestamp    string             `json:"timestamp"`
}

func syncSingleRecord(
	ctx context.Context,
	provider store.StoredDnsProvider,
	secrets store.DnsProviderSecrets,
	rule *store.DnsSyncRule,
	recordType string,
	subRecordName string,
	address string,
	proxied bool,
) RecordSyncResult {
	baseDomain := strings.TrimSpace(rule.Domain)
	if baseDomain == "" {
		baseDomain = strings.TrimSpace(provider.Domain)
	}
	fqdn := BuildFQDN(subRecordName, baseDomain)

	ip := net.ParseIP(address)
	if recordType == "A" && (ip == nil || ip.To4() == nil) {
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: false, DryRun: rule.DryRun, Message: "Invalid IPv4 syntax"}
	}
	if recordType == "AAAA" && (ip == nil || ip.To4() != nil) {
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: false, DryRun: rule.DryRun, Message: "Invalid IPv6 syntax"}
	}

	hasSecret := strings.TrimSpace(secrets.Secret) != ""
	if provider.Type == "webhook" {
		hasSecret = strings.TrimSpace(provider.EndpointURL) != ""
	}
	if rule.DryRun || !hasSecret {
		msg := fmt.Sprintf("Dry-run validated (%s %s -> %s)", provider.Type, recordType, address)
		if !hasSecret {
			msg = fmt.Sprintf("Dry-run validated (%s: no API secret configured yet)", provider.Type)
		}
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: true, DryRun: true, Message: msg}
	}

	switch provider.Type {
	case "cloudflare":
		zoneID := nonEmptyStr(rule.ResolvedZoneID, provider.ZoneID)
		if zoneID == "" {
			z, _, err := ResolveCloudflareZoneID(ctx, secrets.Secret, baseDomain, provider.ZoneID, provider.AccountEmail)
			if err != nil || z == "" {
				errMsg := "Unable to auto-resolve Cloudflare Zone ID"
				if err != nil {
					errMsg = err.Error()
				}
				return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: false, DryRun: false, Message: errMsg}
			}
			zoneID = z
			rule.ResolvedZoneID = z
		}
		multiSame := recordType == "AAAA" && rule.IPv6Mode == "round_robin"
		ok, msg := upsertCloudflareRecord(ctx, secrets.Secret, provider.AccountEmail, zoneID, recordType, fqdn, address, rule.TTL, proxied, multiSame)
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	case "tencent", "dnspod":
		var ok bool
		var msg string
		if isTencentTC3Creds(provider.Type, secrets) {
			ok, msg = upsertTencentRecord(ctx, secrets, baseDomain, subRecordName, recordType, address, rule.TTL, rule.Line)
		} else {
			ok, msg = upsertDnspodRecord(ctx, secrets, baseDomain, subRecordName, recordType, address, rule.TTL, rule.Line)
		}
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	case "aliyun":
		ok, msg := upsertAliyunRecord(ctx, secrets, baseDomain, subRecordName, recordType, address, rule.TTL, rule.Line)
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	case "porkbun":
		ok, msg := upsertPorkbunRecord(ctx, secrets, baseDomain, subRecordName, recordType, address, rule.TTL)
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	case "route53":
		zID, err := resolveRoute53ZoneID(ctx, secrets, baseDomain, nonEmptyStr(rule.ResolvedZoneID, provider.ZoneID))
		if err != nil {
			return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: false, DryRun: false, Message: err.Error()}
		}
		rule.ResolvedZoneID = zID
		ok, msg := route53ChangeRecord(ctx, secrets, zID, "UPSERT", fqdn, recordType, address, rule.TTL)
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	case "huawei":
		ok, msg := upsertHuaweiRecord(ctx, secrets, nonEmptyStr(rule.ResolvedZoneID, provider.ZoneID), baseDomain, fqdn, recordType, address, rule.TTL)
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	case "namecheap":
		ok, msg := upsertNamecheapRecord(ctx, secrets, baseDomain, subRecordName, recordType, address)
		dry := recordType != "A"
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: dry, Message: msg}

	case "webhook":
		ok, msg := dispatchWebhook(ctx, provider.EndpointURL, secrets.Secret, map[string]any{
			"domain":    baseDomain,
			"fqdn":      fqdn,
			"type":      recordType,
			"address":   address,
			"ttl":       rule.TTL,
			"proxied":   proxied,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return RecordSyncResult{RecordType: recordType, FQDN: fqdn, Address: address, OK: ok, DryRun: false, Message: msg}

	default:
		return RecordSyncResult{
			RecordType: recordType,
			FQDN:       fqdn,
			Address:    address,
			OK:         true,
			DryRun:     true,
			Message:    fmt.Sprintf("%s batch payload verified (%s %s -> %s)", strings.ToUpper(provider.Type), recordType, fqdn, address),
		}
	}
}

// ExecuteDnsSyncRule executes a DNS sync rule across IPv4 and all enabled IPv6 targets, persists status, and logs audit.
func ExecuteDnsSyncRule(ctx context.Context, st *store.Store, ruleID, actor, ip string) *RuleSyncReport {
	rule, ok := st.GetDnsRule(ruleID)
	if !ok {
		return nil
	}

	now := time.Now().UTC().Format(time.RFC3339)
	provider, foundProv := st.GetDnsProvider(rule.ProviderID)
	if !foundProv {
		_, _ = st.UpdateDnsRule(rule.ID, func(r *store.DnsSyncRule) error {
			r.LastStatus = "failed"
			r.LastMessage = "DNS provider not found"
			r.LastSyncedAt = now
			return nil
		})
		return nil
	}

	secrets := st.GetDnsProviderSecrets(provider.ID)
	results := make([]RecordSyncResult, 0)

	ipv4ToSync := strings.TrimSpace(rule.IPv4Address)
	if rule.SyncIPv4 && rule.IPv4Source == "cloud_host" && rule.LinkedHostID != "" {
		if host, hOk := st.GetCloudHost(rule.LinkedHostID); hOk && strings.TrimSpace(host.IPv4) != "" {
			ipv4ToSync = strings.TrimSpace(host.IPv4)
			rule.IPv4Address = ipv4ToSync
		}
	} else if rule.SyncIPv4 && rule.IPv4Source == "auto_public" {
		detected := DetectPublicIPs(ctx, st)
		if detected.IPv4 != nil && strings.TrimSpace(*detected.IPv4) != "" {
			ipv4ToSync = strings.TrimSpace(*detected.IPv4)
			rule.IPv4Address = ipv4ToSync
		}
	}

	if rule.SyncIPv4 && ipv4ToSync != "" {
		res := syncSingleRecord(ctx, provider, secrets, &rule, "A", rule.RecordName, ipv4ToSync, rule.Proxied)
		results = append(results, res)
	}

	if rule.SyncIPv6 {
		for i := range rule.IPv6Targets {
			t := &rule.IPv6Targets[i]
			addr := strings.TrimSpace(t.Address)
			if !t.Enabled || addr == "" {
				continue
			}
			subName := rule.RecordName
			if rule.IPv6Mode != "round_robin" && strings.TrimSpace(t.RecordName) != "" {
				subName = strings.TrimSpace(t.RecordName)
			}
			prox := rule.Proxied
			if t.Proxied != nil {
				prox = *t.Proxied
			}
			res := syncSingleRecord(ctx, provider, secrets, &rule, "AAAA", subName, addr, prox)
			t.LastSyncedAt = now
			if res.OK {
				if res.DryRun {
					t.LastStatus = "dry_run"
				} else {
					t.LastStatus = "synced"
				}
			} else {
				t.LastStatus = "failed"
			}
			t.LastMessage = res.Message
			results = append(results, res)
		}
	}

	successCount := 0
	dryRunCount := 0
	detailParts := make([]string, 0, len(results))
	for _, r := range results {
		if r.OK {
			successCount++
		}
		if r.DryRun {
			dryRunCount++
		}
		flag := "ERR"
		if r.OK {
			flag = "OK"
		}
		detailParts = append(detailParts, fmt.Sprintf("%s:%s=%s", r.RecordType, r.Address, flag))
	}

	status := "synced"
	switch {
	case len(results) == 0 || successCount == 0:
		status = "failed"
	case successCount < len(results):
		status = "partial"
	case dryRunCount == len(results):
		status = "dry_run"
	}

	lastMsg := "No enabled IPv4/IPv6 targets to sync"
	if len(results) > 0 {
		mode := "live"
		if dryRunCount > 0 {
			mode = "dry-run"
		}
		lastMsg = fmt.Sprintf("%d/%d records processed (%s)", successCount, len(results), mode)
	}

	_, _ = st.UpdateDnsRule(rule.ID, func(r *store.DnsSyncRule) error {
		r.ResolvedZoneID = rule.ResolvedZoneID
		r.IPv4Address = rule.IPv4Address
		r.IPv6Targets = rule.IPv6Targets
		r.LastSyncedAt = now
		r.LastStatus = status
		r.LastMessage = lastMsg
		return nil
	})

	sev := "success"
	if status == "failed" {
		sev = "error"
	} else if status == "partial" {
		sev = "warning"
	}
	st.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: sev,
		Action:   "DNS_BATCH_SYNC",
		Actor:    actor,
		IP:       ip,
		Target:   fmt.Sprintf("%s (%s)", rule.Name, provider.Type),
		Details:  fmt.Sprintf("%s | %s", lastMsg, strings.Join(detailParts, ", ")),
	})

	return &RuleSyncReport{
		RuleID:       rule.ID,
		RuleName:     rule.Name,
		ProviderType: provider.Type,
		Status:       status,
		Results:      results,
		Timestamp:    now,
	}
}

// ============================================================================
// Pull Filter Policy Engine (Mutually Exclusive Whitelist/Blacklist + Glob Matcher)
// ============================================================================

// CreateEmptyPullPolicy returns a clean no-filter policy.
func CreateEmptyPullPolicy() store.DnsPullPolicy {
	return store.DnsPullPolicy{
		FilterMode:        "none",
		Patterns:          []string{},
		WhitelistPatterns: []string{},
		BlacklistPatterns: []string{},
		RecordTypes:       []string{},
	}
}

// ParsePatternList parses an array of strings or delimited text into up to 200 lowercase unique patterns.
func ParsePatternList(raw any) []string {
	var items []string
	switch v := raw.(type) {
	case []any:
		for _, elem := range v {
			items = append(items, fmt.Sprint(elem))
		}
	case []string:
		items = append(items, v...)
	case string:
		replacer := strings.NewReplacer("\r\n", "\n", ",", "\n", ";", "\n")
		items = strings.Split(replacer.Replace(v), "\n")
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, item := range items {
		p := strings.ToLower(strings.TrimSpace(item))
		if len(p) == 0 || len(p) > 253 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

// ResolvePolicyLists extracts the effective whitelist or blacklist slice from a policy.
func ResolvePolicyLists(pol store.DnsPullPolicy) (whitelist, blacklist []string) {
	switch pol.FilterMode {
	case "whitelist":
		if len(pol.WhitelistPatterns) > 0 {
			return pol.WhitelistPatterns, []string{}
		}
		return nonNilStrings(pol.Patterns), []string{}
	case "blacklist":
		if len(pol.BlacklistPatterns) > 0 {
			return []string{}, pol.BlacklistPatterns
		}
		return []string{}, nonNilStrings(pol.Patterns)
	default:
		if len(pol.WhitelistPatterns) > 0 {
			return pol.WhitelistPatterns, []string{}
		}
		if len(pol.BlacklistPatterns) > 0 {
			return []string{}, pol.BlacklistPatterns
		}
		return []string{}, []string{}
	}
}

// SanitizeDnsPullPolicy normalizes untrusted JSON policy input while enforcing mutually exclusive whitelist/blacklist.
func SanitizeDnsPullPolicy(obj map[string]any, fallback *store.DnsPullPolicy) store.DnsPullPolicy {
	var fbWL, fbBL []string
	var fbMode string
	var fbPatterns, fbTypes []string
	if fallback != nil {
		fbWL, fbBL = ResolvePolicyLists(*fallback)
		fbMode = fallback.FilterMode
		fbPatterns = fallback.Patterns
		fbTypes = fallback.RecordTypes
	}

	_, hasWL := obj["whitelistPatterns"]
	_, hasBL := obj["blacklistPatterns"]
	hasNewFields := hasWL || hasBL

	modeRaw := strings.ToLower(strings.TrimSpace(nonEmptyStr(asString(obj["filterMode"]), nonEmptyStr(fbMode, "none"))))
	_, hasExplicitMode := obj["filterMode"]
	explicitMode := ""
	if hasExplicitMode {
		if modeRaw == "whitelist" || modeRaw == "blacklist" {
			explicitMode = modeRaw
		} else {
			explicitMode = "none"
		}
	}

	whitelist := []string{}
	blacklist := []string{}
	filterMode := "none"
	patterns := []string{}

	if hasNewFields {
		wl := fbWL
		if hasWL {
			wl = ParsePatternList(obj["whitelistPatterns"])
		}
		bl := fbBL
		if hasBL {
			bl = ParsePatternList(obj["blacklistPatterns"])
		}
		switch {
		case explicitMode == "whitelist":
			whitelist = wl
		case explicitMode == "blacklist":
			blacklist = bl
		case explicitMode == "none":
			// both empty
		case len(wl) > 0:
			whitelist = wl
		case len(bl) > 0:
			blacklist = bl
		}
		if len(whitelist) > 0 {
			filterMode = "whitelist"
			patterns = whitelist
		} else if len(blacklist) > 0 {
			filterMode = "blacklist"
			patterns = blacklist
		}
	} else {
		if modeRaw == "whitelist" || modeRaw == "blacklist" {
			filterMode = modeRaw
		}
		if rawPat, ok := obj["patterns"]; ok {
			patterns = ParsePatternList(rawPat)
		} else {
			patterns = nonNilStrings(fbPatterns)
		}
		if len(patterns) == 0 {
			filterMode = "none"
		}
		if filterMode == "whitelist" {
			whitelist = patterns
		} else if filterMode == "blacklist" {
			blacklist = patterns
		}
	}

	rawTypesInput := fbTypes
	if rawT, ok := obj["recordTypes"]; ok {
		rawTypesInput = ParsePatternList(rawT)
	}
	seenType := make(map[string]struct{})
	recTypes := make([]string, 0)
	for _, t := range rawTypesInput {
		upper := strings.ToUpper(strings.TrimSpace(t))
		if !IsAllowedRecordType(upper) {
			continue
		}
		if _, dup := seenType[upper]; dup {
			continue
		}
		seenType[upper] = struct{}{}
		recTypes = append(recTypes, upper)
	}

	return store.DnsPullPolicy{
		FilterMode:        filterMode,
		Patterns:          patterns,
		WhitelistPatterns: whitelist,
		BlacklistPatterns: blacklist,
		RecordTypes:       recTypes,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339),
	}
}

// MatchesWildcardPattern performs ReDoS-free linear wildcard matching (case-insensitive, supports '*' and domain suffix matching).
func MatchesWildcardPattern(candidate, pattern string) bool {
	c := strings.ToLower(strings.TrimSpace(candidate))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if c == "" || p == "" {
		return false
	}
	if c == p {
		return true
	}
	if !strings.Contains(p, "*") {
		return c == p || strings.HasSuffix(c, "."+p)
	}
	return globMatch(c, p)
}

func globMatch(s, p string) bool {
	si, pi := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(p) && p[pi] == s[si] {
			si++
			pi++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// RecordMatchesPolicy checks if a pulled DNS record passes recordType and whitelist/blacklist rules.
func RecordMatchesPolicy(rec PulledDnsRecord, policy store.DnsPullPolicy) bool {
	if len(policy.RecordTypes) > 0 {
		allowed := false
		for _, rt := range policy.RecordTypes {
			if strings.EqualFold(rt, rec.Type) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	wl, bl := ResolvePolicyLists(policy)
	candidates := []string{rec.Domain, rec.FQDN, rec.Name}

	if len(wl) > 0 {
		for _, pat := range wl {
			for _, cand := range candidates {
				if MatchesWildcardPattern(cand, pat) {
					return true
				}
			}
		}
		return false
	}
	if len(bl) > 0 {
		for _, pat := range bl {
			for _, cand := range candidates {
				if MatchesWildcardPattern(cand, pat) {
					return false
				}
			}
		}
	}
	return true
}

// SummarizePullPolicy produces a human-readable summary string matching server.ts.
func SummarizePullPolicy(policy store.DnsPullPolicy) string {
	parts := make([]string, 0, 2)
	wl, bl := ResolvePolicyLists(policy)
	if len(policy.RecordTypes) > 0 {
		parts = append(parts, "类型: "+strings.Join(policy.RecordTypes, "/"))
	}
	if len(wl) > 0 {
		parts = append(parts, fmt.Sprintf("白名单 (%d 项)", len(wl)))
	} else if len(bl) > 0 {
		parts = append(parts, fmt.Sprintf("黑名单 (%d 项)", len(bl)))
	}
	if len(parts) == 0 {
		return "无过滤（全量拉取）"
	}
	return strings.Join(parts, " · ")
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
