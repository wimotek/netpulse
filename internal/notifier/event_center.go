package notifier

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

// EventMetadata describes a supported system notification event.
type EventMetadata struct {
	Event           string `json:"event"`
	Category        string `json:"category"`
	Label           string `json:"label"`
	Description     string `json:"description"`
	DefaultSeverity string `json:"defaultSeverity"`
}

// EventCatalog lists all 15 built-in NetPulse system events.
var EventCatalog = []EventMetadata{
	{Event: "oci_sniper_success", Category: "cloud", Label: "OCI 抢占成功", Description: "OCI ARM 实例抢占成功时触发", DefaultSeverity: "success"},
	{Event: "oci_sniper_error", Category: "cloud", Label: "OCI 抢占异常", Description: "OCI 抢占任务遇到致命错误时触发", DefaultSeverity: "error"},
	{Event: "monitor_down", Category: "monitor", Label: "监控节点宕机", Description: "服务拨测连续失败达到阈值时触发", DefaultSeverity: "critical"},
	{Event: "monitor_recover", Category: "monitor", Label: "监控节点恢复", Description: "故障监控节点恢复正常时触发", DefaultSeverity: "success"},
	{Event: "dns_sync_fail", Category: "dns", Label: "DNS 同步失败", Description: "批量 DNS 更新或 IP 联动同步失败时触发", DefaultSeverity: "error"},
	{Event: "ip_changed", Category: "dns", Label: "公网 IP 变更", Description: "检测到主机公网 IPv4/IPv6 变更时触发", DefaultSeverity: "info"},
	{Event: "audit_prune", Category: "security", Label: "审计日志自动裁剪", Description: "审计日志达到容量上限自动裁剪时触发", DefaultSeverity: "info"},
	{Event: "security_lockout", Category: "security", Label: "安全锁定告警", Description: "暴力破解触发 IP 临时锁定时触发", DefaultSeverity: "warning"},
	{Event: "container_state", Category: "ops", Label: "容器状态变更", Description: "Docker 容器启停或异常退出时触发", DefaultSeverity: "warning"},
	{Event: "database_alert", Category: "ops", Label: "数据库运维告警", Description: "数据库连接或备份异常时触发", DefaultSeverity: "error"},
	{Event: "backup_completed", Category: "backup", Label: "系统备份完成", Description: "手动或定时系统备份归档完成时触发", DefaultSeverity: "success"},
	{Event: "backup_failed", Category: "backup", Label: "系统备份失败", Description: "定时或手动备份失败时触发", DefaultSeverity: "error"},
	{Event: "ssl_expiring", Category: "security", Label: "SSL 证书即将过期", Description: "HTTPS 站点或托管证书剩余天数低于告警阈值时触发", DefaultSeverity: "warning"},
	{Event: "website_alert", Category: "security", Label: "网站健康与异常告警", Description: "站点 HTTP 健康探活失败、响应异常或证书异常时触发", DefaultSeverity: "critical"},
	{Event: "host_resource_high", Category: "ops", Label: "主机资源过载", Description: "CPU/内存/磁盘使用率超过告警阈值时触发", DefaultSeverity: "warning"},
	{Event: "mcp_api_call", Category: "mcp", Label: "MCP 外部调用", Description: "AI Agent 通过 MCP 执行写操作时触发", DefaultSeverity: "info"},
}

// EmitInput describes an incoming system event for the Event Notification Center.
type EmitInput struct {
	Event      string
	Severity   string
	Title      string
	Message    string
	Source     string
	Actor      string
	IP         string
	ChannelIDs []string
}

func renderTemplate(tmpl string, vars map[string]string) string {
	out := tmpl
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

// EmitEvent processes rules, cooldowns, templating, channel dispatch, and timeline recording.
func (s *Service) EmitEvent(ctx context.Context, in EmitInput) store.SystemEventRecord {
	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)

	severity := strings.TrimSpace(in.Severity)
	if severity == "" {
		severity = "info"
		for _, meta := range EventCatalog {
			if meta.Event == in.Event {
				severity = meta.DefaultSeverity
				break
			}
		}
	}

	rules := s.store.ListEventRules()
	var matchedRules []store.SystemEventRule
	for _, r := range rules {
		if !r.Enabled || (r.Event != in.Event && r.Event != "*") {
			continue
		}
		if len(r.SeverityFilter) > 0 {
			okSev := false
			for _, sf := range r.SeverityFilter {
				if sf == severity {
					okSev = true
					break
				}
			}
			if !okSev {
				continue
			}
		}
		matchedRules = append(matchedRules, r)
	}

	// Determine suppression via rule cooldowns
	suppressed := false
	title := in.Title
	message := in.Message
	targetChannelSet := make(map[string]bool)
	for _, cid := range in.ChannelIDs {
		if strings.TrimSpace(cid) != "" {
			targetChannelSet[cid] = true
		}
	}

	vars := map[string]string{
		"title":    in.Title,
		"message":  in.Message,
		"source":   in.Source,
		"severity": severity,
		"event":    in.Event,
		"time":     nowISO,
	}

	activeRuleCount := 0
	for _, r := range matchedRules {
		if r.CooldownSeconds > 0 && r.LastTriggeredAt != "" {
			if lastT, err := time.Parse(time.RFC3339, r.LastTriggeredAt); err == nil {
				if now.Sub(lastT) < time.Duration(r.CooldownSeconds)*time.Second {
					suppressed = true
					continue
				}
			}
		}
		activeRuleCount++
		if r.TitleTemplate != "" {
			title = renderTemplate(r.TitleTemplate, vars)
		}
		if r.BodyTemplate != "" {
			message = renderTemplate(r.BodyTemplate, vars)
		}
		for _, cid := range r.ChannelIDs {
			if strings.TrimSpace(cid) != "" {
				targetChannelSet[cid] = true
			}
		}
		r.LastTriggeredAt = nowISO
		r.TriggerCount++
		r.UpdatedAt = nowISO
		_ = s.store.SaveEventRule(r)
	}

	rec := store.SystemEventRecord{
		ID:                   "evt-" + crypto.RandomHex(5),
		Event:                in.Event,
		Severity:             severity,
		Title:                title,
		Message:              message,
		Source:               in.Source,
		Actor:                in.Actor,
		IP:                   in.IP,
		NotifiedChannelIDs:   []string{},
		NotifiedChannelNames: []string{},
		CreatedAt:            nowISO,
	}

	if len(matchedRules) > 0 && activeRuleCount == 0 && suppressed {
		rec.DeliveryStatus = "suppressed"
		rec.DeliverySummary = "Suppressed by active event rule cooldown"
		s.store.AppendEventRecord(rec)
		return rec
	}

	channelIDs := make([]string, 0, len(targetChannelSet))
	for cid := range targetChannelSet {
		channelIDs = append(channelIDs, cid)
	}

	results := s.DispatchToChannels(ctx, Payload{
		Event:     in.Event,
		Title:     title,
		Message:   message,
		Severity:  severity,
		Source:    in.Source,
		Actor:     in.Actor,
		IP:        in.IP,
		Timestamp: nowISO,
	}, channelIDs)

	if len(results) == 0 {
		rec.DeliveryStatus = "no_channel"
		rec.DeliverySummary = "No enabled notification channel subscribed to this event"
		s.store.AppendEventRecord(rec)
		return rec
	}

	okCount := 0
	var summaryParts []string
	for _, r := range results {
		rec.NotifiedChannelIDs = append(rec.NotifiedChannelIDs, r.ChannelID)
		rec.NotifiedChannelNames = append(rec.NotifiedChannelNames, r.ChannelName)
		if r.OK {
			okCount++
			summaryParts = append(summaryParts, r.ChannelName+": OK")
		} else {
			summaryParts = append(summaryParts, fmt.Sprintf("%s: %s", r.ChannelName, r.Message))
		}
	}
	switch {
	case okCount == len(results):
		rec.DeliveryStatus = "sent"
	case okCount > 0:
		rec.DeliveryStatus = "partial"
	default:
		rec.DeliveryStatus = "failed"
	}
	rec.DeliverySummary = strings.Join(summaryParts, "; ")
	s.store.AppendEventRecord(rec)
	return rec
}

// EventCenterStats summarizes unread/unacknowledged counts and delivery totals.
func (s *Service) EventCenterStats() map[string]any {
	history := s.store.ListEventHistory()
	rules := s.store.ListEventRules()
	unacked := 0
	critical := 0
	sent := 0
	suppressed := 0
	for _, h := range history {
		if !h.Acknowledged {
			unacked++
		}
		if h.Severity == "critical" || h.Severity == "error" {
			critical++
		}
		if h.DeliveryStatus == "sent" || h.DeliveryStatus == "partial" {
			sent++
		}
		if h.DeliveryStatus == "suppressed" {
			suppressed++
		}
	}
	enabledRules := 0
	for _, r := range rules {
		if r.Enabled {
			enabledRules++
		}
	}
	return map[string]any{
		"totalEvents":     len(history),
		"unacknowledged":  unacked,
		"criticalOrError": critical,
		"deliveredCount":  sent,
		"suppressedCount": suppressed,
		"totalRules":      len(rules),
		"enabledRules":    enabledRules,
	}
}
