package run

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xxvcc/security-update-notify/internal/i18n"
)

var statusWords = map[string][2]string{
	"loaded":              {"已读取", "loaded"},
	"missing":             {"暂无记录", "no record"},
	"unreadable":          {"不可读", "unreadable"},
	"invalid":             {"无效", "invalid"},
	"fresh":               {"最近 36 小时内", "within 36 hours"},
	"stale":               {"已过期，超过 36 小时", "stale, over 36 hours old"},
	"clock_skew":          {"时间异常，记录位于未来", "clock mismatch, future record"},
	"silent":              {"无需通知", "silent"},
	"alert":               {"告警", "alert"},
	"ok":                  {"正常通知", "all-clear notification"},
	"recovery":            {"恢复通知", "recovery"},
	"update":              {"SUN 更新提醒", "SUN update notice"},
	"summary":             {"定期摘要", "scheduled summary"},
	"sent":                {"已发送", "sent"},
	"deduplicated":        {"重复提醒已抑制", "deduplicated"},
	"skipped":             {"未发送", "skipped"},
	"interrupted":         {"上次检查中断", "interrupted check"},
	"config_error":        {"配置错误", "configuration error"},
	"unsupported_backend": {"不支持的后端", "unsupported backend"},
	"state_error":         {"状态保存失败", "state write failed"},
	"send_failed":         {"投递失败", "delivery failed"},
	"sent_state_error":    {"已发送，状态保存失败", "sent, state write failed"},
	"restart_unknown":     {"重启检测未完成", "restart probe incomplete"},
	"pending_unknown":     {"待安装补丁查询未完成", "pending update query incomplete"},
	"eol_unknown":         {"无法确认系统支持周期", "support status unknown"},
	"update_unknown":      {"SUN 版本检查失败", "SUN version check failed"},
	"incomplete":          {"检查不完整", "incomplete check"},
	"failed":              {"检查失败", "check failed"},
	"reboot":              {"整机重启", "reboot"},
	"kernel":              {"内核更新需核对", "kernel update needs review"},
	"service_restart":     {"服务重启", "service restart"},
	"update_health":       {"自动更新机制异常", "automatic update issue"},
	"patch":               {"补丁维护异常", "patch maintenance issue"},
	"eol":                 {"系统支持到期", "end of support"},
}

func statusWord(lang i18n.Lang, code string) string {
	if text, ok := statusWords[code]; ok {
		return lang.Pick(text[0], text[1])
	}
	return lang.Pick("未知", "unknown")
}

func (s localStatus) render(lang i18n.Lang) string {
	var out strings.Builder
	pick := lang.Pick
	word := func(code string) string { return statusWord(lang, code) }
	unknown := word("unknown")
	timestamp := func(value *time.Time) string {
		if value == nil {
			return unknown
		}
		return value.Local().Format("2006-01-02 15:04:05 MST")
	}
	yesNo := func(value *bool) string {
		if value == nil {
			return unknown
		}
		if *value {
			return pick("是", "yes")
		}
		return pick("否", "no")
	}
	label := func(value string) string {
		if value == "" || value == "unknown" {
			return unknown
		}
		return value
	}
	displayChannel := func(name string) string {
		if name == "feishu" {
			return pick("飞书", "Feishu")
		}
		return "Telegram"
	}
	channels := make([]string, 0, len(s.Channels))
	for _, name := range s.Channels {
		channels = append(channels, displayChannel(name))
	}
	line := func(zh, en, value string) { fmt.Fprintf(&out, "%s  %s\n", pick(zh, en), value) }
	fmt.Fprintf(&out, "SUN %s · %s · %s\n", s.Version, pick("本机状态", "Local status"), timestamp(&s.ObservedAt))
	line("主机", "Host", label(s.Host)+" · "+label(s.OS)+" · "+label(s.Kernel))
	line("后端", "Backend", label(s.Backend))
	line("配置", "Configuration", word(s.Config))
	line("已配置渠道", "Configured channels", label(strings.Join(channels, pick("、", ", "))))
	line("SUN 定时器", "SUN timer", fmt.Sprintf(pick("启用 %s · 运行 %s · 下次 %s", "enabled %s · active %s · next %s"),
		yesNo(s.Timer.Enabled), yesNo(s.Timer.Active), timestamp(s.Timer.NextRun)))

	out.WriteByte('\n')
	line("历史检查", "Check history", word(s.HistoryState))
	h := s.History
	if h == nil {
		return out.String()
	}
	start := timestamp(&h.LastStarted)
	if h.Unfinished {
		start += pick("（尚未完成或已中断）", " (in progress or interrupted)")
	}
	line("最近开始", "Last started", start)
	line("最近完成", "Last completed", timestamp(h.LastCompleted))
	line("最近完整成功", "Last full success", timestamp(h.LastSuccess))
	failures := strconv.Itoa(h.ConsecutiveFailures)
	if h.FailureReason != "" {
		failures += " · " + word(h.FailureReason)
	}
	line("连续失败", "Consecutive failures", failures)
	if h.LastCompleted == nil {
		return out.String()
	}

	out.WriteByte('\n')
	out.WriteString(pick("上次已完成检查的结果（历史值）\n", "Last completed check (historical)\n"))
	if f := h.Check; f != nil {
		complete := pick("完整", "complete")
		if !f.Complete {
			complete = word("incomplete")
		}
		line("检查", "Check", f.Backend+" · "+complete)
		count := unknown
		if f.PendingSecurity != nil {
			count = strconv.Itoa(*f.PendingSecurity)
			if !f.PendingComplete {
				count = pick("至少 ", "at least ") + count
			}
		}
		line("待安装安全更新", "Pending security updates", count)
		line("整机重启", "Reboot required", yesNo(f.RebootRequired))
		line("服务重启", "Service restart", yesNo(f.ServiceRestart))
		risks := make([]string, 0, len(f.Risks))
		for _, risk := range f.Risks {
			risks = append(risks, word(risk))
		}
		if len(risks) == 0 {
			if f.Complete {
				risks = append(risks, pick("未发现", "none detected"))
			} else {
				risks = append(risks, unknown)
			}
		}
		line("已发现风险", "Risks detected", strings.Join(risks, pick("、", ", ")))
		if f.UpdateAvailable != nil {
			line("SUN 有可用更新", "SUN update available", yesNo(f.UpdateAvailable))
		}
	} else {
		line("检查结果", "Check result", unknown)
	}
	line("通知决策", "Notification decision", word(h.Decision))
	for _, name := range []string{"telegram", "feishu"} {
		ch, ok := h.Channels[name]
		if !ok && !slices.Contains(s.Channels, name) {
			continue
		}
		fmt.Fprintf(&out, "%s  %s\n", displayChannel(name), word(ch.Decision))
		line("  上次投递", "  Last result", word(ch.LastResult)+" · "+timestamp(ch.LastResultAt))
		if ch.LastDeliveredAt != nil && (ch.LastResultAt == nil || !ch.LastDeliveredAt.Equal(*ch.LastResultAt)) {
			line("  最近送达", "  Last delivered", timestamp(ch.LastDeliveredAt))
		}
	}
	return out.String()
}
