package notify

import (
	"fmt"
	"strings"

	"github.com/xxvcc/security-update-notify/internal/textsafe"
)

// Use the observation and actual per-recipient deadline. Rendering must not
// read the wall clock or guess when the reminder policy will fire.
func (m Message) reminderTiming(en bool) string {
	if m.ObservedUnix <= 0 || m.Severity == "info" && m.Notice != "recovery" {
		return ""
	}
	var parts []string
	if m.SinceUnix > 0 && m.SinceUnix < m.ObservedUnix {
		prefix := pick(en, "已持续 ", "Ongoing for ")
		if m.Notice == "recovery" {
			prefix = pick(en, "此前持续 ", "Lasted ")
		}
		parts = append(parts, prefix+timeSpan(m.ObservedUnix-m.SinceUnix, en))
	} else if m.SinceUnix == m.ObservedUnix && m.Notice != "recovery" {
		parts = append(parts, pick(en, "首次发现", "First detected now"))
	}
	if m.Notice != "recovery" && m.NextUnix > m.ObservedUnix {
		next := pick(en, "下次提醒预计在 %s后", "Next reminder in %s")
		if m.NextRecheck || m.Severity == "critical" {
			next = pick(en, "下次复查预计在 %s后", "Next recheck in %s")
		}
		parts = append(parts, fmt.Sprintf(next, timeSpan(m.NextUnix-m.ObservedUnix, en)))
	}
	return strings.Join(parts, " · ")
}

func timeSpan(seconds int64, en bool) string {
	if seconds < 60 {
		return pick(en, "不到 1 分钟", "less than a minute")
	}
	var parts []string
	for _, unit := range []struct {
		size        int64
		zh, english string
	}{{86400, "天", "day"}, {3600, "小时", "hour"}, {60, "分钟", "minute"}} {
		n := seconds / unit.size
		seconds %= unit.size
		if n == 0 {
			continue
		}
		name := pick(en, unit.zh, unit.english)
		if en && n != 1 {
			name += "s"
		}
		parts = append(parts, fmt.Sprintf("%d %s", n, name))
	}
	return strings.Join(parts, " ")
}

// Keep actions, recovery and one-off SUN notices ahead of verbose diagnostics.
// Recovery-only notices must not repeat another incident before it is due.
func (m Message) reminderText(title, identity string, en bool) string {
	lines := []string{title, limitCardText(textsafe.SingleLine(identity), 512, en)}
	if timing := m.reminderTiming(en); timing != "" {
		lines = append(lines, timing)
	}
	if m.Notice == "recovery" {
		if m.Recovered {
			lines = append(lines, pick(en, "运行 sudo security-update-notify status 查看待处理事项。", "Run sudo security-update-notify status to review outstanding issues."))
		}
	} else {
		if m.Recovered {
			lines = append(lines, pick(en, "另有重大告警已解除。", "A separate high-priority alert was resolved."))
		}
		lines = m.appendRestartLines(lines, en)
		if m.Alert && (m.HealthAttention || m.PatchAttention) {
			lines = append(lines, pick(en, "运行 sudo security-update-notify doctor 核对更新状态。", "Run sudo security-update-notify doctor to check update status."))
		}
		if m.Alert && (m.RebootRequired || m.RestartAttention || m.KernelAttention) {
			lines = append(lines, m.recommendation())
		}
		if m.Alert && m.EolAttention && pick(en, m.EolTxtZH, m.EolTxtEN) == "" {
			lines = append(lines, pick(en, "请尽快升级到仍受支持的发行版。", "Plan an upgrade to a supported release."))
		}
	}
	if m.UpdateAvailable {
		lines = append(lines, m.releaseLine(en))
	}
	if m.Notice != "recovery" {
		pending := pick(en, m.PendingTxtZH, m.PendingTxtEN)
		if m.Notice == "summary" && pending == "" && (m.HealthKnown || m.PendingCount > 0) {
			pending = fmt.Sprintf(pick(en, "待安装安全更新：%d 个", "Pending security updates: %d"), m.PendingCount)
		}
		var details []string
		for _, s := range []string{
			pick(en, m.EolTxtZH, m.EolTxtEN), pick(en, m.HealthTxtZH, m.HealthTxtEN),
			pick(en, m.PatchTxtZH, m.PatchTxtEN), pending,
		} {
			if s = strings.TrimSpace(s); s != "" {
				details = append(details, s)
			}
		}
		if len(details) > 0 {
			lines = append(lines, limitLines(strings.Join(details, "\n"), 14))
		}
	}
	return limitCardText(strings.Join(lines, "\n"), 3000, en)
}
