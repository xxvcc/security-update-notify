// Package notify renders bilingual SUN messages for regular checks and tests.
package notify

import (
	"fmt"
	"strings"

	"github.com/xxvcc/security-update-notify/internal/i18n"
)

// Message 是渲染一条通知正文所需的全部显示数据（不含决策/hash 逻辑）。
type Message struct {
	Compact, Urgent            bool
	Notice                     string
	Severity                   string // info, normal, important, critical；空值沿用旧版格式
	SinceUnix                  int64  // 本轮问题首次发现时间
	ObservedUnix               int64  // 本次观测时间
	NextUnix                   int64  // 下次提醒或复查时间，0 表示不展示
	NextRecheck                bool   // 下次为主动复查
	Recovered                  bool   // 同时有其他重大问题解除
	Test                       bool
	HealthEnabled, HealthKnown bool
	EolEnabled, EolKnown       bool
	Alert                      bool // true=告警，false=OK
	Lang                       i18n.Lang
	Version                    string
	Host                       string
	IncludePublicIP            bool
	PublicIP                   string // PUBLIC_IP_VALUE
	OS                         string
	Backend                    string
	Kernel                     string
	Now                        string
	RebootRequired             bool
	RestartAttention           bool
	KernelAttention            bool
	RebootPkgs                 string // 空 -> 无/None
	RestartSummary             string // 原始 restart_summary（apt 真换行 / dnf 字面 \n）
	// 看门狗附加段（由 watchdog 产出；空则不出现）。
	HealthTxtZH, HealthTxtEN   string
	HealthAttention            bool
	PatchTxtZH, PatchTxtEN     string
	PatchAttention             bool
	UpdateTxtZH, UpdateTxtEN   string
	UpdateAvailable            bool
	PendingTxtZH, PendingTxtEN string
	PendingCount               int
	EolTxtZH, EolTxtEN         string
	EolAttention               bool
}

// Render 生成完整正文（无末尾换行）。
func Render(m Message) string {
	prefix := ""
	if m.Test {
		prefix = pick(m.Lang == i18n.EN, "【测试通知】请勿据此重启。\n", "[TEST] Do not reboot based on this message.\n")
	}
	if !m.Test && (m.Compact || m.Notice != "") {
		return m.compactText()
	}
	if m.Alert {
		return prefix + m.renderAlert()
	}
	if m.Test {
		return prefix + m.hostBlock() + m.extra()
	}
	return m.renderOK()
}

// compactText keeps the action visible even if the package manager emitted
// a long diagnostic. The full probe output remains available through doctor.
func (m Message) compactText() string {
	en := m.Lang == i18n.EN
	title, _ := checkCardPresentation(m, en)
	identity := m.Host + " · " + m.OS
	if m.IncludePublicIP {
		identity += " · " + m.PublicIP
	}
	if m.Compact && (m.Severity != "" || m.Recovered || m.Notice == "recovery" && m.SinceUnix > 0) {
		return m.reminderText(title, identity, en)
	}
	lines := []string{title}
	if m.UpdateAvailable {
		lines = append(lines, m.releaseLine(en))
	}
	lines = append(lines, identity)
	lines = m.appendRestartLines(lines, en)
	if m.Alert && (m.RebootRequired || m.RestartAttention || m.HealthAttention || m.EolAttention || m.PatchAttention) {
		lines = append(lines, m.recommendation())
	}
	if m.Notice != "" {
		lines = append(lines, fmt.Sprintf(pick(en, "待安装安全补丁 %d", "Pending security updates: %d"), m.PendingCount))
	}
	if s := strings.TrimSpace(m.extra()); s != "" {
		lines = append(lines, limitLines(s, 14))
	}
	if m.Alert && (m.HealthAttention || m.PatchAttention || m.RestartAttention || m.KernelAttention) {
		lines = append(lines, pick(en, "查看详情请运行 sudo security-update-notify doctor", "For details run sudo security-update-notify doctor"))
	}
	return strings.Join(lines, "\n")
}

func (m Message) appendRestartLines(lines []string, en bool) []string {
	if m.RebootRequired {
		lines = append(lines, pick(en, "需要整机重启", "Full reboot required"))
	}
	if m.KernelAttention {
		lines = append(lines, pick(en, "内核状态已变化，请核对重启需求", "Kernel change detected. Check whether a reboot is needed."))
	}
	if m.RestartAttention {
		lines = append(lines, pick(en, "有服务或进程需要重启", "Services or processes need restarting"))
	}
	return lines
}

// hostBlock 复刻 "主机/系统/后端/内核/时间" 段（含可选公网 IP 行），两种语言共用。
func (m Message) hostBlock() string {
	var b strings.Builder
	if m.Lang == i18n.EN {
		fmt.Fprintf(&b, "Host: %s", m.Host)
		if m.IncludePublicIP {
			fmt.Fprintf(&b, "\nPublic IP: %s", m.PublicIP)
		}
		fmt.Fprintf(&b, "\nOS: %s\nBackend: %s\nCurrent kernel: %s\nTime: %s", m.OS, m.Backend, m.Kernel, m.Now)
	} else {
		fmt.Fprintf(&b, "主机：%s", m.Host)
		if m.IncludePublicIP {
			fmt.Fprintf(&b, "\n公网 IP：%s", m.PublicIP)
		}
		fmt.Fprintf(&b, "\n系统：%s\n后端：%s\n当前内核：%s\n时间：%s", m.OS, m.Backend, m.Kernel, m.Now)
	}
	return b.String()
}

// extra 复刻 extra_zh/extra_en：机制异常 / 待装安全更新 / EOL 三段，各以 "\n\n" 前缀拼接。
func (m Message) extra() string {
	var b strings.Builder
	en := m.Lang == i18n.EN
	if m.HealthTxtZH != "" {
		if en {
			b.WriteString("\n\n⚠️ Automatic security-update mechanism problem:\n" + m.HealthTxtEN)
		} else {
			b.WriteString("\n\n⚠️ 自动安全更新机制异常：\n" + m.HealthTxtZH)
		}
	}
	if m.PatchTxtZH != "" {
		if en {
			b.WriteString("\n\n⚠️ Patch maintenance risk:\n" + m.PatchTxtEN)
		} else {
			b.WriteString("\n\n⚠️ 补丁维护风险：\n" + m.PatchTxtZH)
		}
	}
	if m.PendingTxtZH != "" {
		if en {
			b.WriteString("\n\n" + m.PendingTxtEN)
		} else {
			b.WriteString("\n\n" + m.PendingTxtZH)
		}
	}
	if m.EolTxtZH != "" {
		if en {
			b.WriteString("\n\n" + m.EolTxtEN)
		} else {
			b.WriteString("\n\n" + m.EolTxtZH)
		}
	}
	return b.String()
}

func (m Message) recommendation() string {
	en := m.Lang == i18n.EN
	switch {
	case m.Test:
		return pick(en, "这条消息仅用于验证通知。", "This message only tests notification delivery.")
	case m.RebootRequired:
		return pick(en, "请在维护窗口登录服务器，确认后执行 sudo reboot。", "During a maintenance window, confirm the reboot requirement before running sudo reboot.")
	case m.KernelAttention && m.RestartAttention:
		return pick(en, "请运行 sudo needrestart -b 核对内核和受影响的服务。", "Run sudo needrestart -b to review the kernel and affected services.")
	case m.KernelAttention:
		return pick(en, "请运行 sudo needrestart -b 核对内核和重启需求。", "Run sudo needrestart -b to review the kernel and restart requirements.")
	case m.RestartAttention:
		return pick(en, "请先评估并重启受影响的服务或进程。", "Review and restart the affected services or processes.")
	case m.UpdateAvailable && !m.HealthAttention && !m.PatchAttention && !m.EolAttention:
		return pick(en, "请按上面的说明升级 SUN。", "Follow the instructions above to upgrade SUN.")
	default:
		return pick(en, "请核对上述检查结果并处理异常。", "Review the findings above and address the reported issues.")
	}
}

// A version is recorded once per recipient, so keep it ahead of diagnostics
// that may be truncated by the transport or the compact line limit.
func (m Message) releaseLine(en bool) string {
	return "⬆️ " + pick(en, m.UpdateTxtZH, m.UpdateTxtEN)
}

func (m Message) renderAlert() string {
	release := ""
	if m.UpdateAvailable {
		release = m.releaseLine(m.Lang == i18n.EN) + "\n\n"
	}
	pkgs := m.RebootPkgs
	rs := formatRestartSummary(m.Lang, m.Backend, m.RestartSummary, m.RebootRequired)
	rs = limitLines(rs, 80)
	if m.Lang == i18n.EN {
		if pkgs == "" {
			pkgs = "None"
		}
		rebootText := "Not required for now"
		if m.KernelAttention {
			rebootText = "Review kernel status"
		}
		if m.RebootRequired {
			rebootText = "Required"
		}
		return "⚠️ Security update action required\n\n" + release + m.hostBlock() +
			"\n\nFull reboot: " + rebootText +
			"\nRelated packages/security updates:\n" + pkgs +
			"\n\nRestart detection summary:\n" + rs + m.extra() +
			"\n\nRecommendation: " + m.recommendation()
	}
	if pkgs == "" {
		pkgs = "无"
	}
	rebootText := "暂不需要"
	if m.KernelAttention {
		rebootText = "请核对内核状态"
	}
	if m.RebootRequired {
		rebootText = "需要"
	}
	return "⚠️ 安全更新后需要处理\n\n" + release + m.hostBlock() +
		"\n\n整机重启：" + rebootText +
		"\n相关包/安全更新：\n" + pkgs +
		"\n\n重启检测摘要：\n" + rs + m.extra() +
		"\n\n建议：" + m.recommendation()
}

func (m Message) renderOK() string {
	if m.Lang == i18n.EN {
		return "✅ Security update check OK\n\n" + m.hostBlock() +
			"\n\nNo reboot or service/process restart requiring attention was detected." + m.extra()
	}
	return "✅ 安全更新检查正常\n\n" + m.hostBlock() +
		"\n\n没有发现整机重启或服务/进程重启需要关注的问题。" + m.extra()
}

// limitLines 复刻 `sed -n '1,Np'`：只保留前 n 行。
func limitLines(s string, n int) string {
	if s == "" {
		return s
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
