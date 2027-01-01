package cli

import (
	"fmt"
	"strings"

	"github.com/xxvcc/security-update-notify/internal/installer"
	"github.com/xxvcc/security-update-notify/internal/version"
)

func (c *installCommand) reminderLabel(lang, mode, days string) string {
	switch mode {
	case "once", "always":
		return c.pick(lang, "仅一次", "Once")
	case "daily":
		return c.pick(lang, "每天一次", "Daily")
	case "interval":
		if positiveCLIInteger(days) {
			return c.pick(lang, "每 "+days+" 天一次", "Every "+days+" days")
		}
	case "tiered":
		return c.pick(lang, "智能分级提醒", "Smart reminders by severity")
	}
	return c.pick(lang, "未知", "Unknown")
}

func (c *installCommand) toggleLabel(lang string, enabled bool) string {
	if enabled {
		return c.pick(lang, "已开启", "On")
	}
	return c.pick(lang, "已关闭", "Off")
}

func (c *installCommand) printInstallSummary(lang string, result installer.Result) {
	s := result.Summary
	if s.ReminderMode == "" {
		return
	}
	c.say(c.console.out, lang, "安装摘要", "Installation summary")
	line := func(zh, en, value string) {
		fmt.Fprintf(c.console.out, "  %s  %s\n", c.pick(lang, zh, en), safeCLIText(value))
	}
	policy := func(state installer.PolicyState) string {
		if state == installer.PolicyUnknown {
			return c.pick(lang, "未确认，请检查系统策略", "Unconfirmed. Check the system policy.")
		}
		return c.toggleLabel(lang, state == installer.PolicyEnabled)
	}
	line("自动安全更新", "Automatic security updates", policy(s.SecurityUpdates))
	line("自动重启", "Automatic reboot", policy(s.AutomaticReboot))
	line("每日例行检查", "Daily check", s.CheckTime+c.pick(lang, "（服务器本地时间）", " (server local time)"))
	var platforms []string
	if selectedCLIChannel(s.Channels, "telegram") {
		platforms = append(platforms, "Telegram")
	}
	if selectedCLIChannel(s.Channels, "feishu") {
		platforms = append(platforms, c.pick(lang, "飞书", "Feishu"))
	}
	line("通知平台", "Notification platforms", strings.Join(platforms, " + "))
	line("提醒策略", "Reminder policy", c.reminderLabel(lang, s.ReminderMode, s.IntervalDays))
	recovery := c.toggleLabel(lang, s.Recovery)
	if s.Recovery && s.ReminderMode == "tiered" {
		recovery += c.pick(lang, "（重要或紧急故障）", " (important or critical issues)")
	}
	line("恢复通知", "Recovery notifications", recovery)
	check := c.pick(lang, "已跳过", "Skipped")
	if d := result.PostInstallDoctor; d != nil {
		check = c.pick(lang, "通过", "Passed")
		if d.Code != 0 || d.Err != nil || commandOutputTruncated(d) {
			check = c.pick(lang, "未完全通过，请查看上方诊断", "Did not fully pass. See the diagnostics above.")
		}
	}
	line("安装后自检", "Post-install check", check)
	timer := c.pick(lang, "未确认，请用 security-update-notify status 查看", "Unconfirmed. Check with security-update-notify status.")
	if s.TimerEnabled != installer.PolicyUnknown && s.TimerActive != installer.PolicyUnknown {
		timer = c.pick(lang, "未启用", "Disabled")
		if s.TimerEnabled == installer.PolicyEnabled {
			timer = c.pick(lang, "已启用", "Enabled")
		}
		if s.TimerActive == installer.PolicyEnabled {
			timer += c.pick(lang, "，运行中", " and active")
		} else {
			timer += c.pick(lang, "，未运行", " and inactive")
		}
	}
	line("SUN 定时器", "SUN timer", timer)
	menu := "sun"
	if len(result.Warnings) != 0 {
		menu = "security-update-notify menu"
	}
	c.say(c.console.out, lang, "输入 "+menu+" 打开管理菜单。", "Run "+menu+" to open the menu.")
	if result.Upgrade && version.IsNewer(result.PreviousVersion, c.runtimeVersion) && s.ReminderMode != "tiered" {
		c.say(c.console.out, lang,
			"已保留原提醒策略。如需智能分级提醒，请选择 "+menu+" → 修改通知设置 → 修改提醒策略。",
			"Your reminder policy was preserved. To use smart reminders, choose "+menu+" → Configure notifications → Change reminder policy.")
	}
}
