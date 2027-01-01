package cli

import (
	"errors"
	"fmt"
	"strings"
)

type notificationSetting string

const (
	reminderPolicy notificationSetting = "policy"
	dailyTime      notificationSetting = "time"
	recoveryNotice notificationSetting = "recovery"
)

func (m *menuCommand) notificationSettings() menuActionResult {
	m.say(m.out, "\n修改通知设置", "\nConfigure notifications")
	m.say(m.out, "  1) 修改通知平台及接收人", "  1) Change platforms and recipients")
	m.say(m.out, "  2) 修改提醒策略", "  2) Change reminder policy")
	m.say(m.out, "  3) 修改每日检查时间", "  3) Change daily check time")
	m.say(m.out, "  4) 修改恢复通知设置", "  4) Change recovery notifications")
	m.say(m.out, "  0) 返回", "  0) Back")
	for {
		fmt.Fprint(m.errOut, m.pick("请选择 [0-4]: ", "Select [0-4]: "))
		choice, state := m.readLine()
		if state == menuReadRetry {
			continue
		}
		if state == menuReadAbort {
			return menuActionResult{abort: true}
		}
		var setting notificationSetting
		switch choice {
		case "", "0":
			return menuActionResult{redraw: true}
		case "1":
			return m.runAction([]string{"configure", "notifications", "--lang", string(m.lang)}, true)
		case "2":
			setting = reminderPolicy
		case "3":
			setting = dailyTime
		case "4":
			setting = recoveryNotice
		default:
			m.say(m.errOut, "无效选择。", "Invalid choice.")
			continue
		}
		return menuActionResult{status: m.editSetting(setting), dispatched: true, exit: true}
	}
}

func (c *installCommand) promptRecovery(lang string, tiered, defaultYes bool) (string, error) {
	zh, en := "故障恢复后发送通知？", "Notify when an issue has been resolved?"
	if tiered {
		zh, en = "重要或紧急故障恢复后发送通知？", "Notify when an important or critical issue has been resolved?"
	}
	suffix := " [y/N]: "
	if defaultYes {
		suffix = " [Y/n]: "
	}
	yes, err := c.promptYesNo(lang, zh+suffix, en+suffix, defaultYes)
	if err != nil {
		return "", err
	}
	if yes {
		return "1", nil
	}
	return "0", nil
}

// This runs under the installer lock after transaction recovery. Keep the
// options sparse so a local edit does not replace an inherited setting.
func (c *installCommand) editNotificationSetting(api installerAPI, parsed *installArguments, current map[string]string) error {
	lang := parsed.lang
	mode := current["DEDUP_MODE"]
	switch mode {
	case "":
		mode = "daily"
	case "always":
		mode = "once"
	}
	switch c.setting {
	case reminderPolicy:
		interval := current["DEDUP_INTERVAL_DAYS"]
		c.say(c.console.out, lang, "当前提醒策略："+c.reminderLabel("zh", mode, interval),
			"Current reminder policy: "+c.reminderLabel("en", mode, interval))
		selected, err := c.promptDedupMode(lang, mode)
		if err != nil {
			return invalidCLI(err)
		}
		if selected != mode {
			parsed.config["DEDUP_MODE"] = selected
		}
		if selected == "interval" {
			days := "3"
			if mode == "interval" && positiveCLIInteger(interval) {
				days = interval
			}
			days, err = c.promptPositiveInteger(lang, "同一告警每 N 天重复提醒", "Repeat the same alert every N days", days)
			if err != nil {
				return invalidCLI(err)
			}
			if days != interval {
				parsed.config["DEDUP_INTERVAL_DAYS"] = days
			}
		}
	case dailyTime:
		existing, err := api.ReadExistingCheckTime()
		if err != nil {
			return err
		}
		if !validCLICheckTime(existing) {
			existing = ""
			c.say(c.console.out, lang, "无法确认当前检查时间。回车保留现有计划。", "Current check time is unknown. Press Enter to leave the schedule unchanged.")
		}
		value, err := c.promptCheckTime(lang, existing)
		if err != nil {
			return invalidCLI(err)
		}
		if value != existing {
			parsed.checkTime = value
		}
	case recoveryNotice:
		enabled := false
		switch strings.ToLower(current["NOTIFY_RECOVERY"]) {
		case "1", "yes", "true", "on":
			enabled = true
		}
		c.say(c.console.out, lang, "当前恢复通知："+c.toggleLabel("zh", enabled), "Recovery notifications: "+c.toggleLabel("en", enabled))
		value, err := c.promptRecovery(lang, mode == "tiered", enabled)
		if err != nil {
			return invalidCLI(err)
		}
		if (value == "1") != enabled {
			parsed.config["NOTIFY_RECOVERY"] = value
		}
	default:
		return invalidCLI(errors.New("unknown notification setting"))
	}
	if len(parsed.config) == 0 && parsed.checkTime == "" {
		return errConfigUnchanged
	}
	return nil
}
