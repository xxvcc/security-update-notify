package cli

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/installer"
)

func TestInstallReminderChoices(t *testing.T) {
	for _, tc := range []struct {
		name, input, mode, interval, recovery string
		args                                  []string
	}{
		{"smart defaults", "\n\n\n", "tiered", "", "1", nil},
		{"disable recovery", "\n4\nn\n", "tiered", "", "0", nil},
		{"explicit off", "\n4\n", "tiered", "", "0", []string{"--notify-recovery", "0"}},
		{"once confirmed", "\n1\ny\n", "once", "", "", nil},
		{"once declined", "\n1\n\n2\n", "daily", "", "", nil},
		{"daily", "\n2\n", "daily", "", "", nil},
		{"interval", "\n3\n2147483648\n\n", "interval", "3", "", nil},
		{"noninteractive default", "", "tiered", "", "1", []string{"--non-interactive"}},
		{"noninteractive explicit off", "", "tiered", "", "0", []string{"--non-interactive", "--notify-recovery", "0"}},
		{"noninteractive daily", "", "daily", "", "", []string{"--non-interactive", "--dedup-mode", "daily"}},
		{"noninteractive once", "", "once", "", "", []string{"--non-interactive", "--dedup-mode", "once"}},
		{"env override", "\n4\n", "tiered", "", "0", []string{"--env-file", writeRuntimeConfig(t, "NOTIFY_RECOVERY=0\n")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, fake, out, errOut := newInstallTestCommand(t, nil, tc.input, nil)
			fake.token = "123:token"
			args := []string{"--lang", "zh", "--notify-channels", "telegram", "--telegram-token-file", "/token", "--telegram-chat-id", "-100", "--skip-notify-test"}
			if code := cmd.run(append(args, tc.args...), false); code != 0 {
				t.Fatalf("rc=%d stderr=%s stdout=%s", code, errOut, out)
			}
			v := fake.options.Config
			if fake.options.CheckTime != "09:00" || v["DEDUP_MODE"] != tc.mode || v["DEDUP_INTERVAL_DAYS"] != tc.interval || v["NOTIFY_RECOVERY"] != tc.recovery {
				t.Fatalf("unexpected defaults for %s: time=%s config=%v", tc.name, fake.options.CheckTime, v)
			}
			if tc.name == "smart defaults" {
				for _, text := range []string{"服务器本地时间", "没有问题时默认不发消息", "智能分级提醒", "请选择 [4]", "普通每 3 天", "重要每天", "30 分钟", "2 小时", "每 4 小时", "恢复后停止", "重要或紧急故障恢复后发送通知？ [Y/n]"} {
					if !strings.Contains(out.String(), text) {
						t.Errorf("missing %q: %s", text, out)
					}
				}
			}
			if strings.HasPrefix(tc.name, "once ") && !strings.Contains(out.String(), "紧急故障持续存在也不会重复提醒") {
				t.Fatalf("missing once warning: %s", out)
			}
		})
	}
}

func TestSettingsMenuEditsAreIsolated(t *testing.T) {
	for _, tc := range []struct {
		name, input, time string
		config            map[string]string
	}{
		{"mode", "2\n4\n", "", map[string]string{"DEDUP_MODE": "tiered"}},
		{"interval", "2\n3\n4\n", "", map[string]string{"DEDUP_MODE": "interval", "DEDUP_INTERVAL_DAYS": "4"}},
		{"time", "3\n25:00\n08:30\n", "08:30", nil},
		{"recovery", "4\ny\n", "", map[string]string{"NOTIFY_RECOVERY": "1"}},
		{"leave mode", "2\n\n", "", nil},
		{"leave time", "3\n\n", "", nil},
		{"leave recovery", "4\n\n", "", nil},
		{"return", "0\n0\n", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := map[string]string{
				"CONFIG_VERSION": "4", "NOTIFY_CHANNELS": "telegram,feishu", "NOTIFY_LANG": "zh",
				"TELEGRAM_BOT_TOKEN": "123:token", "TELEGRAM_CHAT_ID": "-100", "FEISHU_APP_ID": "cli_app",
				"FEISHU_RECEIVE_ID": "ou_demo", "NOTIFY_RECOVERY": "0", "DEDUP_MODE": "daily",
			}
			cmd, fake, out, errOut := newInstallTestCommand(t, current, "", nil)
			menu, menuOut, _ := newMenuTestCommand("4\n"+tc.input, i18n.EN, func([]string) int {
				t.Fatal("local settings opened the channel wizard")
				return 1
			})
			fake.recover = func() { fake.checkTime = "11:42" }
			menu.editSetting = func(setting notificationSetting) int {
				cmd.setting = setting
				cmd.console.in = menu.reader
				return cmd.run([]string{"--lang", "en"}, true)
			}
			if code := menu.run(); code != 0 {
				t.Fatalf("exit=%d stdout=%s err=%s", code, out, errOut)
			}
			if !strings.Contains(menuOut.String(), "Change reminder policy") ||
				strings.Contains(out.String(), "receiving platform") || strings.Contains(out.String(), "123:token") {
				t.Fatalf("menu=%s output=%s", menuOut, out)
			}
			if strings.HasPrefix(tc.input, "3") && !strings.Contains(out.String(), "[11:42]") {
				t.Fatalf("missing restored time: %s", out)
			}
			if tc.config == nil && tc.time == "" {
				if fake.installCalls != 0 {
					t.Fatal("unchanged confirmation started a transaction")
				}
				return
			}
			opts := fake.options
			if fake.installCalls != 1 || !opts.ConfigureOnly || !opts.SkipPostInstallCheck || opts.Preflight != nil ||
				opts.SendTest || opts.CheckTime != tc.time || !maps.Equal(opts.Config, tc.config) {
				t.Fatalf("unexpected settings options %+v", opts)
			}
		})
	}
}

func TestReminderWizardDefaultsAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, input, time string
		setting           notificationSetting
		wantCode          int
	}{
		{"keep existing interval", "\n\n", "", reminderPolicy, 0},
		{"unknown schedule", "\n", "", dailyTime, 0},
		{"invalid schedule", "\n", "99:99", dailyTime, 0},
		{"mode cancelled", "1\n", "", reminderPolicy, 2},
		{"recovery cancelled", "", "", recoveryNotice, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, fake, _, _ := newInstallTestCommand(t, map[string]string{"CONFIG_VERSION": "4", "DEDUP_MODE": "interval", "DEDUP_INTERVAL_DAYS": "7", "NOTIFY_RECOVERY": "1"}, tc.input, nil)
			cmd.setting = tc.setting
			fake.checkTime = tc.time
			if code := cmd.run([]string{"--lang", "zh"}, true); code != tc.wantCode || fake.installCalls != 0 {
				t.Fatalf("rc=%d installs=%d", code, fake.installCalls)
			}
		})
	}
}

func TestInstallSummaryUsesCommittedSettings(t *testing.T) {
	cmd, _, out, _ := newInstallTestCommand(t, nil, "", nil)
	cmd.runtimeVersion = "3.6.0"
	result := installer.Result{
		Upgrade: true, PreviousVersion: "3.5.0",
		Summary: installer.SettingsSummary{
			Channels: "telegram,feishu", CheckTime: "13:17", ReminderMode: "interval", IntervalDays: "6",
			SecurityUpdates: installer.PolicyUnknown, AutomaticReboot: installer.PolicyEnabled,
			TimerEnabled: installer.PolicyEnabled, TimerActive: installer.PolicyEnabled,
		},
		PostInstallDoctor: &installer.CommandResult{Err: errors.New("diagnostic failure")},
	}
	cmd.printInstallSummary("en", result)
	for _, value := range []string{"Automatic security updates  Unconfirmed", "Automatic reboot  On", "13:17", "Telegram + Feishu", "Every 6 days", "Recovery notifications  Off", "Did not fully pass", "SUN timer  Enabled and active", "sun → Configure notifications → Change reminder policy"} {
		if !strings.Contains(out.String(), value) {
			t.Errorf("missing %q in %s", value, out)
		}
	}
	out.Reset()
	result.Summary.ReminderMode = "tiered"
	result.Summary.Recovery = true
	result.Summary.AutomaticReboot = installer.PolicyDisabled
	result.PostInstallDoctor = nil
	cmd.printInstallSummary("zh", result)
	if !strings.Contains(out.String(), "重要或紧急故障") || !strings.Contains(out.String(), "已跳过") || !strings.Contains(out.String(), "自动重启  已关闭") || strings.Contains(out.String(), "修改提醒策略") {
		t.Fatalf("unexpected summary %s", out)
	}
}
