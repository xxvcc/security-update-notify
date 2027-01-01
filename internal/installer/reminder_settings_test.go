package installer

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestReminderDefaultsAndMigration(t *testing.T) {
	for _, tc := range []struct {
		name, old, mode, recovery, wantMode, wantRecovery string
	}{
		{"new", "", "", "", "tiered", "1"},
		{"explicit tiered", "", "tiered", "", "tiered", "1"},
		{"explicit opt out", "", "tiered", "0", "tiered", "0"},
		{"explicit daily", "", "daily", "", "daily", "0"},
		{"legacy default", "CONFIG_VERSION=3\n", "", "", "daily", "0"},
		{"upgrade tiered", "DEDUP_MODE=tiered\n", "", "", "tiered", "0"},
		{"upgrade opt out", "NOTIFY_RECOVERY=0\n", "tiered", "", "tiered", "0"},
		{"upgrade opt in", "DEDUP_MODE=interval\nNOTIFY_RECOVERY=1\n", "", "", "interval", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, root, _, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			if tc.old != "" {
				write(t, root, ConfigPath, tc.old+"TELEGRAM_BOT_TOKEN=123:token\nTELEGRAM_CHAT_ID=-100\n", 0600)
			}
			opts := telegramOptions()
			if tc.mode != "" {
				opts.Config["DEDUP_MODE"] = tc.mode
			}
			if tc.recovery != "" {
				opts.Config["NOTIFY_RECOVERY"] = tc.recovery
			}
			plan, err := i.prepare(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if plan.values["DEDUP_MODE"] != tc.wantMode || plan.values["NOTIFY_RECOVERY"] != tc.wantRecovery {
				t.Fatalf("got %s/%s, want %s/%s", plan.values["DEDUP_MODE"], plan.values["NOTIFY_RECOVERY"], tc.wantMode, tc.wantRecovery)
			}
		})
	}
}

func TestInstallSummaryEffectivePolicy(t *testing.T) {
	const base = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\nUnattended-Upgrade::Allowed-Origins:: \"example-security\";\n"
	const reboot = "Unattended-Upgrade::Automatic-Reboot "
	for _, tc := range []struct {
		name, dump      string
		updates, reboot PolicyState
	}{
		{"standard", base + reboot + "\"false\";\n", PolicyEnabled, PolicyDisabled},
		{"override", base + reboot + "\"true\";\n", PolicyEnabled, PolicyEnabled},
		{"no effective settings", "", PolicyUnknown, PolicyUnknown},
		{"disabled", "APT::Periodic::Unattended-Upgrade \"0\";\n", PolicyDisabled, PolicyUnknown},
		{"invalid reboot override", base + reboot + "\"invalid\";\n", PolicyEnabled, PolicyUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, root, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			runner.failedCommands["apt-config dump"] = CommandResult{Stdout: []byte(tc.dump)}
			write(t, root, TimerPath, renderTimer("03:29"), 0644)
			opts := telegramOptions()
			res, err := i.Install(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			s := res.Summary
			if s.TimerActive != PolicyEnabled || s.TimerEnabled != PolicyEnabled || s.SecurityUpdates != tc.updates || s.AutomaticReboot != tc.reboot || s.CheckTime != "03:29" || s.Channels != "telegram" || s.ReminderMode != "tiered" || !s.Recovery {
				t.Fatalf("unexpected summary %+v", s)
			}
		})
	}
}

func TestInstallSummaryUnavailableTimerIsAdvisory(t *testing.T) {
	i, root, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	runner.failedCommands["systemctl is-active security-update-notify.timer"] = CommandResult{Code: 1}
	result, err := i.Install(context.Background(), telegramOptions())
	if err != nil || !existsNoErr(root, ConfigPath) || result.Summary.TimerActive != PolicyUnknown {
		t.Fatalf("timer probe affected installation or guessed the state: %+v, %v", result.Summary, err)
	}
}

func TestConfigureOnlyLocalPreferencesKeepUnrelatedFiles(t *testing.T) {
	for _, timeOnly := range []bool{false, true} {
		i, root, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
		write(t, root, BinaryPath, "new-runtime", 0755)
		write(t, root, TimerPath, renderTimer("15:07"), 0644)
		write(t, root, ConfigPath, "# custom formatting\nNOTIFY_CHANNELS=feishu\nFEISHU_APP_ID=cli_test\nFEISHU_RECEIVE_ID=ou_test\nDEDUP_MODE=once\n", 0600)
		write(t, root, FeishuEncryptedCredPath, "mock encrypted credential", 0600)
		write(t, root, FeishuCredentialDropIn, "# operator managed drop-in\n", 0644)
		opts := Options{ConfigureOnly: true, SkipPostInstallCheck: true, Payload: Payload{Runtime: []byte("new-runtime")}}
		keep := TimerPath
		if timeOnly {
			opts.CheckTime = "11:47"
			keep = ConfigPath
		} else {
			opts.Config = map[string]string{"NOTIFY_RECOVERY": "1"}
		}
		before, err := root.Lstat(keep)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := i.Install(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		after, err := root.Lstat(keep)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("rewrote %s: %v", keep, err)
		}
		if readFile(t, root, FeishuCredentialDropIn) != "# operator managed drop-in\n" || readFile(t, root, FeishuEncryptedCredPath) != "mock encrypted credential" {
			t.Fatal("rewrote an unrelated credential or drop-in")
		}
		if timeOnly {
			if current, err := i.ReadExistingCheckTime(); err != nil || current != "11:47" {
				t.Fatalf("saved time %q: %v", current, err)
			}
		} else if !strings.Contains(readFile(t, root, ConfigPath), "NOTIFY_RECOVERY='1'") {
			t.Fatal("did not save recovery settings")
		}
		for _, cmd := range runner.commands {
			if strings.Contains(cmd, "--doctor") || strings.Contains(cmd, "--test-") || strings.Contains(cmd, "systemd-creds") {
				t.Fatalf("unexpected command %s", cmd)
			}
		}
	}
}
