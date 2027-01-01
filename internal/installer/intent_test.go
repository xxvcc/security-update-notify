package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

func TestInstallInputsReadOnlyAfterRestoringBothChannels(t *testing.T) {
	i, root, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	orig := cloneConfig(configDefaults)
	orig["NOTIFY_CHANNELS"] = "telegram,feishu"
	orig["TELEGRAM_BOT_TOKEN"] = "123:test"
	orig["TELEGRAM_CHAT_ID"] = "-111"
	orig["FEISHU_APP_ID"] = "cli_demo"
	orig["FEISHU_RECEIVE_ID"] = "ou_demo"
	orig["BACKEND"] = "apt"
	writeConfig(t, root, orig)
	write(t, root, FeishuPlainCredentialPath, "test-secret", 0600)
	write(t, root, BinaryPath, "old-runtime", 0755)
	i.fs = &interruptAfterAtomicWriteFS{FileSystem: root, path: ConfigPath}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("missing simulated interruption")
			}
		}()
		_, _ = i.Install(context.Background(), telegramOptions())
	}()
	if !strings.Contains(readFile(t, root, ConfigPath), "NOTIFY_CHANNELS='telegram'") {
		t.Fatal("expected the uncommitted channel selection to be visible")
	}
	next := freshTestInstaller(t, root, runner, locker)
	called := false
	_, err := next.Install(context.Background(), Options{BeforePrepare: func(_ context.Context, opts *Options) error {
		called = true
		if !locker.isHeld(InstallLockPath) {
			t.Fatal("prompt not serialized with recovery")
		}
		if !strings.Contains(readFile(t, root, ConfigPath), "NOTIFY_CHANNELS='telegram,feishu'") || !existsNoErr(root, FeishuPlainCredentialPath) {
			t.Fatal("prompt read the uncommitted installation")
		}
		opts.Payload.Runtime = []byte("new-runtime")
		return nil
	}})
	if err != nil || !called {
		t.Fatalf("retry called=%v err=%v", called, err)
	}
	if !strings.Contains(readFile(t, root, ConfigPath), "NOTIFY_CHANNELS='telegram,feishu'") || strings.TrimSpace(readFile(t, root, FeishuPlainCredentialPath)) != "test-secret" {
		t.Fatal("retry dropped the restored channel or credential")
	}
}

func TestInstallIntentRefusesImplicitReplacement(t *testing.T) {
	for _, test := range []struct {
		name, installed, candidate, version string
		configure, allow                    bool
	}{
		{"config only", "", "new-runtime", "3.0.0", true, false},
		{"different build", "another-build", "new-runtime", "3.0.0", true, false},
		{"changed version", "old-runtime", "new-runtime", "3.0.0", true, false},
		{"local config", "new-runtime", "new-runtime", "3.0.0", true, true},
		{"downgrade", "new-runtime", "old-runtime", "2.3.0", false, false},
		{"unreadable candidate version", "new-runtime", "old-runtime", "dev", false, false},
		{"same version", "new-runtime", "new-runtime", "3.0.0", false, true},
		{"newer version", "old-runtime", "new-runtime", "3.0.0", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			i, root, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			o := telegramOptions()
			v := cloneConfig(configDefaults)
			for k, val := range o.Config {
				v[k] = val
			}
			writeConfig(t, root, v)
			before := readFile(t, root, ConfigPath)
			if test.installed != "" {
				write(t, root, BinaryPath, test.installed, 0755)
			}
			o.Config = map[string]string{"NOTIFY_LANG": "zh"}
			o.ConfigureOnly, o.UpgradeOnly = test.configure, !test.configure
			o.RuntimeVersion = test.version
			o.Payload.Runtime = []byte(test.candidate)
			_, err := i.Install(context.Background(), o)
			if (err == nil) != test.allow {
				t.Fatalf("allow=%v err=%v", test.allow, err)
			}
			if !test.allow {
				if runner.timerActive || readFile(t, root, ConfigPath) != before || existsNoErr(root, BinaryPath) != (test.installed != "") {
					t.Fatal("refusal changed the installation")
				}
				if test.installed != "" && readFile(t, root, BinaryPath) != test.installed {
					t.Fatal("existing binary was replaced")
				}
			} else if readFile(t, root, BinaryPath) != test.candidate || !strings.Contains(readFile(t, root, ConfigPath), "NOTIFY_LANG='zh'") {
				t.Fatal("accepted request did not apply")
			}
		})
	}
}

type rejectCommitFS struct{ FileSystem }

func (f rejectCommitFS) WriteFileAtomic(name string, data []byte, mode fs.FileMode) error {
	if strings.HasSuffix(name, "/transaction.json") && bytes.Contains(data, []byte(`"state": "committed"`)) {
		return syscall.EIO
	}
	return f.FileSystem.WriteFileAtomic(name, data, mode)
}

func TestUpgradeEventRequiresCommitAndHigherVersion(t *testing.T) {
	for _, mode := range []string{"rejected", "same", "passed", "failed", "skipped"} {
		t.Run(mode, func(t *testing.T) {
			i, r, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			prev := "old-runtime"
			if mode == "same" {
				prev = "new-runtime"
			}
			write(t, r, BinaryPath, prev, 0755)
			o := telegramOptions()
			o.Config["NOTIFY_UPGRADE"] = "1"
			o.SkipPostInstallCheck = mode == "skipped"
			if mode == "rejected" {
				i.fs = rejectCommitFS{r}
			}
			if mode == "failed" {
				runner.doctorResult = CommandResult{Code: 1}
			}
			_, err := i.Install(context.Background(), o)
			if mode == "rejected" {
				if !errors.Is(err, syscall.EIO) || readFile(t, r, BinaryPath) != prev {
					t.Fatalf("failed commit %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, c := range runner.commands {
				if strings.Contains(c, "--notify-upgrade-event") {
					count++
					if !strings.Contains(c, "--upgrade-check "+mode) {
						t.Fatalf("wrong event: %s", c)
					}
				}
			}
			want := 1
			if mode == "same" || mode == "rejected" {
				want = 0
			}
			if count != want {
				t.Fatalf("events=%d want %d", count, want)
			}
		})
	}
}

func TestConfigurePreservesHostPolicyAndTimerState(t *testing.T) {
	for _, tc := range []struct {
		name            string
		enabled, active bool
		checkTime       string
	}{
		{"disabled", false, false, ""},
		{"stopped", true, false, ""},
		{"started-manually", false, true, ""},
		{"enabled", true, true, ""},
		{"explicit-time-while-stopped", true, false, "12:34"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, r, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			o := telegramOptions()
			v := cloneConfig(configDefaults)
			for key, val := range o.Config {
				v[key] = val
			}
			writeConfig(t, r, v)
			write(t, r, BinaryPath, "new-runtime", 0755)
			write(t, r, ServicePath, "# custom service\n", 0644)
			write(t, r, aptPeriodicPath, "// local policy\n", 0644)
			timer := renderTimer("09:35") + "# local customization\n"
			write(t, r, TimerPath, timer, 0644)
			if tc.enabled {
				if err := r.MkdirAll("/etc/systemd/system/timers.target.wants", 0755); err != nil {
					t.Fatal(err)
				}
				if err := r.Symlink("../security-update-notify.timer", PersistentTimerLink); err != nil {
					t.Fatal(err)
				}
			}
			runner.timerActive = tc.active
			o.ConfigureOnly = true
			o.CheckTime = tc.checkTime
			o.Config = map[string]string{"NOTIFY_LANG": "zh"}
			if _, err := i.Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			if tc.checkTime != "" {
				timer = renderTimer(tc.checkTime)
			}
			if readFile(t, r, TimerPath) != timer || runner.timerActive != tc.active || existsNoErr(r, PersistentTimerLink) != tc.enabled {
				t.Fatal("configuration changed timer state or an unrequested setting")
			}
			if readFile(t, r, ServicePath) != "# custom service\n" || readFile(t, r, aptPeriodicPath) != "// local policy\n" || !strings.Contains(readFile(t, r, ConfigPath), "NOTIFY_LANG='zh'") {
				t.Fatal("configuration did not preserve the host policy or apply the requested setting")
			}
			for _, cmd := range runner.commands {
				for _, disallowed := range []string{"systemctl enable ", "systemctl disable ", "apt-get ", "dpkg-query "} {
					if strings.HasPrefix(cmd, disallowed) {
						t.Fatalf("unexpected installation command: %s", cmd)
					}
				}
			}
		})
	}
}
