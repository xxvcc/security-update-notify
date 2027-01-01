package installer

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestConfigureDoesNotUndoConcurrentConfigurationEdit(t *testing.T) {
	for _, action := range []string{"replace", "remove", "edit"} {
		t.Run(action, func(t *testing.T) {
			i, r, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			opts := telegramOptions()
			v := cloneConfig(configDefaults)
			for k, val := range opts.Config {
				v[k] = val
			}
			writeConfig(t, r, v)
			write(t, r, BinaryPath, "new-runtime", 0o755)
			opts.ConfigureOnly = true
			opts.Config = map[string]string{"TELEGRAM_CHAT_ID": "-100455"}
			var want string
			opts.Preflight = func(context.Context, *Prepared) error {
				switch action {
				case "remove":
					return r.Remove(ConfigPath)
				case "replace":
					v["HOST_LABEL"] = "new operator label"
					writeConfig(t, r, v)
				case "edit":
					data := strings.Replace(readFile(t, r, ConfigPath), "-100123", "-100999", 1)
					file, err := r.OpenFileNoFollow(ConfigPath, os.O_WRONLY, 0)
					if err != nil {
						return err
					}
					if _, err := file.WriteAt([]byte(data), 0); err != nil {
						file.Close()
						return err
					}
					if err := file.Close(); err != nil {
						return err
					}
				}
				want = readFile(t, r, ConfigPath)
				return nil
			}
			_, err := i.Install(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "configuration changed") {
				t.Errorf("configuration conflict returned %v", err)
			}
			if action == "remove" {
				if existsNoErr(r, ConfigPath) {
					t.Error("recreated a configuration deliberately removed during preflight")
				}
			} else if readFile(t, r, ConfigPath) != want {
				t.Error("lost an administrator edit made during preflight")
			}
			if existsNoErr(r, BackupRoot) || existsNoErr(r, TelegramTargetPendingPath) {
				t.Error("stale settings started a transaction or marked a target pending")
			}
			for _, cmd := range runner.commands {
				if strings.HasPrefix(cmd, "systemctl stop ") {
					t.Errorf("stale settings stopped a service: %s", cmd)
				}
			}
		})
	}
}

func TestInstallPreservesConcurrentEditDuringPreflight(t *testing.T) {
	for _, action := range []string{"prompt", "approved", "declined", "interrupted"} {
		t.Run(action, func(t *testing.T) {
			i, r, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			opts := telegramOptions()
			v := cloneConfig(configDefaults)
			for k, val := range opts.Config {
				v[k] = val
			}
			writeConfig(t, r, v)
			write(t, r, BinaryPath, "old-runtime", 0o755)
			opts.Config = map[string]string{"TELEGRAM_CHAT_ID": "-100455"}
			var want string
			change := func() {
				v["TELEGRAM_CHAT_ID"] = "-100999"
				writeConfig(t, r, v)
				want = readFile(t, r, ConfigPath)
			}
			if action == "prompt" {
				opts.BeforePrepare = func(context.Context, *Options) error { change(); return nil }
			} else {
				opts.Preflight = func(context.Context, *Prepared) error {
					change()
					switch action {
					case "declined":
						return context.Canceled
					case "interrupted":
						panic("interrupt preflight")
					}
					return nil
				}
			}
			if action == "interrupted" {
				func() {
					defer func() {
						if recover() != "interrupt preflight" {
							t.Fatal("missing interruption")
						}
					}()
					_, _ = i.Install(context.Background(), opts)
				}()
				if err := freshTestInstaller(t, r, runner, locker).recoverInterruptedTransaction(context.Background(), 0); err != nil {
					t.Fatal(err)
				}
			} else if _, err := i.Install(context.Background(), opts); err == nil {
				t.Error("installation accepted stale settings")
			}
			if readFile(t, r, ConfigPath) != want {
				t.Error("lost an administrator edit made before the first configuration write")
			}
		})
	}
}
