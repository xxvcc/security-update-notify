package installer

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/osrel"
)

// Existing transaction tests also exercise the legacy full-host journal.
func (i *Installer) createBackup() (*backup, error) {
	return i.createScopedBackup(scopeLegacy)
}

func interruptInstallAt(t *testing.T, i *Installer, opts Options, name string) {
	t.Helper()
	i.fs = &interruptAfterAtomicWriteFS{FileSystem: i.fs, path: name}
	defer func() {
		if got := recover(); got != "simulated abrupt interruption" {
			t.Fatalf("interruption at %s = %v", name, got)
		}
	}()
	_, _ = i.Install(context.Background(), opts)
}

func TestConfigurationRollbackPreservesUnrelatedHostChanges(t *testing.T) {
	for _, tt := range []struct {
		name, checkTime, interrupt string
		preflightFailure           bool
	}{
		{name: "preflight", preflightFailure: true},
		{name: "after activation"},
		{name: "timer write", checkTime: "12:34"},
		{name: "interrupted settings", interrupt: ConfigPath},
		{name: "interrupted timer", checkTime: "12:34", interrupt: TimerPath},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i, r, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			opts := telegramOptions()
			values := cloneConfig(configDefaults)
			for k, v := range opts.Config {
				values[k] = v
			}
			writeConfig(t, r, values)
			originalConfig := readFile(t, r, ConfigPath)
			write(t, r, BinaryPath, "new-runtime", 0o755)
			write(t, r, ServicePath, "old service", 0o644)
			write(t, r, aptPeriodicPath, "old apt", 0o644)
			write(t, r, dnfAutomaticPath, "old dnf", 0o644)
			write(t, r, FeishuPlainCredentialPath, "original secret", 0o600)
			write(t, r, FeishuCredentialDropIn, "original drop-in", 0o644)
			write(t, r, TelegramTargetPendingPath, "old state", 0o600)
			write(t, r, TimerPath, renderTimer("09:35"), 0o644)
			if err := r.MkdirAll(path.Dir(RuntimeTimerLink), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := r.Symlink(TimerPath, RuntimeTimerLink); err != nil {
				t.Fatal(err)
			}
			link, err := r.Lstat(RuntimeTimerLink)
			if err != nil {
				t.Fatal(err)
			}
			runner.timerActive = true
			runner.failListTimers = true
			opts.ConfigureOnly = true
			opts.CheckTime = tt.checkTime
			opts.Config = map[string]string{"TELEGRAM_CHAT_ID": "-100455"}
			unrelated := []string{BinaryPath, ServicePath, LogrotatePath, aptPeriodicPath, dnfAutomaticPath}
			if opts.CheckTime == "" {
				unrelated = append(unrelated, TimerPath)
			}
			declined := errors.New("preflight declined")
			opts.Preflight = func(context.Context, *Prepared) error {
				for _, name := range unrelated {
					write(t, r, name, "external edit", 0o755)
				}
				if tt.preflightFailure {
					return declined
				}
				return nil
			}
			if tt.interrupt != "" {
				interruptInstallAt(t, i, opts, tt.interrupt)
				fresh := freshTestInstaller(t, r, runner, locker)
				tx, b, err := fresh.loadTransaction()
				if err != nil || tx == nil || !configurationScope(b.scope) {
					t.Fatalf("load interrupted configuration: tx=%v err=%v", tx, err)
				}
				for _, name := range unrelated {
					if _, ok := b.snapshots[name]; ok {
						t.Errorf("unexpected configuration snapshot %s", name)
					}
				}
				if got := readFile(t, r, TelegramTargetPendingPath); got != "pending\n" {
					t.Fatalf("target state before recovery=%q", got)
				}
				if err := fresh.recoverInterruptedTransaction(context.Background(), 0); err != nil {
					t.Fatal(err)
				}
			} else {
				_, err := i.Install(context.Background(), opts)
				if err == nil || strings.Contains(err.Error(), "rollback was incomplete") {
					t.Fatalf("configuration failure=%v", err)
				}
				if tt.preflightFailure && !errors.Is(err, declined) || !tt.preflightFailure && !strings.Contains(err.Error(), "forced list-timers failure") {
					t.Fatal(err)
				}
			}
			for _, name := range unrelated {
				if got := readFile(t, r, name); got != "external edit" {
					t.Errorf("%s was overwritten with %q", name, got)
				}
			}
			for name, want := range map[string]string{ConfigPath: originalConfig, FeishuPlainCredentialPath: "original secret", FeishuCredentialDropIn: "original drop-in", TelegramTargetPendingPath: "old state"} {
				if got := readFile(t, r, name); got != want {
					t.Errorf("failed to restore %s", name)
				}
			}
			if tt.checkTime != "" && readFile(t, r, TimerPath) != renderTimer("09:35") {
				t.Fatal("requested timer change not rolled back")
			}
			after, err := r.Lstat(RuntimeTimerLink)
			if err != nil || !os.SameFile(link, after) || !runner.timerActive {
				t.Fatalf("timer activity or enablement changed: %v", err)
			}
			for _, cmd := range runner.commands {
				if strings.HasPrefix(cmd, "systemctl disable ") || strings.HasPrefix(cmd, "systemctl enable ") || strings.Contains(cmd, "security-update-notify.service") || strings.Contains(cmd, "apt-daily") {
					t.Errorf("configuration ran unrelated command %s", cmd)
				}
			}
		})
	}
}

func TestBackendRollbackNeverRestoresOtherBackend(t *testing.T) {
	for _, tt := range []struct{ name, release, other string }{
		{"apt", "ID=debian\nVERSION_ID=13\n", dnfAutomaticPath},
		{"dnf4", "ID=rocky\nVERSION_ID=9.6\n", aptPeriodicPath},
		{"dnf5", "ID=fedora\nVERSION_ID=43\n", aptPeriodicPath},
	} {
		for _, interrupted := range []bool{false, true} {
			name := tt.name + "/failure"
			if interrupted {
				name = tt.name + "/interrupted"
			}
			t.Run(name, func(t *testing.T) {
				i, r, runner, locker := setupInstaller(t, tt.release)
				write(t, r, tt.other, "old policy", 0o640)
				if tt.name == "dnf4" {
					write(t, r, dnfAutomaticPath, "[commands]\n", 0o644)
				}
				opts := telegramOptions()
				opts.SkipPostInstallCheck = true
				runner.failListTimers = true
				opts.Preflight = func(context.Context, *Prepared) error {
					write(t, r, tt.other, "external edit", 0o600)
					return nil
				}
				if interrupted {
					interruptInstallAt(t, i, opts, ConfigPath)
					fresh := freshTestInstaller(t, r, runner, locker)
					if err := fresh.recoverInterruptedTransaction(context.Background(), 0); err != nil {
						t.Fatal(err)
					}
				} else if _, err := i.Install(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "forced list-timers failure") || strings.Contains(err.Error(), "rollback was incomplete") {
					t.Fatalf("installation error=%v", err)
				}
				if got := readFile(t, r, tt.other); got != "external edit" {
					t.Errorf("other backend overwritten with %q", got)
				}
				assertMode(t, r, tt.other, 0o600)
			})
		}
	}
}

func TestJournalScopeRejectsUnrelatedPathsAndUnits(t *testing.T) {
	i, r, _, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	b, err := i.createScopedBackup(scopeConfigure)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := i.beginTransaction(b, nil, timerSnapshot{enablement: "not-found"})
	if err != nil {
		t.Fatal(err)
	}
	if err := i.validateTransactionJournal(tx.journal, b.dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{BinaryPath, ServicePath, TimerPath, RuntimeTimerLink, dnfAutomaticPath, aptPeriodicPath, dnfStableBackupPath + ".20260101000000"} {
		bad := tx.journal
		bad.Paths = append(bad.Paths, transactionPath{Path: name})
		if err := i.validateTransactionJournal(bad, b.dir); err == nil {
			t.Errorf("accepted path %s", name)
		}
	}
	for _, scope := range []string{scopeLegacy, "unknown", scopeConfigureTimer, osrel.EngineAPT} {
		bad := tx.journal
		bad.Scope = scope
		if err := i.validateTransactionJournal(bad, b.dir); err == nil {
			t.Errorf("accepted mismatched scope %q", scope)
		}
	}
	tx.journal.AutomaticUnitsCaptured = true
	tx.journal.AutomaticUnits = []transactionUnit{{Name: "apt-daily.timer", Enablement: "disabled"}}
	if err := tx.write(); err != nil {
		t.Fatal(err)
	}
	if err := i.recoverInterruptedTransaction(context.Background(), 0); err == nil || !existsNoErr(r, tx.path) {
		t.Fatalf("accepted unsafe journal or discarded evidence: %v", err)
	}
}
