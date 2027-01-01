package installer

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRollbackDoesNotLeaveNewlyEnabledUnitOnAfterRestoreError(t *testing.T) {
	i, _, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	runner.setUnitEnablement("apt-daily-upgrade.timer", "enabled")
	runner.activeUnits["apt-daily-upgrade.timer"] = true
	runner.failListTimers = true
	injected := errors.New("forced unit restoration failure")
	runner.failedCommands["systemctl disable apt-daily.timer"] = CommandResult{Err: injected}
	if _, err := i.Install(context.Background(), telegramOptions()); !errors.Is(err, injected) {
		t.Fatalf("expected unit restoration failure, got %v", err)
	}
	if runner.unitEnablement("apt-daily.timer") != "disabled" || runner.activeUnits["apt-daily.timer"] {
		t.Error("rollback left the previously disabled refresh timer enabled")
	}
	if runner.unitEnablement("apt-daily-upgrade.timer") != "enabled" || !runner.activeUnits["apt-daily-upgrade.timer"] {
		t.Error("rollback disabled the independent upgrade timer")
	}
}

func TestRollbackRestoresOnlyUnitsWithRecoverablePolicy(t *testing.T) {
	const (
		debian = "ID=debian\nVERSION_ID=13\n"
		rocky  = "ID=rocky\nVERSION_ID=9.6\n"
		fedora = "ID=fedora\nVERSION_ID=43\n"
		apt    = "apt-daily-upgrade.timer"
		dnf4   = "dnf-automatic.timer"
		dnf5   = "dnf5-automatic.timer"
	)
	for _, tt := range []struct {
		name, release, timer, failPath string
		block                          bool
	}{
		{"APT credential", debian, apt, FeishuPlainCredentialPath, false},
		{"DNF4 credential", rocky, dnf4, FeishuPlainCredentialPath, false},
		{"DNF5 credential", fedora, dnf5, FeishuPlainCredentialPath, false},
		{"DNF backup metadata", fedora, dnf5, dnfStableBackupPath, false},
		{"APT periodic policy", debian, apt, aptPeriodicPath, true},
		{"APT upgrade policy", debian, apt, aptUnattendedPath, true},
		{"APT restart policy", debian, apt, needrestartPolicyPath, true},
		{"DNF policy", rocky, dnf4, dnfAutomaticPath, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i, root, runner, locker := setupInstaller(t, tt.release)
			if tt.timer == apt {
				write(t, root, aptPeriodicPath, aptPeriodicConfig, 0o644)
				runner.setUnitEnablement("apt-daily.timer", "enabled")
				runner.activeUnits["apt-daily.timer"] = true
			} else {
				write(t, root, dnfAutomaticPath, "[commands]\napply_updates = yes\n", 0o644)
			}
			runner.setUnitEnablement(tt.timer, "enabled-runtime")
			runner.activeUnits[tt.timer] = true
			write(t, root, FeishuPlainCredentialPath, "old-secret", 0o600)
			injected := errors.New("forced rollback failure")
			if tt.failPath == FeishuPlainCredentialPath {
				i.fs = &failAtomicWriteFS{FileSystem: root, path: tt.failPath, err: injected}
			} else {
				i.fs = &failRemoveFS{FileSystem: root, path: tt.failPath, err: injected}
			}
			runner.failListTimers = true
			_, err := i.Install(context.Background(), telegramOptions())
			if !errors.Is(err, injected) || !strings.Contains(err.Error(), "forced list-timers failure") || !strings.Contains(err.Error(), "rollback was incomplete") {
				t.Fatalf("expected both activation and rollback errors, got %v", err)
			}
			if tt.block {
				if runner.activeUnits[tt.timer] || runner.unitEnablement(tt.timer) != "disabled" ||
					!strings.Contains(err.Error(), "automatic-update policy") || !strings.Contains(err.Error(), tt.timer) {
					t.Fatalf("unsafe timer not stopped with an explicit warning: %v", err)
				}
			} else if !runner.activeUnits[tt.timer] || runner.unitEnablement(tt.timer) != "enabled-runtime" {
				t.Fatalf("independent failure disabled %s: %v", tt.timer, err)
			}
			if tt.timer == apt && tt.failPath != aptPeriodicPath && !runner.activeUnits["apt-daily.timer"] {
				t.Fatal("unrelated failure disabled the APT metadata refresh timer")
			}
			// Retry through the journal without the injected fault.
			if err := freshTestInstaller(t, root, runner, locker).recoverInterruptedTransaction(context.Background(), 0); err != nil {
				t.Fatal(err)
			}
			if !runner.activeUnits[tt.timer] || runner.unitEnablement(tt.timer) != "enabled-runtime" {
				t.Fatalf("%s did not return to its original state on retry", tt.timer)
			}
		})
	}
}
