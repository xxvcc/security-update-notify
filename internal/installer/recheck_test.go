package installer

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/recheck"
)

func TestRecheckFollowsDailyTimerAndSurvivesUpgrade(t *testing.T) {
	i, root, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	opts := telegramOptions()
	opts.CheckTime = "05:19"
	if _, err := i.Install(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	const due = "1840000000\n"
	write(t, root, recheck.StatePath, due, 0o600)
	opts.UpgradeOnly = true
	opts.RuntimeVersion = "3.0.0" // matching the fake runtime
	if _, err := i.Install(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		ServicePath:         string(opts.Payload.withEmbeddedDefaults().Service),
		TimerPath:           renderTimer(opts.CheckTime),
		recheck.StatePath:   due,
		recheck.PathFile:    recheck.PathContents,
		recheck.ServiceFile: recheck.ServiceContents,
	} {
		if got := readFile(t, root, path); got != want {
			t.Fatalf("unexpected %s", path)
		}
	}
	if target, err := root.Readlink(recheck.WantsLink); err != nil || target != recheck.WantsTarget {
		t.Fatalf("dependency link: %q, %v", target, err)
	}
	for _, cmd := range runner.commands {
		if strings.HasPrefix(cmd, "systemctl ") && strings.Contains(cmd, "security-update-notify-recheck.") {
			t.Fatalf("independent activation of recheck unit: %s", cmd)
		}
	}
}

func TestRecheckModeChangeIsTransactional(t *testing.T) {
	i, root, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	opts := telegramOptions()
	if _, err := i.Install(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	const due = "1840000000\n"
	write(t, root, recheck.StatePath, due, 0o600)
	before, err := root.Lstat(recheck.PathFile)
	if err != nil {
		t.Fatal(err)
	}
	opts.ConfigureOnly = true
	opts.SkipPostInstallCheck = true
	opts.Config = map[string]string{"DEDUP_MODE": "daily"}
	runner.failListTimers = true
	if _, err := i.Install(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "forced list-timers failure") || strings.Contains(err.Error(), "rollback was incomplete") {
		t.Fatalf("unexpected failure: %v", err)
	}
	if readFile(t, root, recheck.StatePath) != due || !strings.Contains(readFile(t, root, ConfigPath), "DEDUP_MODE='tiered'") {
		t.Fatal("failed configuration lost a pending check")
	}
	runner.failListTimers = false
	if _, err := i.Install(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if existsNoErr(root, recheck.StatePath) {
		t.Fatal("switching to daily retained the deadline")
	}
	// A stale deadline left by an older installation or manual edit must
	// not fire when switching back.
	write(t, root, recheck.StatePath, due, 0o600)
	opts.Config["DEDUP_MODE"] = "tiered"
	if _, err := i.Install(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if existsNoErr(root, recheck.StatePath) {
		t.Fatal("switching back to tiered revived the stale deadline")
	}
	if after, err := root.Lstat(recheck.PathFile); err != nil || !os.SameFile(before, after) {
		t.Fatalf("configuration changed the helper: %v", err)
	}
}

func TestRecheckInterruptedUpgradeRestoresLegacyInstall(t *testing.T) {
	i, root, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	write(t, root, BinaryPath, "old runtime", 0o755)
	write(t, root, ServicePath, "old service", 0o644)
	write(t, root, TimerPath, renderTimer("08:16"), 0o644)
	runner.timerActive = true
	interruptInstallAt(t, i, telegramOptions(), TimerPath)
	for _, p := range []string{recheck.ServiceFile, recheck.PathFile, recheck.WantsLink} {
		if !existsNoErr(root, p) {
			t.Fatalf("missing %s before recovery", p)
		}
	}
	recovering := freshTestInstaller(t, root, runner, locker)
	if err := recovering.recoverInterruptedTransaction(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{recheck.ServiceFile, recheck.PathFile, recheck.WantsLink} {
		if existsNoErr(root, p) {
			t.Fatalf("left %s on legacy system after recovery", p)
		}
	}
	if readFile(t, root, BinaryPath) != "old runtime" || readFile(t, root, ServicePath) != "old service" || !runner.timerActive {
		t.Fatal("legacy installation not restored")
	}
}

func TestRecheckRejectsConflictingTimerDependency(t *testing.T) {
	i, root, _, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	if err := root.MkdirAll(recheck.WantsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("../local.path", recheck.WantsLink); err != nil {
		t.Fatal(err)
	}
	if _, err := i.Install(context.Background(), telegramOptions()); err == nil || !strings.Contains(err.Error(), "unexpected dependency") {
		t.Fatalf("unexpected result: %v", err)
	}
	if target, err := root.Readlink(recheck.WantsLink); err != nil || target != "../local.path" {
		t.Fatalf("changed local dependency: %q %v", target, err)
	}
}
