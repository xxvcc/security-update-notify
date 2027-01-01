package installer

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/security-update-notify/internal/osrel"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
	"github.com/xxvcc/security-update-notify/internal/uninstaller"
)

func TestPolicyHistoryTracksActualReplacements(t *testing.T) {
	for _, tt := range []struct{ engine, release, original string }{
		{osrel.EngineAPT, "ID=debian\nVERSION_ID=13\n", "// vendor policy\n"},
		{osrel.EngineDNF4, "ID=rocky\nVERSION_ID=9.6\n", "[commands]\nupgrade_type = default\n"},
		{osrel.EngineDNF5, "ID=fedora\nVERSION_ID=43\n", "[commands]\napply_updates = no\n"},
	} {
		t.Run(tt.engine, func(t *testing.T) {
			i, r, _, _ := setupInstaller(t, tt.release)
			p, err := policyForEngine(tt.engine)
			if err != nil {
				t.Fatal(err)
			}
			write(t, r, p.current, tt.original, 0o640)
			now := i.now()
			i.now = func() time.Time { return now }
			opts := telegramOptions()
			opts.SkipPostInstallCheck = true
			if _, err := i.Install(context.Background(), opts); err != nil {
				t.Fatal(err)
			}
			before, err := r.Lstat(p.current)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := path.Join(path.Dir(p.current), p.history.Name(now.Format("20060102150405")))
			for n := 0; n < 3; n++ {
				now = now.Add(24 * time.Hour)
				result, err := i.Install(context.Background(), opts)
				if err != nil {
					t.Fatal(err)
				}
				if !existsNoErr(r, path.Join(result.BackupDir, p.current)) {
					t.Fatal("unchanged policy missing from the transaction backup")
				}
				if existsNoErr(r, path.Join(path.Dir(p.current), p.history.Name(now.Format("20060102150405")))) {
					t.Fatal("unchanged policy generated a timestamped backup")
				}
			}
			after, err := r.Lstat(p.current)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("unchanged policy was replaced: %v", err)
			}
			for _, name := range []string{p.stable, snapshot} {
				if readFile(t, r, name) != tt.original {
					t.Errorf("lost original policy at %s", name)
				}
			}
			if _, err := uninstaller.Uninstall(uninstaller.Options{
				RootDir: r.Root, PurgeConfig: true, EffectiveUID: func() int { return 0 },
				RunCommand: func(string, ...string) sysexec.Result { return sysexec.Result{} },
			}); err != nil {
				t.Fatal(err)
			}
			if readFile(t, r, p.current) != tt.original || existsNoErr(r, snapshot) || existsNoErr(r, p.stable) {
				t.Fatal("purge did not restore the original policy")
			}
			assertMode(t, r, p.current, 0o640)
		})
	}
}

func TestFirstManagedLookingPolicyStillGetsStableBaseline(t *testing.T) {
	for _, engine := range []string{osrel.EngineAPT, osrel.EngineDNF5} {
		t.Run(engine, func(t *testing.T) {
			i, r, _, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			p, err := policyForEngine(engine)
			if err != nil {
				t.Fatal(err)
			}
			data := aptPeriodicConfig
			if p.backend == "dnf" {
				data = string(managedDNFPolicy(nil))
			}
			write(t, r, p.current, data, 0o600)
			b, err := i.createScopedBackup(engine)
			if err != nil {
				t.Fatal(err)
			}
			if err := i.installAutomaticPolicy(p, b); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, r, p.stable); got != data {
				t.Fatal("matching original was not preserved")
			}
			assertMode(t, r, p.current, 0o600)
			assertMode(t, r, p.stable, 0o600)
			if existsNoErr(r, path.Join(path.Dir(p.current), p.history.Name(i.now().Format("20060102150405")))) {
				t.Fatal("redundant backup")
			}
		})
	}
}

func TestPolicyHistoryCollisionNeverReplacesOriginal(t *testing.T) {
	i, r, _, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	p, err := policyForEngine(osrel.EngineAPT)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := path.Join(path.Dir(p.current), p.history.Name(i.now().Format("20060102150405")))
	write(t, r, p.current, "// edit\n", 0o600)
	write(t, r, p.stable, "// original\n", 0o600)
	write(t, r, snapshot, "// previous\n", 0o600)
	if _, err := i.Install(context.Background(), telegramOptions()); err == nil || !strings.Contains(err.Error(), "another snapshot already exists") || strings.Contains(err.Error(), "rollback was incomplete") {
		t.Fatalf("collision: %v", err)
	}
	if readFile(t, r, snapshot) != "// previous\n" || readFile(t, r, p.current) != "// edit\n" || readFile(t, r, p.stable) != "// original\n" {
		t.Fatal("collision overwrote policy history")
	}
}

func TestConfigurationPreflightFailureHasNoHostTransaction(t *testing.T) {
	i, r, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	opts := telegramOptions()
	v := cloneConfig(configDefaults)
	for k, val := range opts.Config {
		v[k] = val
	}
	writeConfig(t, r, v)
	write(t, r, BinaryPath, "new-runtime", 0o755)
	write(t, r, TimerPath, renderTimer("08:00"), 0o644)
	runner.timerActive = true
	opts.ConfigureOnly = true
	stop := errors.New("declined at preflight")
	opts.Preflight = func(context.Context, *Prepared) error {
		if !locker.isHeld(InstallLockPath) || !locker.isHeld(RuntimeLockPath) || !runner.timerActive {
			t.Fatal("configuration preflight did not hold both locks with the original timer running")
		}
		return stop
	}
	if _, err := i.Install(context.Background(), opts); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if !runner.timerActive || existsNoErr(r, BackupRoot) {
		t.Fatal("declined preflight started a host transaction")
	}
}

func TestDNF5ReinstallMissingConfigPreservesLegacyPurgeBaseline(t *testing.T) {
	for _, scenario := range []string{"timestamp only", "timestamp and prior absence"} {
		t.Run(scenario, func(t *testing.T) {
			i, r, _, _ := setupInstaller(t, "ID=fedora\nVERSION_ID=43\n")
			const original = "[commands]\nupgrade_type = default\napply_updates = no\n"
			write(t, r, dnfStableBackupPath+".20260725000000", original, 0o640)
			write(t, r, dnfStableBackupPath+".20260726000000", "[commands]\nupgrade_type = security\n", 0o644)
			absent := scenario == "timestamp and prior absence"
			if absent {
				write(t, r, dnfAbsentMarkerPath, dnf5AbsentMarkerContents, 0o600)
			}
			opts := telegramOptions()
			opts.SkipPostInstallCheck = true
			for n := 0; n < 2; n++ {
				if _, err := i.Install(context.Background(), opts); err != nil {
					t.Fatal(err)
				}
				if existsNoErr(r, dnfAbsentMarkerPath) != absent || existsNoErr(r, dnfStableBackupPath) == absent {
					t.Errorf("incorrect baseline on installation %d", n+1)
				}
			}
			if _, err := uninstaller.Uninstall(uninstaller.Options{
				RootDir: r.Root, PurgeConfig: true, EffectiveUID: func() int { return 0 },
				RunCommand: func(string, ...string) sysexec.Result { return sysexec.Result{} },
			}); err != nil {
				t.Fatal(err)
			}
			if absent {
				if existsNoErr(r, dnfAutomaticPath) {
					t.Error("timestamp overrode an existing absence marker")
				}
			} else if !existsNoErr(r, dnfAutomaticPath) || readFile(t, r, dnfAutomaticPath) != original {
				t.Error("reinstall lost the earliest recoverable original at purge")
			} else {
				assertMode(t, r, dnfAutomaticPath, 0o640)
			}
		})
	}
}
