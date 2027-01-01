package installer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/dnfconfig"
)

func TestFedoraLocalSbinAliasRollbackAndRetry(t *testing.T) {
	for _, failure := range []string{"installation was declined", "preflight aborted", "forced list-timers failure"} {
		t.Run(failure, func(t *testing.T) {
			i, r, runner, locker := setupInstaller(t, "ID=fedora\nVERSION_ID=43\n")
			if err := os.Remove(path.Join(r.Root, "usr/local/sbin")); err != nil {
				t.Fatal(err)
			}
			if err := r.MkdirAll("/usr/local/bin", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := r.Symlink("bin", "/usr/local/sbin"); err != nil {
				t.Fatal(err)
			}
			opts := telegramOptions()
			opts.SkipPostInstallCheck = true
			switch failure {
			case "installation was declined":
				runner.missingPackages["dnf5-plugin-automatic"] = true
				opts.ConfirmDependencies = func(context.Context, DependencyRequest) (bool, error) { return false, nil }
			case "preflight aborted":
				opts.Preflight = func(context.Context, *Prepared) error { return errors.New(failure) }
			default:
				runner.failListTimers = true
			}
			if _, err := i.Install(context.Background(), opts); err == nil || !strings.Contains(err.Error(), failure) || strings.Contains(err.Error(), "rollback was incomplete") {
				t.Fatalf("expected a clean cancellation or rollback: %v", err)
			}
			if tx, _, err := i.loadTransaction(); err != nil || tx != nil || existsNoErr(r, BinaryPath) {
				t.Fatalf("residual transaction or runtime: tx=%v,err=%v", tx, err)
			}
			delete(runner.missingPackages, "dnf5-plugin-automatic")
			runner.failListTimers = false
			opts.Preflight = nil
			fresh := freshTestInstaller(t, r, runner, locker)
			if _, err := fresh.Install(context.Background(), opts); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, r, BinaryPath); got != "new-runtime" {
				t.Fatalf("runtime after retry = %q", got)
			}
		})
	}
}

func TestRollbackRevalidatesLocalSbinAlias(t *testing.T) {
	for _, target := range []string{"bin", "other"} {
		t.Run(target, func(t *testing.T) {
			i, r, _, _ := setupInstaller(t, "ID=fedora\nVERSION_ID=43\n")
			if err := os.Remove(path.Join(r.Root, "usr/local/sbin")); err != nil {
				t.Fatal(err)
			}
			if err := r.MkdirAll("/usr/local/"+target, 0o755); err != nil {
				t.Fatal(err)
			}
			if target == "bin" {
				if err := r.Chmod("/usr/local/bin", 0o775); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Symlink(target, "/usr/local/sbin"); err != nil {
				t.Fatal(err)
			}
			if err := i.syncExistingDirectory("/usr/local/sbin"); err == nil {
				t.Fatal("synchronized an unsafe alias")
			}
		})
	}
}

func TestInstallDoesNotChangeSharedCredentialDirectoryMode(t *testing.T) {
	const directory = "/etc/credstore.encrypted"
	for _, tt := range []struct {
		name       string
		mode, want fs.FileMode
		rollback   bool
		wantErr    string
	}{
		{"new", 0, 0o700, false, ""},
		{"existing", 0o755, 0o755, false, ""},
		{"rollback", 0o750, 0o750, true, "forced list-timers failure"},
		{"unsafe", 0o775, 0o775, false, "must not be writable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i, r, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			if tt.mode != 0 {
				write(t, r, directory+"/other-service", "unrelated", 0o600)
				if err := r.Chmod(directory, tt.mode); err != nil {
					t.Fatal(err)
				}
			}
			runner.systemdCreds = true
			runner.failListTimers = tt.rollback
			opts := telegramOptions()
			opts.Config["NOTIFY_CHANNELS"] = "feishu"
			opts.Config["FEISHU_APP_ID"] = "cli_test"
			opts.Config["FEISHU_RECEIVE_ID"] = "ou_test"
			opts.FeishuSecret = []byte("fixture")
			_, err := i.Install(context.Background(), opts)
			assertMode(t, r, directory, tt.want)
			if tt.mode != 0 && readFile(t, r, directory+"/other-service") != "unrelated" {
				t.Fatal("changed another service's credential")
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				assertMode(t, r, FeishuEncryptedCredPath, 0o600)
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), "rollback was incomplete") {
				t.Fatalf("install err=%v, want %q", err, tt.wantErr)
			} else if existsNoErr(r, FeishuEncryptedCredPath) {
				t.Fatal("failed install left an encrypted credential")
			}
		})
	}
}

func TestHeldInstalledPackageNeedsNoInstallation(t *testing.T) {
	i, _, runner, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	runner.dpkgStatuses["ca-certificates"] = "hold ok installed"
	opts := telegramOptions()
	opts.ConfirmDependencies = func(_ context.Context, req DependencyRequest) (bool, error) {
		t.Errorf("unexpected dependency request: %v", req.Packages)
		return false, nil
	}
	if _, err := i.Install(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range runner.commands {
		if strings.HasPrefix(cmd, "apt-get install ") || cmd == "apt-get update" {
			t.Errorf("unneeded package mutation: %s", cmd)
		}
	}
}

func TestPruneBackupsOnlyCountsCompleteManagedArchives(t *testing.T) {
	i, r, _, _ := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	write(t, r, BinaryPath, "original", 0o755)
	// Use the real timestamp collision suffix and manifest format.
	var backups []string
	for n := 0; n < 3; n++ {
		b, err := i.createBackup()
		if err != nil {
			t.Fatal(err)
		}
		backups = append(backups, b.dir)
	}
	foreign := []string{
		"2024-archive", "20240101000000", "20240201000000-001",
		"20240301000000", "20240401000000", "20270101000000",
	}
	for _, name := range foreign {
		dir := path.Join(BackupRoot, name)
		if err := r.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, r, path.Join(dir, "notes"), "admin", 0o600)
		switch name {
		case "20240201000000-001":
			write(t, r, path.Join(dir, "manifest"), "notes\n", 0o600)
		case "20240301000000":
			write(t, r, path.Join(dir, "manifest"), "", 0o600)
		case "20240401000000":
			write(t, r, path.Join(dir, "manifest"), "", 0o644)
		}
	}
	link := path.Join(BackupRoot, "20240501000000")
	if err := r.Symlink("2024-archive", link); err != nil {
		t.Fatal(err)
	}
	current, err := i.createBackup()
	if err != nil {
		t.Fatal(err)
	}
	if existsNoErr(r, backups[0]) {
		t.Fatal("oldest managed backup was retained")
	}
	for _, dir := range []string{backups[1], backups[2], current.dir} {
		if got := readFile(t, r, path.Join(dir, BinaryPath)); got != "original" {
			t.Fatalf("managed backup %s contains %q", dir, got)
		}
	}
	for _, name := range foreign {
		if got := readFile(t, r, path.Join(BackupRoot, name, "notes")); got != "admin" {
			t.Fatalf("unmanaged archive %s changed", name)
		}
	}
	if got, err := r.Readlink(link); err != nil || got != "2024-archive" {
		t.Fatalf("archive symlink=%q err=%v", got, err)
	}
}

func TestDNFAutomaticPolicyRetainsTemplateAccess(t *testing.T) {
	const original = "[commands]\nupgrade_type = default\napply_updates = no\n[base]\nproxy_username = fixture\n"
	for _, tt := range []struct {
		name, template string
		mode           fs.FileMode
		rollback       bool
	}{
		{"private", dnfAutomaticPath, 0o600, false},
		{"group", dnfAutomaticPath, 0o640, false},
		{"public", dnfAutomaticPath, 0o644, false},
		{"rollback", dnfAutomaticPath, 0o640, true},
		{"stable", dnfStableBackupPath, 0o600, false},
		{"new", "", 0o644, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i, r, runner, _ := setupInstaller(t, "ID=fedora\nVERSION_ID=43\n")
			var owner *syscall.Stat_t
			if tt.template != "" {
				write(t, r, tt.template, original, tt.mode)
				if os.Geteuid() == 0 {
					if err := os.Chown(path.Join(r.Root, tt.template), -1, 1); err != nil && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EINVAL) {
						t.Fatal(err)
					}
				}
				info, err := r.Lstat(tt.template)
				if err != nil {
					t.Fatal(err)
				}
				owner = info.Sys().(*syscall.Stat_t)
			}
			runner.failListTimers = tt.rollback
			opts := telegramOptions()
			opts.SkipPostInstallCheck = true
			_, err := i.Install(context.Background(), opts)
			if tt.rollback {
				if err == nil || !strings.Contains(err.Error(), "forced list-timers failure") || strings.Contains(err.Error(), "rollback was incomplete") {
					t.Fatalf("rollback err=%v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			assertMode(t, r, dnfAutomaticPath, tt.mode)
			info, err := r.Lstat(dnfAutomaticPath)
			if err != nil {
				t.Fatal(err)
			}
			stat := info.Sys().(*syscall.Stat_t)
			if owner != nil && (stat.Uid != owner.Uid || stat.Gid != owner.Gid) {
				t.Errorf("uid:gid = %d:%d want %d:%d", stat.Uid, stat.Gid, owner.Uid, owner.Gid)
			}
			got := readFile(t, r, dnfAutomaticPath)
			if tt.rollback && got != original {
				t.Errorf("rollback changed automatic.conf to %q", got)
			}
			if !tt.rollback && !strings.Contains(got, "upgrade_type = security") {
				t.Errorf("missing managed setting in %q", got)
			}
			if tt.template != "" && !strings.Contains(got, "proxy_username = fixture") {
				t.Errorf("missing custom setting in %q", got)
			}
		})
	}
}

func TestWriteFileAtomicLikeRejectsStaleAccessMetadata(t *testing.T) {
	i, r, _, _ := setupInstaller(t, "ID=fedora\nVERSION_ID=43\n")
	write(t, r, dnfAutomaticPath, "initial", 0o644)
	_, info, err := i.readTrustedRegularFileInfo(dnfAutomaticPath, dnfconfig.MaxAutomaticConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	write(t, r, dnfAutomaticPath, "new private configuration", 0o600)
	if err := r.WriteFileAtomicLike(dnfAutomaticPath, []byte("stale rewrite"), dnfAutomaticPath, info); err == nil {
		t.Fatal("accepted outdated DNF access metadata")
	}
	assertMode(t, r, dnfAutomaticPath, 0o600)
	if got := readFile(t, r, dnfAutomaticPath); got != "new private configuration" {
		t.Errorf("current file changed to %q", got)
	}
}

func TestGeneratedDNFAutomaticPolicyHonorsReadLimit(t *testing.T) {
	const policy = "[commands]\nupgrade_type = security\napply_updates = yes\nreboot = never\n[emitters]\nemit_via = stdio\n[base]\ndebuglevel = 1\n"
	const limit = dnfconfig.MaxAutomaticConfigBytes
	for _, tt := range []struct {
		name    string
		size    int
		ini     string
		wantErr bool
	}{
		{"below", limit - 1, policy, false},
		{"exact", limit, policy, false},
		{"expands", limit, "[commands]\n", true},
		{"oversized input", limit + 1, policy, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i, r, _, _ := setupInstaller(t, "ID=fedora\nVERSION_ID=43\n")
			original := "#" + strings.Repeat("a", tt.size-len(tt.ini)-2) + "\n" + tt.ini
			write(t, r, dnfAutomaticPath, original, 0o600)
			plan, err := i.prepare(context.Background(), telegramOptions())
			if err != nil {
				t.Fatal(err)
			}
			b, err := i.createBackup()
			if err != nil {
				t.Fatal(err)
			}
			err = i.installBackendPolicy(plan, Payload{}, b)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), fmt.Sprint(limit)) {
					t.Fatalf("size error = %v", err)
				}
				if existsNoErr(r, dnfStableBackupPath) {
					t.Fatal("invalid policy published a backup")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err := i.verifyBackendPolicyFile(context.Background(), &plan); err != nil {
					t.Fatal(err)
				}
			}
			if got := readFile(t, r, dnfAutomaticPath); got != original {
				t.Fatalf("policy file changed: got %d, want %d bytes", len(got), len(original))
			}
		})
	}
}
