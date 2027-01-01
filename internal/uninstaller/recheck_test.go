package uninstaller

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/recheck"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
)

func TestUninstallRecheck(t *testing.T) {
	for _, purge := range []bool{false, true} {
		root := t.TempDir()
		for _, p := range []string{recheck.StatePath, recheck.ServiceFile, recheck.PathFile, recheck.Dir + "/last-alert.hash"} {
			writeFixture(t, root, p, "data")
		}
		writeFixture(t, root, recheck.WantsDir+"/custom.service", "local")
		if err := os.Symlink(recheck.WantsTarget, hostPath(root, recheck.WantsLink)); err != nil {
			t.Fatal(err)
		}
		var commands []string
		report, err := uninstallAsRoot(Options{
			RootDir: root, PurgeConfig: purge,
			RunCommand: func(name string, args ...string) sysexec.Result {
				commands = append(commands, name+" "+strings.Join(args, " "))
				return sysexec.Result{}
			},
		})
		if err != nil || report.SystemctlFailureCount != 0 {
			t.Fatalf("purge=%v: report=%+v err=%v", purge, report, err)
		}
		for _, p := range []string{recheck.StatePath, recheck.ServiceFile, recheck.PathFile, recheck.WantsLink} {
			assertMissing(t, root, p)
		}
		for _, unit := range []string{recheck.PathUnit, recheck.ServiceUnit} {
			if !slices.Contains(commands, "systemctl stop "+unit) {
				t.Fatalf("missing stop of %s in %v", unit, commands)
			}
		}
		assertContent(t, root, recheck.WantsDir+"/custom.service", "local")
		if !purge {
			assertContent(t, root, recheck.Dir+"/last-alert.hash", "data")
		}
	}
}
