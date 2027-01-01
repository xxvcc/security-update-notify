package uninstaller

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/dnfconfig"
)

func TestRepeatedPurgeNeverSelectsUnattributedDNFBackups(t *testing.T) {
	const current = "/etc/dnf/" + dnfAutomaticName
	for _, backup := range []string{dnfStableName, dnfStableName + ".20260725000000"} {
		t.Run(backup, func(t *testing.T) {
			root := t.TempDir()
			writeFixture(t, root, current, "managed")
			baseline := writeFixture(t, root, "/etc/dnf/"+backup, "vendor original")
			if err := os.Chmod(baseline, 0o600); err != nil {
				t.Fatal(err)
			}
			archives := []string{current + ".bak.admin", current + ".bak.20260726000000"}
			for _, name := range archives {
				writeFixture(t, root, name, "admin archive")
			}
			opts := Options{RootDir: root, PurgeConfig: true, RunCommand: successfulRunner}
			for attempt := 0; attempt < 2; attempt++ {
				report, err := uninstallAsRoot(opts)
				if err != nil {
					t.Fatal(err)
				}
				if attempt == 0 && report.RestoredDNFFrom != "/etc/dnf/"+backup {
					t.Fatalf("initial restoration source = %q", report.RestoredDNFFrom)
				}
				if attempt == 1 && (report.RestoredDNFFrom != "" || report.UsedLegacyDNFBackup) {
					t.Fatalf("repeated purge selected a new source: %#v", report)
				}
				assertContent(t, root, current, "vendor original")
				info, err := os.Stat(hostPath(root, current))
				if err != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("restored mode changed on purge %d: info=%v err=%v", attempt+1, info, err)
				}
				for _, name := range archives {
					assertContent(t, root, name, "admin archive")
				}
			}
		})
	}
}

func TestDNFAbsentBaselineSurvivesInterruptedCleanup(t *testing.T) {
	const (
		current = "/etc/dnf/" + dnfAutomaticName
		marker  = "/etc/dnf/" + dnfAbsentName
		proof   = "/etc/dnf/" + dnfDependencyProofName
		older   = "/etc/dnf/" + dnfStableName + ".20260725000000"
		newer   = "/etc/dnf/" + dnfStableName + ".20260726000000"
		vendor  = "[commands]\nupgrade_type = default\n"
	)
	for _, engine := range []string{"dnf5", "dnf4"} {
		steps := []string{newer, older, marker, "/sync-baseline", "/sync-marker", "/sync-cleanup"}
		if engine == "dnf5" {
			steps = append(steps, current)
		} else {
			steps = append(steps, proof)
		}
		for _, failAt := range steps {
			t.Run(engine+failAt, func(t *testing.T) {
				root := t.TempDir()
				markerText := dnf5AbsentContents
				proofText := string(dnfconfig.DependencyDefaultProof([]byte(vendor)))
				if engine == "dnf4" {
					markerText = dnf4AbsentContents
					writeFixture(t, root, current, vendor)
					writeFixture(t, root, proof, proofText)
				} else {
					writeFixture(t, root, current, "managed current")
				}
				writeFixture(t, root, marker, markerText)
				writeFixture(t, root, older, "managed old")
				writeFixture(t, root, newer, "managed newer")
				directory, err := openRestoreDirectory(root, "/etc/dnf")
				if err != nil || directory == nil {
					t.Fatalf("open fixture directory: %v", err)
				}
				failSync := map[string]int{"/sync-baseline": 1, "/sync-marker": 2, "/sync-cleanup": 3}[failAt]
				syncs := 0
				directory.syncDirectory = func() error {
					syncs++
					if syncs == failSync {
						return syscall.EIO
					}
					return directory.file.Sync()
				}
				_, _, err = restoreDNFDirectory(root, directory, func(name string) error {
					if name == hostPath(root, failAt) {
						return syscall.ENOSPC
					}
					return nil
				})
				directory.close()
				wantErr := syscall.ENOSPC
				if failSync > 0 {
					wantErr = syscall.EIO
				}
				if !errors.Is(err, wantErr) {
					t.Fatalf("cleanup failure = %v", err)
				}
				if failAt != proof && failSync < 2 {
					assertContent(t, root, marker, markerText)
				}
				if engine == "dnf4" && failSync < 3 {
					assertContent(t, root, proof, proofText)
				}
				src, legacy, err := restoreDNF(root)
				if err != nil || src != "" || legacy {
					t.Fatalf("retry source=%q legacy=%t err=%v", src, legacy, err)
				}
				if engine == "dnf4" {
					assertContent(t, root, current, vendor)
				} else {
					assertMissing(t, root, current)
				}
				for _, name := range []string{older, newer, marker, proof} {
					assertMissing(t, root, name)
				}
			})
		}
	}
}

func TestDNFInterruptedLegacyCleanupKeepsOriginalSnapshot(t *testing.T) {
	root := t.TempDir()
	const prefix = "/etc/dnf/" + dnfStableName + "."
	oldest := writeFixture(t, root, prefix+"20260724000000", "original")
	writeFixture(t, root, prefix+"20260725000000", "managed old")
	newest := writeFixture(t, root, prefix+"20260726000000", "managed new")
	_, _, err := restoreDNFWithRemove(root, func(name string) error {
		if name == newest {
			return syscall.ENOSPC
		}
		return nil
	})
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("cleanup failure = %v", err)
	}
	assertContent(t, root, logicalPath(root, oldest), "original")
	assertMissing(t, root, prefix+"20260725000000")
	if _, legacy, err := restoreDNF(root); err != nil || !legacy {
		t.Fatalf("retry legacy=%v err=%v", legacy, err)
	}
	assertContent(t, root, "/etc/dnf/"+dnfAutomaticName, "original")
}
