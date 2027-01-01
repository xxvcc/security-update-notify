package installer

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
	"testing"
)

// Inject errors only on the final journal write, after the runtime has been
// installed. Recovery always uses a fresh installer with a clean filesystem.
type commitFailureFS struct {
	*RootFS
	failAt           string
	failCopy         bool
	restoreAttempted bool
}

func (f *commitFailureFS) WriteFileAtomic(name string, data []byte, perm fs.FileMode) error {
	if path.Base(name) != transactionJournalName || !strings.Contains(string(data), `"state": "committed"`) {
		return f.RootFS.WriteFileAtomic(name, data, perm)
	}
	switch f.failAt {
	case "write":
		return syscall.EIO
	case "publish":
		f.beforeAtomicPublish = func(*os.File, string) error { return syscall.EIO }
		defer func() { f.beforeAtomicPublish = nil }()
	case "sync":
		f.beforeAtomicDirectorySync = func(*os.File, string) error { return syscall.EIO }
		defer func() { f.beforeAtomicDirectorySync = nil }()
	case "after":
		if err := f.RootFS.WriteFileAtomic(name, data, perm); err != nil {
			return err
		}
		return syscall.EIO
	}
	return f.RootFS.WriteFileAtomic(name, data, perm)
}

func (f *commitFailureFS) CopyTrustedRegularFileAtomic(src, dst string, limit int64, owner uint32) error {
	if dst == BinaryPath {
		f.restoreAttempted = true
		if f.failCopy {
			return syscall.ENOSPC
		}
	}
	return f.RootFS.CopyTrustedRegularFileAtomic(src, dst, limit, owner)
}

func TestCommitFailureUsesVisibleJournalBeforeRollback(t *testing.T) {
	for _, tt := range []struct {
		at                     string
		failCopy               bool
		wantState, wantRuntime string
	}{
		{"write", false, "", "old-runtime"},
		{"publish", true, transactionStateActive, "old-runtime"},
		{"sync", true, transactionStateCommit, "new-runtime"},
		{"after", true, transactionStateCommit, "new-runtime"},
	} {
		t.Run(tt.at, func(t *testing.T) {
			i, r, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
			write(t, r, BinaryPath, "old-runtime", 0o755)
			write(t, r, FeishuPlainCredentialPath, "old-private", 0o600)
			fault := &commitFailureFS{RootFS: r, failAt: tt.at, failCopy: tt.failCopy}
			i.fs = fault
			_, err := i.Install(context.Background(), telegramOptions())
			if !errors.Is(err, syscall.EIO) {
				t.Fatalf("commit failure = %v", err)
			}
			if fault.restoreAttempted != (tt.wantState != transactionStateCommit) {
				t.Fatalf("restore attempted=%v, error=%v", fault.restoreAttempted, err)
			}
			if tt.wantState == transactionStateActive && !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("expected failed rollback, got %v", err)
			}
			if tt.wantState == transactionStateCommit && !strings.Contains(err.Error(), "commit durability uncertain") {
				t.Fatalf("expected a retained commit, got %v", err)
			}
			fresh := freshTestInstaller(t, r, runner, locker)
			tx, _, err := fresh.loadTransaction()
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantState == "" {
				if tx != nil {
					t.Fatalf("rollback left journal %s", tx.path)
				}
			} else {
				if tx == nil || tx.journal.State != tt.wantState || !existsNoErr(r, plainCredentialRecoveryPath) {
					t.Fatalf("missing recovery state %q or private recovery file", tt.wantState)
				}
				if tt.wantState == transactionStateCommit {
					if got := readFile(t, r, BinaryPath); got != tt.wantRuntime {
						t.Fatalf("runtime before recovery = %q", got)
					}
					// A second sync failure must not allow cleanup to get ahead
					// of the durable final journal.
					fresh.fs = &journalCleanupFaultFS{FileSystem: r, journalPath: tx.path, syncErr: syscall.EIO}
					if err := fresh.recoverInterruptedTransaction(context.Background(), 0); !errors.Is(err, syscall.EIO) {
						t.Fatalf("retry sync error = %v", err)
					}
					if !existsNoErr(r, tx.path) || !existsNoErr(r, plainCredentialRecoveryPath) {
						t.Fatal("uncertain commit discarded recovery material")
					}
					fresh.fs = r
				}
				if err := fresh.recoverInterruptedTransaction(context.Background(), 0); err != nil {
					t.Fatal(err)
				}
				if existsNoErr(r, tx.path) {
					t.Fatal("successful recovery left journal behind")
				}
			}
			if got := readFile(t, r, BinaryPath); got != tt.wantRuntime || existsNoErr(r, plainCredentialRecoveryPath) {
				t.Fatalf("recovery runtime = %q, want %q and no private recovery file", got, tt.wantRuntime)
			}
		})
	}
}

func TestRecoveryRetainsLegacyCommittedJournalWhenRuntimeMissing(t *testing.T) {
	i, r, runner, locker := setupInstaller(t, "ID=debian\nVERSION_ID=13\n")
	write(t, r, BinaryPath, "old-runtime", 0o755)
	write(t, r, FeishuPlainCredentialPath, "old-private", 0o600)
	i.fs = &commitFailureFS{RootFS: r, failAt: "sync"}
	if _, err := i.Install(context.Background(), telegramOptions()); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	fresh := freshTestInstaller(t, r, runner, locker)
	tx, _, err := fresh.loadTransaction()
	if err != nil || tx == nil || tx.journal.State != transactionStateCommit {
		t.Fatalf("expected interrupted finalization, got tx=%v, err=%v", tx, err)
	}
	// Model the old version's failed rollback after removing the binary.
	if err := r.Remove(BinaryPath); err != nil {
		t.Fatal(err)
	}
	if err := fresh.recoverInterruptedTransaction(context.Background(), 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing runtime on recovery = %v", err)
	}
	if !existsNoErr(r, tx.path) || !existsNoErr(r, plainCredentialRecoveryPath) {
		t.Fatal("incomplete installation lost recovery material")
	}
}
