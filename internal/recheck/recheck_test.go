package recheck

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/security-update-notify/internal/statefile"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
)

func setup(t *testing.T, mode string) (statefile.Store, string) {
	t.Helper()
	store := statefile.Store{Dir: t.TempDir()}
	configPath := filepath.Join(t.TempDir(), "telegram.env")
	if err := os.WriteFile(configPath, []byte("DEDUP_MODE='"+mode+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return store, configPath
}

func TestSetAndCancelWhileWaiting(t *testing.T) {
	store, cfg := setup(t, "tiered")
	due := time.Now().Add(time.Hour)
	if err := Set(store.Dir, due); err != nil {
		t.Fatal(err)
	}
	if stamp, err := store.ReadInt(File); err != nil || stamp != due.Unix() {
		t.Fatalf("saved deadline %d, %v", stamp, err)
	}
	path := filepath.Join(store.Dir, File)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("deadline permissions: %v %v", info, err)
	}
	changed, err := watch(store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer changed.Close()
	if err := changed.wait(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatalf("deadline wait: %v", err)
	}
	// Remove just before blocking to exercise the read-to-sleep race.
	entered := false
	err = wait(store, cfg, time.Now, func(until time.Time) error {
		if entered {
			t.Fatal("did not observe cancellation")
		}
		entered = true
		if err := Set(store.Dir, time.Time{}); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := changed.wait(start.Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) >= 3*time.Second {
			t.Fatal("pending sleep was not interrupted")
		}
		return nil
	}, func(time.Duration, string, ...string) sysexec.Result {
		t.Fatal("cancelled check started")
		return sysexec.Result{}
	})
	if err != nil || !entered {
		t.Fatalf("pending check: entered=%t, err=%v", entered, err)
	}
	if err := Set(store.Dir, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled deadline left on disk: %v", err)
	}
}

func TestWaitResumesAndRetriesMissedRun(t *testing.T) {
	for _, offset := range []time.Duration{-48 * time.Hour, 30 * time.Minute} {
		t.Run(offset.String(), func(t *testing.T) {
			store, cfg := setup(t, "tiered")
			start := time.Unix(1770000000, 0)
			if err := Set(store.Dir, start.Add(offset)); err != nil {
				t.Fatal(err)
			}
			now := start
			var attempts []time.Time
			activeChecked := false
			err := wait(store, cfg, func() time.Time { return now }, func(due time.Time) error {
				if !due.After(now) || due.After(start.Add(2*time.Hour)) {
					t.Fatalf("unexpected deadline %s at %s", due, now)
				}
				now = due
				return nil
			}, func(timeout time.Duration, command string, args ...string) sysexec.Result {
				if timeout <= 0 || command != "systemctl" {
					t.Fatalf("unexpected command %s (%s)", command, timeout)
				}
				if slices.Equal(args, []string{"is-active", "--quiet", dailyTimer}) {
					activeChecked = true
					return sysexec.Result{}
				}
				if !activeChecked || !slices.Equal(args, []string{"start", mainService}) {
					t.Fatalf("unexpected command %q", args)
				}
				activeChecked = false
				attempts = append(attempts, now)
				switch len(attempts) {
				case 1:
					// Simulate a successful no-op when the installer owns the lock.
				case 2:
					// A different escalation is due before another retry.
					if err := Set(store.Dir, now.Add(45*time.Second)); err != nil {
						t.Fatal(err)
					}
				case 3:
					if err := Set(store.Dir, time.Time{}); err != nil {
						t.Fatal(err)
					}
				default:
					t.Fatal("unexpected repeat")
				}
				return sysexec.Result{}
			})
			first := start.Add(max(offset, 0))
			want := []time.Time{first, first.Add(retryDelay), first.Add(retryDelay + 45*time.Second)}
			if err != nil || !slices.Equal(attempts, want) {
				t.Fatalf("attempts=%v want=%v err=%v", attempts, want, err)
			}
		})
	}
}

func TestWaitDoesNotRunWithoutValidRequest(t *testing.T) {
	for _, mode := range []string{"daily", "interval", "once", "tiered"} {
		t.Run(mode, func(t *testing.T) {
			store, cfg := setup(t, mode)
			if err := Set(store.Dir, time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			calls := 0
			err := wait(store, cfg, time.Now, nil, func(_ time.Duration, command string, args ...string) sysexec.Result {
				calls++
				if command != "systemctl" || !slices.Equal(args, []string{"is-active", "--quiet", dailyTimer}) || mode != "tiered" || calls > 1 {
					t.Fatalf("unexpected command %s %q", command, args)
				}
				return sysexec.Result{Code: 3} // inactive
			})
			if err != nil || mode == "tiered" && calls != 1 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
	store, cfg := setup(t, "tiered")
	if err := wait(store, cfg, time.Now, nil, nil); err != nil {
		t.Fatalf("missing request: %v", err)
	}
	for _, invalid := range []string{"-1", "0", "253402300800", "not-a-timestamp"} {
		if err := store.WriteString(File, invalid); err != nil {
			t.Fatal(err)
		}
		if err := wait(store, cfg, time.Now, nil, nil); err == nil || strings.Contains(err.Error(), invalid) {
			t.Fatalf("invalid data reported as %v", err)
		}
	}
	if err := store.Remove(File); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cfg, filepath.Join(store.Dir, File)); err != nil {
		t.Fatal(err)
	}
	if err := wait(store, cfg, time.Now, nil, nil); err == nil {
		t.Fatal("accepted a deadline symlink")
	}
}

func TestWaitRetriesOnlyAfterTransientFailures(t *testing.T) {
	store, cfg := setup(t, "tiered")
	start := time.Unix(1770000000, 0)
	if err := Set(store.Dir, start); err != nil {
		t.Fatal(err)
	}
	now := start
	var calls []string
	err := wait(store, cfg, func() time.Time { return now }, func(due time.Time) error {
		if !due.After(now) || due.After(start.Add(2*retryDelay)) {
			t.Fatalf("unexpected deadline %s", due)
		}
		now = due
		return nil
	}, func(_ time.Duration, _ string, args ...string) sysexec.Result {
		calls = append(calls, args[0])
		switch len(calls) {
		case 1:
			return sysexec.Result{Err: errors.New("bus unavailable")}
		case 2, 4:
			return sysexec.Result{}
		case 3:
			if now.Sub(start) != retryDelay {
				t.Fatal("did not back off after bus failure")
			}
			return sysexec.Result{Code: 1}
		case 5:
			if err := Set(store.Dir, time.Time{}); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("repeated after cancellation")
		}
		return sysexec.Result{}
	})
	if err != nil || now.Sub(start) != 2*retryDelay || !slices.Equal(calls, []string{"is-active", "is-active", "start", "is-active", "start"}) {
		t.Fatalf("calls=%v time=%s err=%v", calls, now.Sub(start), err)
	}
}
