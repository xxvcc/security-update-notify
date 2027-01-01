// Package recheck schedules urgent follow-ups through the installed SUN service.
// The normal run owns the deadline under its existing lock. The waiter only
// reads it and asks systemd to start the same service as the daily timer.
package recheck

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/statefile"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
)

const (
	File        = "recheck.at"
	Dir         = "/var/lib/security-update-notify"
	StatePath   = Dir + "/" + File
	dailyTimer  = "security-update-notify.timer"
	mainService = "security-update-notify.service"
	retryDelay  = 5 * time.Minute
	maxEpoch    = 253402300799 // Last second of year 9999.
)

// Set persists an absolute Unix deadline. A zero time cancels the follow-up.
func Set(dir string, due time.Time) error {
	store := statefile.Store{Dir: dir}
	if due.IsZero() {
		return store.Remove(File)
	}
	if due.Unix() <= 0 || due.Unix() > maxEpoch {
		return errors.New("invalid urgent recheck deadline")
	}
	return store.WriteInt(File, due.Unix())
}

// Wait starts the helper. The regular service still owns notification delivery.
func Wait() error {
	if os.Geteuid() != 0 {
		return errors.New("urgent recheck requires the installed system service")
	}
	changed, err := watch(Dir)
	if err != nil {
		return err
	}
	defer changed.Close()
	return wait(statefile.Store{Dir: Dir}, "/etc/security-update-notify/telegram.env", time.Now, changed.wait, sysexec.RunTimeout)
}

func wait(store statefile.Store, configPath string, now func() time.Time, sleepUntil func(time.Time) error, run func(time.Duration, string, ...string) sysexec.Result) error {
	var lastAttempt time.Time
	for {
		stamp, err := store.ReadInt(File)
		if err != nil || stamp > maxEpoch {
			return errors.New("cannot read urgent recheck deadline")
		}
		if stamp == 0 {
			return nil
		}
		cfg, err := config.Load(configPath)
		if err != nil {
			return errors.New("cannot verify urgent recheck mode")
		}
		if cfg.Get("DEDUP_MODE") != "tiered" {
			return nil
		}
		due := time.Unix(stamp, 0)
		if !due.After(lastAttempt) {
			// Back off only an already attempted slot. An unrelated incident
			// can legitimately schedule a new check sooner than retryDelay.
			due = lastAttempt.Add(retryDelay)
		}
		if current := now(); current.Before(due) {
			// Re-evaluate wall time after clock corrections or suspend. No
			// waiter exists when the deadline has been cleared.
			if limit := current.Add(time.Minute); limit.Before(due) {
				due = limit
			}
			if err := sleepUntil(due); err != nil {
				return err
			}
			continue
		}
		if result := run(15*time.Second, "systemctl", "is-active", "--quiet", dailyTimer); result.Err != nil || result.Code != 0 {
			if result.Err == nil && result.Code == 3 {
				return nil // operator stopped the timer
			}
			fmt.Fprintln(os.Stderr, "Cannot verify daily timer activity. Retrying later.")
			lastAttempt = now()
			continue
		}
		// A concurrent run or installer can hold the runtime lock. Even a
		// successful start can then leave the old deadline outstanding.
		result := run(16*time.Minute, "systemctl", "start", mainService)
		if result.Err != nil || result.Code != 0 {
			fmt.Fprintln(os.Stderr, "Urgent recheck did not complete successfully. Checking the saved deadline again.")
		}
		lastAttempt = now()
	}
}

type watcher struct{ *os.File }

// Watch the directory so atomic replacements and removals immediately wake a
// pending wait. Start watching before reading to avoid losing a cancellation.
func watch(dir string) (watcher, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return watcher{}, err
	}
	const events = syscall.IN_MOVED_TO | syscall.IN_MOVED_FROM | syscall.IN_DELETE | syscall.IN_CLOSE_WRITE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF
	if _, err := syscall.InotifyAddWatch(fd, dir, events|syscall.IN_DONT_FOLLOW|syscall.IN_ONLYDIR); err != nil {
		_ = syscall.Close(fd)
		return watcher{}, err
	}
	return watcher{os.NewFile(uintptr(fd), "recheck inotify")}, nil
}

func (w watcher) wait(due time.Time) error {
	if err := w.SetReadDeadline(due); err != nil {
		return err
	}
	var events [4096]byte
	_, err := w.Read(events[:])
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	return err
}
