package run

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/osrel"
	"github.com/xxvcc/security-update-notify/internal/textsafe"
)

// StatusOpts controls a read-only local query. The JSON schema is independent
// of display language. An unreadable config is represented by a nil cfg.
type StatusOpts struct {
	Version string
	Lang    i18n.Lang
	JSON    bool
	Systemd SystemdQuery
}

type localStatus struct {
	Schema       int            `json:"schema_version"`
	Version      string         `json:"version"`
	ObservedAt   time.Time      `json:"observed_at"`
	Host         string         `json:"host"`
	OS           string         `json:"os"`
	Kernel       string         `json:"kernel"`
	Backend      string         `json:"backend"`
	Config       string         `json:"config"`
	Channels     []string       `json:"channels"`
	Timer        statusTimer    `json:"timer"`
	HistoryState string         `json:"history_state"`
	History      *statusHistory `json:"history"`
}

type statusTimer struct {
	Enabled *bool      `json:"enabled"`
	Active  *bool      `json:"active"`
	NextRun *time.Time `json:"next_run"`
}

// Status never collects package data, resolves public IPs, probes credentials,
// checks releases, or acquires a lock. A partial report remains usable when
// a configuration or history file cannot safely be read.
func Status(cfg *config.Config, opts StatusOpts) int {
	report := localRunStatus(cfg, opts, time.Time{})
	var err error
	if opts.JSON {
		err = json.NewEncoder(os.Stdout).Encode(report)
	} else {
		_, err = fmt.Fprint(os.Stdout, report.render(opts.Lang))
	}
	if err != nil {
		return 1
	}
	if report.Config == "unreadable" || report.Config == "invalid" || report.HistoryState == "unreadable" {
		say(os.Stderr, opts.Lang, "部分本机状态不可读，请检查运行权限、配置和状态文件。", "Some local status data is unreadable. Check permissions, configuration and the history file.")
		return 1
	}
	return 0
}

// hostname -f can invoke DNS. Both status and single-channel tests only
// need the configured label or the host name reported by the local kernel.
func localHostLabel(cfg *config.Config) string {
	if cfg != nil && cfg.Get("HOST_LABEL") != "" {
		return textsafe.SingleLine(cfg.Get("HOST_LABEL"))
	}
	name, _ := os.Hostname()
	return textsafe.SingleLine(orDefault(name, "unknown"))
}

func localRunStatus(cfg *config.Config, opts StatusOpts, now time.Time) localStatus {
	// Capture history before the clock and potentially slow systemctl calls.
	// A concurrent completion must not appear to come from the future.
	h, historyErr := readStatusHistory(stateDirPath())
	if now.IsZero() {
		now = time.Now()
	}
	release := osrel.ReadFirst(osReleasePath, osReleaseFallbackPath)
	report := localStatus{
		Schema: statusSchema, Version: textsafe.SingleLine(opts.Version), ObservedAt: now.UTC(),
		Host: localHostLabel(cfg), OS: textsafe.SingleLine(orDefault(release.PrettyName, "unknown")),
		Kernel: textsafe.SingleLine(kernelRelease()), Backend: osrel.AutoBackend(release),
		Timer: readStatusTimer(systemdQueryOrDefault(opts.Systemd), now),
	}
	switch {
	case cfg == nil:
		report.Config = "unreadable"
	case len(cfg.Map()) == 0:
		report.Config = "missing"
	default:
		report.Config = "loaded"
		if backend := cfg.Get("BACKEND"); backend != "" && backend != "auto" {
			if backend == "apt" || backend == "dnf" {
				report.Backend = backend
			} else {
				report.Config = "invalid"
				report.Backend = "unknown"
			}
		}
		channels, err := configuredChannels(cfg)
		if err != nil {
			report.Config = "invalid"
		} else {
			report.Channels = channels
		}
	}
	report.History = h
	switch {
	case historyErr != nil:
		report.HistoryState = "unreadable"
	case h == nil:
		report.HistoryState = "missing"
	case h.hasFutureTimestamp(now):
		report.HistoryState = "clock_skew"
	case h.LastCompleted == nil:
		report.HistoryState = "unknown"
		if now.Sub(h.LastStarted) > statusStaleAfter {
			report.HistoryState = "stale"
		}
	case now.Sub(*h.LastCompleted) > statusStaleAfter:
		report.HistoryState = "stale"
	default:
		report.HistoryState = "fresh"
	}
	return report
}

func (h *statusHistory) hasFutureTimestamp(now time.Time) bool {
	future := func(t *time.Time) bool { return t != nil && t.After(now) }
	if h.LastStarted.After(now) || future(h.LastCompleted) || future(h.LastSuccess) {
		return true
	}
	for _, ch := range h.Channels {
		if future(ch.LastResultAt) || future(ch.LastDeliveredAt) {
			return true
		}
	}
	return false
}

func readStatusTimer(query SystemdQuery, now time.Time) statusTimer {
	const unit = "security-update-notify.timer"
	var timer statusTimer
	if !query.Available() {
		return timer
	}
	// IsEnabled conflates a disabled timer with a failed systemctl command.
	if state, ok := query.ShowValue(unit, "UnitFileState"); ok {
		switch state {
		case "enabled", "enabled-runtime", "disabled", "masked", "masked-runtime", "static", "indirect":
			enabled := state == "enabled" || state == "enabled-runtime"
			timer.Enabled = &enabled
		}
	}
	if state, ok := query.ShowValue(unit, "ActiveState"); ok {
		switch state {
		case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance":
			active := state == "active"
			timer.Active = &active
		}
	}
	if timer.Active == nil || !*timer.Active {
		return timer
	}
	value, ok := query.ShowValue(unit, "NextElapseUSecRealtime")
	if !ok || value == "" || value == "n/a" || value == "infinity" {
		return timer
	}
	// systemctl --value prints calendar timestamps in the local timezone.
	next, err := time.ParseInLocation("Mon 2006-01-02 15:04:05 MST", strings.TrimSpace(value), time.Local)
	if err != nil {
		// Other systemd releases can expose a numeric timezone or ISO date.
		next, err = time.Parse(time.RFC3339, value)
		if err != nil {
			epoch := parseSystemdTime(value)
			if epoch <= 0 {
				return timer
			}
			next = time.Unix(epoch, 0)
		}
	}
	if next.After(now) && next.Year() <= 9999 {
		utc := next.UTC()
		timer.NextRun = &utc
	}
	return timer
}
