package run

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xxvcc/security-update-notify/internal/i18n"
)

func TestStatusTracksInterruptedIncompleteAndSuccessfulRuns(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", dir)
	t0 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	begin := func(offset time.Duration) *runStatusRecorder {
		t.Helper()
		rec, err := beginRunStatus(t0.Add(offset))
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	read := func() *statusHistory {
		t.Helper()
		h, err := readStatusHistory(dir)
		if err != nil || h == nil {
			t.Fatalf("history=%+v err=%v", h, err)
		}
		return h
	}
	in := Input{Backend: "apt", PublicIP: "private-value", Host: "private-value", RecoveryKnown: true}
	in.Pending.Known = true
	in.Pending.Count = 3
	in.Restart.RebootRequired = true
	in.Health.Attention = true
	in.Patch.TxtZH = "private-value"
	start := begin(0)
	if h := read(); !h.Unfinished || h.LastCompleted != nil || h.LastSuccess != nil || h.Check != nil {
		t.Fatalf("first start=%+v", h)
	}
	start.channel("telegram", "sent")
	start.channel("feishu", "sent")
	success := t0.Add(time.Minute)
	if err := start.finish(&in, "alert", 0, success); err != nil {
		t.Fatal(err)
	}
	h := read()
	if h.Unfinished || h.LastSuccess == nil || !h.LastSuccess.Equal(success) || h.Check == nil || *h.Check.PendingSecurity != 3 || !*h.Check.RebootRequired || strings.Join(h.Check.Risks, ",") != "reboot,update_health" {
		t.Fatalf("first completion=%+v", h)
	}
	rec := begin(time.Hour)
	if h := read(); !h.Unfinished || h.LastCompleted == nil || !h.LastCompleted.Equal(success) || h.Decision != "alert" {
		t.Fatalf("start lost earlier result=%+v", h)
	}
	rec.channel("telegram", "deduplicated")
	rec.channel("feishu", "send_failed")
	end := t0.Add(time.Hour + time.Minute)
	if err := rec.finish(&in, "alert", 1, end); err != nil {
		t.Fatal(err)
	}
	h = read()
	if h.ConsecutiveFailures != 1 || h.FailureReason != "send_failed" || !h.LastSuccess.Equal(success) {
		t.Fatalf("partial failure=%+v", h)
	}
	if tg := h.Channels["telegram"]; tg.Decision != "deduplicated" || tg.LastResult != "sent" || !tg.LastResultAt.Equal(success) {
		t.Fatalf("dedup replaced send=%+v", tg)
	}
	if fs := h.Channels["feishu"]; fs.LastResult != "send_failed" || !fs.LastDeliveredAt.Equal(success) || !fs.LastResultAt.Equal(end) {
		t.Fatalf("failure lost previous delivery=%+v", fs)
	}
	begin(2 * time.Hour) // simulated interruption between start and finish
	rec = begin(3 * time.Hour)
	if h := read(); h.ConsecutiveFailures != 2 || h.FailureReason != "interrupted" {
		t.Fatalf("interruption=%+v", h)
	}
	in.Pending.Known = false
	in.Pending.Count = 0
	in.RecoveryKnown = false
	in.Restart.RebootRequired = false
	in.Restart.ProbeIssue = "private-value"
	rec.channel("telegram", "skipped")
	if err := rec.finish(&in, "unknown", 0, t0.Add(3*time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}
	h = read()
	if h.ConsecutiveFailures != 3 || h.FailureReason != "restart_unknown" || h.Check.PendingSecurity != nil || h.Check.RebootRequired != nil || h.Check.ServiceRestart != nil || !h.LastSuccess.Equal(success) {
		t.Fatalf("incomplete probes=%+v", h)
	}
	if h.Channels["feishu"].LastResult != "send_failed" || h.Channels["telegram"].LastResult != "sent" {
		t.Fatalf("lost delivery=%+v", h.Channels)
	}
	in.Pending.Known = true
	in.RecoveryKnown = true
	in.Restart.ProbeIssue = ""
	in.Health.Attention = false
	rec = begin(4 * time.Hour)
	rec.channel("telegram", "private-value")
	rec.channel("private-value", "sent")
	end = t0.Add(4*time.Hour + time.Minute)
	if err := rec.finish(&in, "silent", 0, end); err != nil {
		t.Fatal(err)
	}
	h = read()
	if h.ConsecutiveFailures != 0 || h.FailureReason != "" || !h.LastSuccess.Equal(end) || h.Decision != "silent" || *h.Check.PendingSecurity != 0 || *h.Check.RebootRequired {
		t.Fatalf("recovery=%+v", h)
	}
	path := filepath.Join(dir, statusFile)
	body, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(body), "private-value") {
		t.Fatalf("non-public value reached history or read failed: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file=%v err=%v", info, err)
	}
}

func TestStatusRejectsUntrustedStorage(t *testing.T) {
	for _, tc := range []string{"symlink", "hard link", "unsafe mode", "unsafe directory", "directory symlink", "fifo", "oversized", "bad json", "unknown schema", "invalid code", "trailing data", "unknown field"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "state")
			t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", dir)
			if _, err := beginRunStatus(time.Now()); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, statusFile)
			valid, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			other := filepath.Join(root, "other")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch tc {
			case "symlink":
				must(os.Rename(file, other))
				must(os.Symlink(other, file))
			case "hard link":
				must(os.Link(file, other))
			case "unsafe mode":
				must(os.Chmod(file, 0o644))
			case "unsafe directory":
				must(os.Chmod(dir, 0o770))
			case "directory symlink":
				must(os.Rename(dir, other))
				must(os.Symlink(other, dir))
			case "fifo":
				must(os.Remove(file))
				must(syscall.Mkfifo(file, 0o600))
			case "oversized":
				must(os.WriteFile(file, []byte(strings.Repeat(" ", statusMaxBytes+1)), 0o600))
			case "bad json":
				must(os.WriteFile(file, []byte("{"), 0o600))
			case "unknown schema":
				must(os.WriteFile(file, []byte(strings.Replace(string(valid), `"schema_version":1`, `"schema_version":42`, 1)), 0o600))
			case "invalid code":
				must(os.WriteFile(file, []byte(strings.Replace(string(valid), `"channels":{}`, `"channels":{"telegram":{"decision":"secret-value"}}`, 1)), 0o600))
			case "trailing data":
				must(os.WriteFile(file, append(valid, []byte("{}")...), 0o600))
			case "unknown field":
				must(os.WriteFile(file, []byte(strings.Replace(string(valid), "{", `{"unexpected":true,`, 1)), 0o600))
			}
			if h, err := readStatusHistory(dir); err == nil || h != nil {
				t.Fatalf("accepted untrusted history=%+v err=%v", h, err)
			}
			if rec, err := beginRunStatus(time.Now()); err == nil || rec != nil {
				t.Fatalf("overwrote untrusted history=%+v err=%v", rec, err)
			}
		})
	}
}

func TestStatusReportsHistoryAgeAndTimerWithoutProbing(t *testing.T) {
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", t.TempDir())
	when := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	const unit = "security-update-notify.timer\x00"
	q := &recordingSystemdQuery{available: true, values: map[string]string{
		unit + "UnitFileState": "enabled", unit + "ActiveState": "active", unit + "NextElapseUSecRealtime": "Sat 2027-01-02 09:00:00 UTC",
	}}
	cfg := loadDeliveryConfig(t, "HOST_LABEL=local-node\nNOTIFY_CHANNELS=telegram,feishu\nTELEGRAM_BOT_TOKEN=123:private-value\nBACKEND=dnf\n")
	opts := StatusOpts{Version: "3.4.0", Systemd: q}
	rec, err := beginRunStatus(when.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	in := Input{Backend: "apt"}
	in.Pending.Count = 1 // known positive lower bound, incomplete query
	in.Restart.ProbeIssue = "incomplete"
	rec.channel("telegram", "sent_state_error")
	if err := rec.finish(&in, "alert", 1, when); err != nil {
		t.Fatal(err)
	}
	report := localRunStatus(cfg, opts, when.Add(time.Hour))
	if report.Host != "local-node" || report.Backend != "dnf" || report.History.Check.Backend != "apt" || report.HistoryState != "fresh" || report.History.FailureReason != "state_error" {
		t.Fatalf("report=%+v", report)
	}
	if report.Timer.Enabled == nil || !*report.Timer.Enabled || report.Timer.Active == nil || !*report.Timer.Active || report.Timer.NextRun == nil || !report.Timer.NextRun.Equal(when.Add(24*time.Hour)) {
		t.Fatalf("timer=%+v", report.Timer)
	}
	body, err := json.Marshal(report)
	if err != nil || strings.Contains(string(body), "private-value") || !strings.Contains(string(body), `"reboot_required":null`) {
		t.Fatalf("json=%s err=%v", body, err)
	}
	for _, lang := range []i18n.Lang{i18n.ZH, i18n.EN} {
		view := report.render(lang)
		for _, want := range []string{lang.Pick("历史值", "historical"), lang.Pick("至少 1", "at least 1"), lang.Pick("未知", "unknown"), lang.Pick("已发送，状态保存失败", "sent, state write failed")} {
			if !strings.Contains(view, want) {
				t.Fatalf("missing %q in %q", want, view)
			}
		}
	}
	if got := localRunStatus(cfg, opts, when.Add(statusStaleAfter+time.Second)); got.HistoryState != "stale" || got.Timer.NextRun != nil {
		t.Fatalf("stale status=%+v", got)
	}
	if got := localRunStatus(cfg, opts, when.Add(-time.Hour)); got.HistoryState != "clock_skew" {
		t.Fatalf("clock skew=%+v", got)
	}
	q.values[unit+"UnitFileState"] = "disabled"
	q.values[unit+"ActiveState"] = "inactive"
	if got := readStatusTimer(q, when); got.Active == nil || *got.Active || got.Enabled == nil || *got.Enabled || got.NextRun != nil {
		t.Fatalf("inactive timer=%+v", got)
	}
	q.showFailures = map[string]bool{unit + "UnitFileState": true, unit + "ActiveState": true}
	if got := readStatusTimer(q, when); got.Active != nil || got.Enabled != nil || got.NextRun != nil {
		t.Fatalf("unknown timer=%+v", got)
	}
}

type completingTimerQuery struct {
	recordingSystemdQuery
	complete func()
}

func (q *completingTimerQuery) Available() bool {
	q.complete()
	return false
}

func TestStatusConcurrentCompletion(t *testing.T) {
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", t.TempDir())
	writeTestCommand(t, t.TempDir(), "uname", "echo fixture-kernel")
	cfg := loadDeliveryConfig(t, "HOST_LABEL=fixture\n")
	start := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	rec, err := beginRunStatus(start.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the scheduled check completing while systemctl responds.
	query := &completingTimerQuery{complete: func() {
		if err := rec.finish(&Input{Backend: "apt", RecoveryKnown: true}, "silent", 0, start.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}}
	report := localRunStatus(cfg, StatusOpts{Systemd: query}, start)
	if report.History == nil || !report.History.Unfinished || report.HistoryState != "unknown" {
		t.Fatalf("history changed during query: state=%s history=%+v", report.HistoryState, report.History)
	}
}

func TestStatusClockCorrection(t *testing.T) {
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", t.TempDir())
	writeTestCommand(t, t.TempDir(), "uname", "echo fixture-kernel")
	cfg := loadDeliveryConfig(t, "HOST_LABEL=fixture\n")
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	// An earlier delivery used a fast clock. A silent run after clock
	// correction updates the check times but retains that delivery.
	for _, end := range []time.Time{now.Add(24 * time.Hour), now.Add(-time.Minute)} {
		rec, err := beginRunStatus(end.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		decision := "silent"
		if end.After(now) {
			rec.channel("telegram", "sent")
			decision = "alert"
		}
		if err := rec.finish(&Input{Backend: "apt", RecoveryKnown: true}, decision, 0, end); err != nil {
			t.Fatal(err)
		}
	}
	report := localRunStatus(cfg, StatusOpts{Systemd: &recordingSystemdQuery{}}, now)
	if report.HistoryState != "clock_skew" {
		t.Fatalf("future delivery: history_state=%s", report.HistoryState)
	}
}
