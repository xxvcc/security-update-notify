package run

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/xxvcc/security-update-notify/internal/filetrust"
	"github.com/xxvcc/security-update-notify/internal/statefile"
)

const (
	statusFile       = "status.json"
	statusSchema     = 1
	statusMaxBytes   = 4 << 10 // matches statefile.Store
	statusStaleAfter = 36 * time.Hour
)

var errInvalidHistory = errors.New("invalid run history")

// Only bounded facts and allow-listed codes belong on disk. Neither messages,
// command output, credential identifiers nor API error text are recorded.
type statusHistory struct {
	Schema              int                      `json:"schema_version"`
	LastStarted         time.Time                `json:"last_started"`
	Unfinished          bool                     `json:"unfinished"`
	LastCompleted       *time.Time               `json:"last_completed"`
	LastSuccess         *time.Time               `json:"last_success"`
	ConsecutiveFailures int                      `json:"consecutive_failures"`
	FailureReason       string                   `json:"failure_reason"`
	Decision            string                   `json:"decision"`
	Check               *statusFacts             `json:"check"`
	Channels            map[string]statusChannel `json:"channels"`
}

type statusFacts struct {
	Backend         string   `json:"backend"`
	Complete        bool     `json:"complete"`
	PendingSecurity *int     `json:"pending_security"`
	PendingComplete bool     `json:"pending_complete"`
	RebootRequired  *bool    `json:"reboot_required"`
	ServiceRestart  *bool    `json:"service_restart"`
	Risks           []string `json:"risks"`
	UpdateAvailable *bool    `json:"sun_update_available"`
}

type statusChannel struct {
	Decision        string     `json:"decision"`
	LastResult      string     `json:"last_result"`
	LastResultAt    *time.Time `json:"last_result_at"`
	LastDeliveredAt *time.Time `json:"last_delivered_at"`
}

var (
	statusDecisions  = []string{"unknown", "silent", "alert", "ok", "config_error", "unsupported_backend", "state_error", "recovery", "update", "summary", "deduplicated"}
	channelDecisions = []string{"sent", "deduplicated", "config_error", "send_failed", "state_error", "sent_state_error", "skipped"}
	failureReasons   = []string{"interrupted", "config_error", "unsupported_backend", "state_error", "send_failed", "restart_unknown", "pending_unknown", "eol_unknown", "update_unknown", "incomplete", "failed"}
	riskNames        = []string{"reboot", "kernel", "service_restart", "update_health", "patch", "eol"}
)

func validStatusChannel(name string) bool {
	return name == "telegram" || name == "feishu"
}

func (h *statusHistory) valid() bool {
	if h.Schema != statusSchema || h.LastStarted.IsZero() || h.Channels == nil ||
		(h.LastSuccess != nil && h.LastSuccess.IsZero()) ||
		h.ConsecutiveFailures < 0 || (h.ConsecutiveFailures == 0) != (h.FailureReason == "") ||
		(h.FailureReason != "" && !slices.Contains(failureReasons, h.FailureReason)) {
		return false
	}
	if h.LastCompleted == nil {
		if !h.Unfinished || h.Decision != "" || h.LastSuccess != nil || h.Check != nil || len(h.Channels) != 0 {
			return false
		}
	} else if !slices.Contains(statusDecisions, h.Decision) || h.LastCompleted.IsZero() {
		return false
	}
	if check := h.Check; check != nil {
		if (check.Backend != "apt" && check.Backend != "dnf") || check.Risks == nil ||
			(check.PendingComplete && check.PendingSecurity == nil) ||
			(check.PendingSecurity != nil && *check.PendingSecurity < 0) {
			return false
		}
		for _, risk := range check.Risks {
			if !slices.Contains(riskNames, risk) {
				return false
			}
		}
	}
	for name, result := range h.Channels {
		if !validStatusChannel(name) || !slices.Contains(channelDecisions, result.Decision) ||
			(result.LastResult == "") != (result.LastResultAt == nil) ||
			(result.LastResult != "" && !slices.Contains(channelDecisions, result.LastResult)) {
			return false
		}
	}
	return true
}

// Status can be queried concurrently with a check. Atomic replacement means
// readers see either the start marker plus old results, or all new results.
func readStatusHistory(dir string) (*statusHistory, error) {
	h, err := readHistory[statusHistory](dir, statusFile)
	if h != nil && !h.valid() {
		return nil, errInvalidHistory
	}
	return h, err
}

// Absence means no prior run. An empty or damaged history must never be
// treated as first delivery. Both types use private atomic JSON files.
func readHistory[T any](dir, name string) (*T, error) {
	directory, exists, err := filetrust.OpenExistingDirectory(dir, os.Geteuid())
	if err != nil || !exists {
		return nil, err
	}
	defer directory.Close()
	fd, err := syscall.Openat(int(directory.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := filetrust.ValidateRegular(info, os.Geteuid(), 0o077, true); err != nil || info.Size() > statusMaxBytes {
		return nil, errInvalidHistory
	}
	data, err := io.ReadAll(io.LimitReader(f, statusMaxBytes+1))
	if err != nil {
		return nil, err
	}
	var h T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if len(data) > statusMaxBytes || decoder.Decode(&h) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errInvalidHistory
	}
	return &h, nil
}

type runStatusRecorder struct {
	store   statefile.Store
	history *statusHistory
	results map[string]string
}

func (r *runStatusRecorder) save() error {
	if !r.history.valid() {
		return errInvalidHistory
	}
	raw, err := json.Marshal(r.history)
	if err != nil {
		return err
	}
	return r.store.WriteString(statusFile, string(raw))
}

func (h *statusHistory) failed(reason string) {
	if h.ConsecutiveFailures < math.MaxInt32 {
		h.ConsecutiveFailures++
	}
	h.FailureReason = reason
}

// beginRunStatus runs under the normal execution lock. A prior unfinished
// record therefore represents an interrupted invocation, never a live peer.
func beginRunStatus(started time.Time) (*runStatusRecorder, error) {
	store := statefile.Store{Dir: stateDirPath()}
	h, err := readStatusHistory(store.Dir)
	if err != nil {
		return nil, err
	}
	if h == nil {
		h = &statusHistory{Schema: statusSchema, Channels: make(map[string]statusChannel)}
	} else if h.Unfinished {
		h.failed("interrupted")
	}
	h.LastStarted = started.UTC()
	h.Unfinished = true
	rec := &runStatusRecorder{store: store, history: h, results: make(map[string]string)}
	if err := rec.save(); err != nil {
		return nil, err
	}
	return rec, nil
}

func (r *runStatusRecorder) channel(name, result string) {
	if r == nil || !validStatusChannel(name) || !slices.Contains(channelDecisions, result) {
		return
	}
	r.results[name] = result
}

func (r *runStatusRecorder) finish(in *Input, decision string, exitCode int, finished time.Time) error {
	if r == nil {
		return nil
	}
	if !slices.Contains(statusDecisions, decision) || (in != nil && in.Test) {
		return errInvalidHistory
	}
	h := r.history
	end := finished.UTC()
	h.LastCompleted = &end
	h.Unfinished = false
	h.Decision = decision
	h.Check = historicalFacts(in)
	for name, old := range h.Channels {
		old.Decision = "skipped"
		h.Channels[name] = old
	}
	for name, result := range r.results {
		ch := h.Channels[name]
		ch.Decision = result
		if result != "skipped" && result != "deduplicated" {
			ch.LastResult = result
			ch.LastResultAt = &end
			if result == "sent" || result == "sent_state_error" {
				ch.LastDeliveredAt = &end
			}
		}
		h.Channels[name] = ch
	}
	if reason := r.failureReason(in, decision, exitCode); reason != "" {
		h.failed(reason)
	} else {
		h.LastSuccess = &end
		h.ConsecutiveFailures = 0
		h.FailureReason = ""
	}
	return r.save()
}

func (r *runStatusRecorder) failureReason(in *Input, decision string, exitCode int) string {
	switch decision {
	case "config_error", "unsupported_backend", "state_error":
		return decision
	}
	for _, name := range []string{"telegram", "feishu"} {
		switch result := r.results[name]; result {
		case "config_error", "send_failed":
			return result
		case "state_error", "sent_state_error":
			return "state_error"
		}
	}
	if exitCode != 0 {
		return "failed"
	}
	if in == nil || (in.Backend != "apt" && in.Backend != "dnf") {
		return "incomplete"
	}
	if in.RecoveryKnown && decision != "unknown" {
		return ""
	}
	switch {
	case in.Patch.StateError:
		return "state_error"
	case in.Restart.ProbeIssue != "":
		return "restart_unknown"
	case !in.Pending.Known:
		return "pending_unknown"
	case in.Patch.SelfUpdateCheckErr:
		return "update_unknown"
	case in.EOLEnabled && !in.EOL.Known:
		return "eol_unknown"
	default:
		return "incomplete"
	}
}

func historicalFacts(in *Input) *statusFacts {
	if in == nil || (in.Backend != "apt" && in.Backend != "dnf") {
		return nil
	}
	facts := &statusFacts{
		Backend: in.Backend, Complete: in.RecoveryKnown, PendingComplete: in.Pending.Known,
		Risks: []string{},
	}
	if !in.Patch.SelfUpdateCheckErr && (in.Patch.UpdateAvailable || in.Patch.LatestVersion != "") {
		available := in.Patch.UpdateAvailable
		facts.UpdateAvailable = &available
	}
	if in.Pending.Known || in.Pending.Count > 0 {
		count := in.Pending.Count
		facts.PendingSecurity = &count
	}
	if (in.Restart.ProbeIssue == "" && !in.Restart.KernelAttention) || in.Restart.RebootRequired {
		reboot := in.Restart.RebootRequired
		facts.RebootRequired = &reboot
	}
	if in.Restart.ProbeIssue == "" || in.Restart.ServiceRestart() {
		services := in.Restart.ServiceRestart()
		facts.ServiceRestart = &services
	}
	for _, risk := range []struct {
		name   string
		active bool
	}{
		{"reboot", in.Restart.RebootRequired}, {"kernel", in.Restart.KernelAttention}, {"service_restart", in.Restart.ServiceRestart()},
		{"update_health", in.Health.Attention}, {"patch", in.Patch.RiskAttention}, {"eol", in.EOL.Attention},
	} {
		if risk.active {
			facts.Risks = append(facts.Risks, risk.name)
		}
	}
	return facts
}
