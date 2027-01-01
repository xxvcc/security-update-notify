package run

import (
	"encoding/json"
	"maps"
	"strings"
	"time"

	"github.com/xxvcc/security-update-notify/internal/statefile"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
)

// Fixed categories keep user-controlled text, package names and changing
// measurements out of both the state files and the reminder clocks.
type priority int

const (
	normal priority = iota + 1
	important
	critical
)

type incident struct {
	Since         int64    `json:"since"`
	Level         priority `json:"level"`
	CriticalSince int64    `json:"critical,omitempty"`
	Failure       int64    `json:"failure,omitempty"`
}

type receipt struct {
	Since int64    `json:"since"`
	Level priority `json:"level"`
	Sent  int64    `json:"sent"`
}

type observations struct {
	open map[string]incident
	seen map[string]bool
	next time.Time
}

func validCategory(k string) bool {
	switch k {
	case "reboot", "services", "pending", "eol", "timer", "failure", "stale", "disk", "systemd",
		"policy", "disabled", "blocked", "packages", "integrity", "repository", "checks", "state", "restart-check":
		return true
	}
	return false
}

func healthCategory(code string) string {
	switch code {
	case "disabled", "inactive":
		return "timer"
	case "failed":
		return "failure"
	case "never-success", "stale":
		return "stale"
	case "disk":
		return "disk"
	default:
		return "systemd"
	}
}

func patchCategory(code string) string {
	switch code {
	case "reboot-stale":
		return "reboot"
	case "service-restart-stale":
		return "services"
	case "pending-stale":
		return "pending"
	case "apt-periodic-disabled", "apt-unattended-disabled", "dnf-apply-updates-disabled":
		return "disabled"
	case "dpkg-audit", "apt-broken", "dnf-broken":
		return "integrity"
	case "dpkg-query-failed", "apt-check", "dnf-check":
		return "packages"
	case "patch-state-write":
		return "state"
	case "restart-probe-failed":
		return "restart-check"
	}
	switch {
	case strings.HasPrefix(code, "blocked-packages-"):
		return "blocked"
	case strings.Contains(code, "repository") || strings.Contains(code, "metadata") || strings.HasPrefix(code, "apt-daily-"):
		return "repository"
	case strings.HasSuffix(code, "failed") || strings.HasSuffix(code, "invalid") || strings.HasSuffix(code, "unreadable") || code == "dnf-automatic-config":
		return "checks"
	default:
		return "policy"
	}
}

func (in Input) detected() map[string]priority {
	active := make(map[string]priority)
	if in.Restart.RebootRequired || in.Restart.KernelAttention {
		active["reboot"] = normal
	}
	if in.Restart.ServiceRestart() {
		active["services"] = normal
	}
	if in.EOL.Attention {
		active["eol"] = important
	}
	for _, d := range in.Health.Details {
		active[healthCategory(d.Code)] = important
	}
	if in.Health.Stopped {
		active["timer"] = critical
	}
	if in.Health.Attention && len(in.Health.Details) == 0 {
		active["systemd"] = important
	}
	for _, d := range in.Patch.Details {
		key := patchCategory(d.Code)
		switch key {
		case "pending":
			active[key] = normal
		case "disabled":
			if d.Code == "dnf-apply-updates-disabled" && !in.Health.DNFUsesApplyUpdates {
				active[key] = important
			} else {
				active[key] = critical
			}
		default:
			active[key] = important
		}
	}
	if in.Patch.RiskAttention && len(in.Patch.Details) == 0 {
		active["checks"] = important
	}
	return active
}

// Critical slots are anchored to the escalation, even after delayed runs,
// failed deliveries and intervening manual checks. Never replay missed slots.
func nextCritical(start, after int64) int64 {
	if after < start+1800 {
		return start + 1800
	}
	if after < start+7200 {
		return start + 7200
	}
	return start + 7200 + ((after-start-7200)/14400+1)*14400
}

func calendarAfter(stamp int64, days int) time.Time {
	return time.Unix(stamp, 0).AddDate(0, 0, days)
}

func calendarDue(stamp int64, days int, now int64) bool {
	return calendarAfter(stamp, days).Format(time.DateOnly) <= time.Unix(now, 0).Format(time.DateOnly)
}

func (o *observations) schedule(when int64) {
	if o.next.IsZero() || when < o.next.Unix() {
		o.next = time.Unix(when, 0)
	}
}

func (in Input) tracks(k string) bool {
	switch k {
	case "eol":
		return in.EOLEnabled
	case "reboot", "services", "restart-check", "state", "pending":
		return true
	default:
		return in.HealthEnabled
	}
}

// A missing EOL date or an unavailable SUN release server can postpone
// recovery notices. Only gaps in the relevant probe justify extra polling.
func (in Input) missingProbe(key string, active map[string]priority) bool {
	switch key {
	case "timer", "failure":
		if in.Health.SystemdKnown {
			return false
		}
	case "integrity", "disabled":
		for _, d := range in.Patch.Details {
			switch d.Code {
			case "dnf-generation-probe-failed":
				return true
			case "apt-config-unreadable", "dnf-automatic-config", "dnf-automatic-config-invalid":
				if key == "disabled" {
					return true
				}
			}
		}
		return key == "integrity" && active["packages"] != 0
	}
	return !in.RecoveryKnown || active["systemd"] != 0 || active["checks"] != 0 || active["packages"] != 0
}

func (b *notificationBatch) observe(previous map[string]incident) observations {
	o := observations{open: make(map[string]incident), seen: make(map[string]bool)}
	now, in := b.now, b.in
	active := in.detected()
	for k, level := range active {
		x := previous[k]
		if x.Since == 0 || x.Since > now || x.CriticalSince > now {
			// Preserve the actual maintenance age, including a restart first
			// seen before upgrading from a single-clock version.
			since := now
			switch k {
			case "reboot":
				since = in.Patch.RebootSince
			case "services":
				since = in.Patch.ServiceSince
			case "pending":
				since = in.Patch.PendingSince
			}
			if since <= 0 || since > now {
				since = now
			}
			x = incident{Since: since}
		}
		switch k {
		case "reboot", "services":
			days := nonNegativeConfig(b.cfg, "RESTART_ALERT_DAYS", 7)
			if days > 0 && calendarDue(x.Since, days, now) {
				level = important
			}
		case "timer":
			if active["systemd"] != 0 && x.Level == critical && !in.Health.Stopped {
				o.open[k] = x
				continue
			}
		case "failure":
			// Polling the same failed service twice is not a second attempt.
			failed := in.Health.FailureUnix
			if in.Pending.Known && in.Pending.Crit > 0 && failed > 0 {
				if x.Failure > 0 && (failed > x.Failure || x.Level == critical && failed == x.Failure) {
					level = critical
				}
				x.Failure = failed
			} else if in.Pending.Known && failed > 0 {
				x.Failure = 0
			} else if x.Level == critical {
				o.open[k] = x
				continue
			}
		case "integrity":
			if now-x.Since >= 1800 {
				level = critical
			} else {
				o.schedule(x.Since + 1800)
			}
		}
		if level == critical {
			if x.Level != critical {
				x.CriticalSince = now
			}
		} else {
			x.CriticalSince = 0
		}
		x.Level = level
		o.open[k] = x
		o.seen[k] = true
	}
	// Keep the last positive observation across gaps. Unknown is neither
	// evidence of recovery nor permission to repeat a stale critical alert.
	for k, x := range previous {
		if _, exists := o.open[k]; exists {
			continue
		}
		if !in.tracks(k) {
			continue
		}
		if in.missingProbe(k, active) && x.Since <= now && x.CriticalSince <= now {
			o.open[k] = x
			if k == "integrity" && x.Level != critical {
				o.schedule(nextCritical(x.Since, now))
			}
		}
	}
	for _, x := range o.open {
		if x.Level == critical {
			o.schedule(nextCritical(x.CriticalSince, now))
		}
	}
	return o
}

const incidentFile = "incidents.json"

func (b *notificationBatch) prepare(persist bool) error {
	b.obs = observations{}
	if b.in.Test {
		return nil
	}
	s := statefile.Store{Dir: stateDirPath()}
	if b.cfg.Get("DEDUP_MODE") != "tiered" {
		if persist {
			return s.Remove(incidentFile)
		}
		return nil
	}
	h, err := readHistory[map[string]incident](s.Dir, incidentFile)
	var prev map[string]incident
	if h != nil {
		if *h == nil {
			err = errInvalidHistory
		}
		prev = *h
		for k, x := range prev {
			if !validCategory(k) || x.Since <= 0 || x.Failure < 0 || x.Level < normal || x.Level > critical ||
				(x.Level == critical && x.CriticalSince < x.Since) || (x.Level != critical && x.CriticalSince != 0) {
				err = errInvalidHistory
				prev = nil
				break
			}
		}
	}
	b.obs = b.observe(prev)
	if err != nil || !persist || maps.Equal(prev, b.obs.open) {
		return err
	}
	if len(b.obs.open) == 0 {
		return s.Remove(incidentFile)
	}
	body, err := json.Marshal(b.obs.open)
	if err != nil {
		return err
	}
	return s.WriteString(incidentFile, string(body))
}

func (r receipt) due(x incident, now int64) bool {
	if r.Since != x.Since || r.Sent > now || r.Level < x.Level {
		return true
	}
	switch x.Level {
	case critical:
		return r.Sent < x.CriticalSince || now >= nextCritical(x.CriticalSince, r.Sent)
	case important:
		return calendarDue(r.Sent, 1, now)
	default:
		return calendarDue(r.Sent, 3, now)
	}
}

func (b *notificationBatch) plan(h reminderHistory, legacyDue, changed bool, sent int64) (string, reminderHistory, Input) {
	in := b.in
	o := b.obs
	if o.open == nil {
		h.Receipts = nil
		kind, next := b.choose(h, legacyDue)
		return kind, next, in
	}
	// 3.5.0 has one delivery clock. Adopt it only when the complete
	// maintenance hash still matches. Critical escalation always wins.
	migrate := len(h.Receipts) == 0 && !legacyDue && sent > 0 && sent <= b.now
	h.Receipts = maps.Clone(h.Receipts)
	if h.Receipts == nil {
		h.Receipts = make(map[string]receipt)
	}
	recovered := int64(0)
	confirmed := in.RecoveryKnown && !o.seen["systemd"] && !o.seen["checks"] && !o.seen["packages"]
	for k, r := range h.Receipts {
		if _, ok := o.open[k]; ok || !confirmed && in.tracks(k) {
			continue
		}
		delete(h.Receipts, k)
		if r.Level >= important && confirmed && b.cfg.Get("NOTIFY_RECOVERY") == "1" && in.tracks(k) {
			if recovered == 0 || r.Since < recovered {
				recovered = r.Since
			}
		}
	}
	due := make(map[string]bool)
	var highest priority
	for k := range o.seen {
		x := o.open[k]
		if migrate && x.Level != critical {
			h.Receipts[k] = receipt{Since: x.Since, Level: x.Level, Sent: sent}
		}
		if !b.flags.NoDedupe && !changed && !h.Receipts[k].due(x, b.now) {
			continue
		}
		h.Receipts[k] = receipt{Since: x.Since, Level: x.Level, Sent: b.now}
		due[k] = true
		if x.Level < highest {
			continue
		}
		when := nextCritical(x.CriticalSince, b.now)
		switch x.Level {
		case normal:
			when = calendarAfter(b.now, 3).Unix()
			if days := nonNegativeConfig(b.cfg, "RESTART_ALERT_DAYS", 7); days > 0 && (k == "reboot" || k == "services") {
				when = min(when, calendarAfter(x.Since, days).Unix())
			}
		case important:
			when = calendarAfter(b.now, 1).Unix()
			if k == "integrity" {
				when = x.Since + 1800
			}
		}
		if x.Level > highest || when < in.NextUnix || when == in.NextUnix && x.Since < in.SinceUnix {
			highest = x.Level
			in.SinceUnix = x.Since
			in.NextUnix = when
			in.NextRecheck = k == "integrity" || x.Level == critical
		}
	}
	h.Incident = recovered != 0
	kind, next := b.choose(h, len(due) > 0 || !in.hasIncident() && legacyDue)
	next.Incident = len(next.Receipts) > 0
	if !next.Incident {
		next.Receipts = nil
	}
	if recovered > 0 && len(due) == 0 {
		kind = "recovery"
		in.SinceUnix = recovered
	}
	in.ObservedUnix = b.now
	in.Recovered = recovered > 0 && len(o.open) > 0
	in.Severity = [...]string{"info", "normal", "important", "critical"}[highest]
	if in.hasIncident() {
		in.filterDue(due)
	}
	return kind, next, in
}

// Render only issues due on this channel. The full maintenance hash is kept
// separately so switching back to a fixed reminder mode remains compatible.
func (in *Input) filterDue(due map[string]bool) {
	if !due["reboot"] {
		in.Restart.RebootRequired = false
		in.Restart.KernelAttention = false
		in.Restart.RebootPkgs = ""
	}
	if !due["services"] {
		in.Restart.RestartAttention = false
		in.Restart.RestartSummary = ""
	}
	if !due["eol"] {
		in.EOL = watchdog.EOL{Known: in.EOL.Known}
	}
	if !due["pending"] && !due["blocked"] && !due["failure"] {
		in.Pending = watchdog.Pending{Known: in.Pending.Known}
	}
	if len(in.Health.Details) > 0 {
		in.Health.TxtZH, in.Health.TxtEN, in.Health.Attention = dueText(in.Health.Details, healthCategory, due)
	} else if !due["systemd"] && !due["timer"] {
		in.Health = watchdog.Health{}
	}
	if len(in.Patch.Details) > 0 {
		in.Patch.TxtZH, in.Patch.TxtEN, in.Patch.RiskAttention = dueText(in.Patch.Details, patchCategory, due)
	} else if !due["checks"] {
		in.Patch.TxtZH = ""
		in.Patch.TxtEN = ""
		in.Patch.RiskAttention = false
	}
}

func dueText(details []watchdog.Issue, category func(string) string, due map[string]bool) (string, string, bool) {
	var zh, en []string
	for _, d := range details {
		if due[category(d.Code)] {
			zh = append(zh, "• "+d.ZH)
			en = append(en, "• "+d.EN)
		}
	}
	return strings.Join(zh, "\n"), strings.Join(en, "\n"), len(zh) > 0
}
