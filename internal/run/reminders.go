package run

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/dedup"
	"github.com/xxvcc/security-update-notify/internal/delivery"
	"github.com/xxvcc/security-update-notify/internal/statefile"
)

// A release announcement must not displace an incident's hash or alter the
// interval at which a host maintenance problem is reported.
func maintenanceFields(out Output, in Input) dedup.Fields {
	f := out.Fields
	if !in.Patch.UpdateAvailable {
		return f
	}
	f.HealthAttention = in.Health.Attention || in.Patch.RiskAttention
	var signals []string
	for _, s := range strings.Split(f.HealthSig, ",") {
		if s != "" && !strings.HasPrefix(s, "sun-update-") {
			signals = append(signals, s)
		}
	}
	f.HealthSig = ""
	if len(signals) > 0 {
		f.HealthSig = strings.Join(signals, ",") + ","
	}
	return f
}

func reminderMode(cfg *config.Config, in Input) (string, int) {
	mode := orDefault(cfg.Get("DEDUP_MODE"), "daily")
	if mode != "tiered" {
		return mode, dedupInterval(cfg)
	}
	if in.Health.Attention || in.Patch.Urgent || in.EOL.Attention || !in.hasIncident() {
		return "daily", 1
	}
	return "interval", 3
}

func (in Input) hasIncident() bool {
	return in.Restart.RebootRequired || in.Restart.RestartAttention || in.Health.Attention || in.Patch.RiskAttention || in.EOL.Attention
}

// Channel-local facts are tied to a recipient fingerprint, never a token or
// recipient ID. Commit only after successful delivery. A failed recovery can
// be retried even if the other platform already received its own recovery.
type reminderHistory struct {
	Receipts map[string]receipt `json:"receipts,omitempty"`
	Target   string             `json:"target"`
	Incident bool               `json:"incident,omitempty"`
	Version  string             `json:"version,omitempty"`
	Summary  int64              `json:"summary,omitempty"`
}

func readReminders(name, target string) (reminderHistory, error) {
	h := reminderHistory{Target: target}
	if !validStatusChannel(name) {
		return h, fmt.Errorf("invalid reminder channel")
	}
	previous, err := readHistory[reminderHistory](stateDirPath(), "reminders."+name+".json")
	if err != nil || previous == nil {
		return h, err
	}
	if !dedup.ValidFingerprint(previous.Target) || previous.Summary < 0 ||
		(previous.Version != "" && !validUpgradeLocalVersion(previous.Version)) {
		return h, fmt.Errorf("invalid reminder history")
	}
	for k, r := range previous.Receipts {
		if !validCategory(k) || r.Since <= 0 || r.Level < normal || r.Level > critical || r.Sent <= 0 {
			return h, errInvalidHistory
		}
	}
	if previous.Target == target {
		return *previous, nil
	}
	return h, nil
}

func (h reminderHistory) save(name string) error {
	body, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return (statefile.Store{Dir: stateDirPath()}).WriteString("reminders."+name+".json", string(body))
}

type notificationBatch struct {
	obs     observations
	cfg     *config.Config
	in      Input
	out     Output
	flags   Flags
	now     int64
	record  *runStatusRecorder
	factory senderFactory
	lookup  func() string
}

// choose returns a decision and the history to persist after that decision.
// Unknown observations and simulated messages cannot close an incident.
func (b *notificationBatch) choose(h reminderHistory, due bool) (string, reminderHistory) {
	in := b.in
	if in.Test {
		if !due {
			return "deduplicated", h
		}
		if b.out.Attention {
			return "alert", h
		}
		return "ok", h
	}
	update := in.Patch.UpdateAvailable && (b.flags.NoDedupe || h.Version != in.Patch.LatestVersion)
	if in.hasIncident() {
		// A new release is independently due even for a long-lived
		// incident in once mode. Keep the incident's delivery clock.
		if !due && update {
			h.Version = in.Patch.LatestVersion
			return "update", h
		}
		if !due {
			return "deduplicated", h
		}
		h.Incident = true
		if update {
			h.Version = in.Patch.LatestVersion
		}
		return "alert", h
	}
	recovering := in.RecoveryKnown && h.Incident && b.cfg.Get("NOTIFY_RECOVERY") == "1"
	if in.RecoveryKnown {
		h.Incident = false
	}
	if update {
		h.Version = in.Patch.LatestVersion
	}
	days := nonNegativeConfig(b.cfg, "SUMMARY_DAYS", 0)
	summary := in.RecoveryKnown && days > 0 && (h.Summary <= 0 || h.Summary > b.now || elapsedWholeDays(b.now, h.Summary) >= int64(days))
	if summary {
		h.Summary = b.now
	}
	switch {
	case recovering:
		return "recovery", h
	case summary:
		return "summary", h
	case update:
		return "update", h
	case !in.RecoveryKnown:
		return "unknown", h
	case in.SendOK && due:
		return "ok", h
	case in.SendOK || in.Patch.UpdateAvailable:
		return "deduplicated", h
	default:
		return "silent", h
	}
}

func (b *notificationBatch) message(in Input, kind string, showVersion bool) delivery.Message {
	if b.lookup != nil && !in.IncludePublicIP && truthyLooseDefault(b.cfg.Get("INCLUDE_PUBLIC_IP"), true) {
		b.in.PublicIP = b.lookup()
		b.in.IncludePublicIP = true
		in.IncludePublicIP = true
		in.PublicIP = b.in.PublicIP
	}
	in.Patch.UpdateAvailable = showVersion
	if kind == "recovery" || kind == "summary" {
		in.Notice = kind
	}
	out := Assemble(in)
	return delivery.Message{Text: out.Message, FeishuCard: out.FeishuCard}
}

func (b *notificationBatch) send(channels []string, hash string) (string, int) {
	decision, code := "silent", 0
	if err := b.prepare(!b.flags.NoStateWrites); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot track incidents:", err)
		if !b.in.hasIncident() {
			return "state_error", 1
		}
		// Preserve pending recovery receipts when the shared observation
		// file cannot be trusted. Only current positive evidence is usable.
		b.in.RecoveryKnown = false
		code = 1
	}
	for _, name := range channels {
		kind, result := b.sendOne(name, hash)
		b.record.channel(name, result)
		if decision == "silent" || decision == "deduplicated" || kind == "recovery" {
			decision = kind
		}
		switch result {
		case "config_error":
			code = 2
		case "sent_state_error", "send_failed", "state_error":
			if code == 0 {
				code = 1
			}
		}
	}
	if decision == "silent" {
		logEvent(fmt.Sprintf("silent ok backend=%s host=%s", b.in.Backend, b.in.Host))
	}
	return decision, code
}

func (b *notificationBatch) deliveryDue(store *dedup.Store, target, hash string) (dedup.TargetStatus, bool, int64) {
	lastHash, lastSent := store.ReadLast()
	mode, interval := reminderMode(b.cfg, b.in)
	state := store.ReadTargetStatus(target)
	return state, state == dedup.TargetChanged || dedup.ShouldSend(b.flags.NoDedupe, hash, lastHash, lastSent, b.now, mode, interval), lastSent
}

// Preview uses the same reminder policy but never updates delivery state or
// probes a notification provider. Actual delivery may race another run.
func (b *notificationBatch) preview() string {
	lang := b.out.Lang
	text := renderDryRun(b.out)
	if b.in.Test {
		return text
	}
	channels, err := configuredChannels(b.cfg)
	if err != nil {
		return text + "\n" + statusWord(lang, "config_error")
	}
	if b.prepare(false) != nil {
		return text + "\n" + statusWord(lang, "state_error")
	}
	// The preview body describes the current findings, even if both
	// recipients have already seen them. Channel decisions follow below.
	if b.obs.open != nil && b.in.hasIncident() {
		_, _, all := b.plan(reminderHistory{}, true, true, 0)
		text = renderDryRun(Assemble(all))
	}
	hash := dedup.Hash(maintenanceFields(b.out, b.in))
	for _, name := range channels {
		kind := "config_error"
		if target, err := channelTargetFingerprint(b.cfg, name); err == nil {
			h, err := readReminders(name, target)
			if err != nil {
				kind = "state_error"
			} else {
				state, due, sent := b.deliveryDue(channelStore(name), target, hash)
				kind, _, _ = b.plan(h, due, state == dedup.TargetChanged, sent)
			}
		}
		text += "\n" + channelLabel(name) + " · " + statusWord(lang, kind)
	}
	return text + "\n" + lang.Pick("预览不查询 SUN 新版本，不发送通知。", "Preview skips release checks and delivery.")
}

func (b *notificationBatch) sendOne(name, hash string) (string, string) {
	in := b.in
	store := channelStore(name)
	if in.Test {
		store = dedup.NewChannelStore(stateDirPath(), "test-"+name)
	}
	fail := func(kind, result string, err error) (string, string) {
		logEvent(fmt.Sprintf("%s failed backend=%s host=%s reason=%s", name, in.Backend, in.Host, result))
		fmt.Fprintf(os.Stderr, "%s %s: %v\n", channelLabel(name), result, err)
		return kind, result
	}
	target, err := channelTargetFingerprint(b.cfg, name)
	if err != nil {
		return fail("config_error", "config_error", err)
	}
	var prev reminderHistory
	var readErr error
	persist := !in.Test && !b.flags.NoStateWrites
	if persist {
		prev, readErr = readReminders(name, target)
		if !in.hasIncident() && in.RecoveryKnown {
			if err := store.MarkRecovered(hash); err != nil {
				return fail("state_error", "state_error", err)
			}
		}
	}
	state, due, sent := b.deliveryDue(store, target, hash)
	kind, next, content := b.plan(prev, due, state == dedup.TargetChanged, sent)
	// Do not repeatedly announce releases or summaries when delivery
	// history is unreadable. A due maintenance alert still takes priority.
	if readErr != nil && kind != "alert" {
		return fail("state_error", "state_error", readErr)
	}
	if kind == "silent" || kind == "unknown" || kind == "deduplicated" {
		if persist && !reflect.DeepEqual(next, prev) {
			if err := next.save(name); err != nil {
				return fail(kind, "state_error", err)
			}
		}
		if kind == "deduplicated" {
			if state == dedup.TargetLegacy && !due && in.hasIncident() {
				if err := store.AdoptLegacyTarget(target); err != nil {
					return fail(kind, "state_error", err)
				}
			}
			mode, _ := reminderMode(b.cfg, in)
			logEvent(fmt.Sprintf("dedup suppressed channel=%s backend=%s host=%s mode=%s hash=%s", name, in.Backend, in.Host, mode, hash))
			return kind, "deduplicated"
		}
		return kind, "skipped"
	}

	sender, err := b.factory(b.cfg, name)
	if err != nil {
		return fail(kind, "config_error", err)
	}
	show := readErr == nil && in.Patch.UpdateAvailable && (b.flags.NoDedupe || prev.Version != in.Patch.LatestVersion)
	if err := sender.Send(context.Background(), b.message(content, kind, show)); err != nil {
		return fail(kind, "send_failed", err)
	}
	if kind != "update" && (persist || in.Test) {
		if err := store.WriteDelivery(hash, b.now, target); err != nil {
			return fail(kind, "sent_state_error", err)
		}
	}
	if readErr != nil {
		return fail(kind, "sent_state_error", readErr)
	}
	if persist && !reflect.DeepEqual(next, prev) {
		if err := next.save(name); err != nil {
			return fail(kind, "sent_state_error", err)
		}
	}
	logEvent(fmt.Sprintf("%s sent backend=%s host=%s reboot_required=%s restart_attention=%s hash=%s kind=%s", name, in.Backend, in.Host, b01(in.Restart.RebootRequired), b01(in.Restart.RestartAttention), hash, kind))
	return kind, "sent"
}
