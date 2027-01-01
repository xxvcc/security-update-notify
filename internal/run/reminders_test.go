package run

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/dedup"
	"github.com/xxvcc/security-update-notify/internal/delivery"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
)

type noticeReceiver struct {
	name     string
	failed   bool
	messages []delivery.Message
}

func (s *noticeReceiver) Name() string                { return s.name }
func (s *noticeReceiver) Probe(context.Context) error { return nil }
func (s *noticeReceiver) Send(_ context.Context, m delivery.Message) error {
	if s.failed {
		return errors.New("offline")
	}
	s.messages = append(s.messages, m)
	return nil
}

type noticeFixture struct {
	b       notificationBatch
	senders map[string]*noticeReceiver
	lookups int
}

const noticeConfig = "HOST_LABEL=qa\nTELEGRAM_BOT_TOKEN=1234:fixture\nTELEGRAM_CHAT_ID=-5\nFEISHU_APP_ID=cli_a\nFEISHU_RECEIVE_ID=ou_b\nNOTIFY_CHANNELS=telegram,feishu\n"

func newNoticeFixture(t *testing.T, settings string) *noticeFixture {
	t.Helper()
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", t.TempDir())
	t.Setenv("SECURITY_UPDATE_NOTIFY_LOG_FILE", filepath.Join(t.TempDir(), "notify.log"))
	f := &noticeFixture{senders: map[string]*noticeReceiver{"telegram": {name: "telegram"}, "feishu": {name: "feishu"}}}
	f.b = notificationBatch{cfg: loadDeliveryConfig(t, noticeConfig+settings), now: time.Date(2026, 6, 11, 9, 0, 0, 0, time.Local).Unix(),
		in:      Input{Host: "qa", Backend: "apt", OS: "Debian", NotifyLang: i18n.EN, Pending: watchdog.Pending{Known: true}, RecoveryKnown: true, Compact: true},
		factory: func(_ *config.Config, name string) (delivery.Sender, error) { return f.senders[name], nil },
		lookup:  func() string { f.lookups++; return "192.0.2.1" }}
	return f
}
func (f *noticeFixture) run(t *testing.T, decision string, code int) {
	t.Helper()
	b := &f.b
	b.in.IncludePublicIP = false
	b.in.PublicIP = ""
	b.out = Assemble(b.in)
	kind, got := b.send([]string{"telegram", "feishu"}, dedup.Hash(maintenanceFields(b.out, b.in)))
	if got != code || kind != decision {
		t.Fatalf("got %s/%d, want %s/%d", kind, got, decision, code)
	}
	for _, s := range f.senders {
		for _, m := range s.messages {
			if m.Text == "" || !json.Valid(m.FeishuCard) {
				t.Fatal("unusable message")
			}
		}
	}
}
func TestPriorityIntervalsAndLazyAddress(t *testing.T) {
	f := newNoticeFixture(t, "DEDUP_MODE=tiered\n")
	f.run(t, "silent", 0)
	if f.lookups != 0 {
		t.Fatal("silent external lookup")
	}
	f.b.in.Restart.RebootRequired = true
	f.run(t, "alert", 0)
	f.b.now += 86400
	f.run(t, "deduplicated", 0)
	if f.lookups != 1 {
		t.Fatal("lookup repeated or not shared")
	}
	f.b.now += 2 * 86400
	f.run(t, "alert", 0)
	f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{BlockedPackages: []string{"example"}})
	f.run(t, "alert", 0)
	f.b.now += 86400
	f.run(t, "alert", 0)
	if f.lookups != 4 || len(f.senders["feishu"].messages) != 4 {
		t.Fatal("critical cadence")
	}
	f.b.cfg = loadDeliveryConfig(t, noticeConfig+"DEDUP_MODE=once\n")
	f.b.now += 40 * 86400
	f.run(t, "deduplicated", 0)
	f.b.flags.NoDedupe = true
	f.run(t, "alert", 0)
}
func TestReleaseOnlyOncePerRecipientEvenAcrossIncidents(t *testing.T) {
	f := newNoticeFixture(t, "DEDUP_MODE=daily\nNOTIFY_RECOVERY=1\n")
	release := func(v string) {
		f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{CurrentVersion: "3.3.4", LatestVersion: v, SelfUpdateAvailable: true})
	}
	release("3.4.0")
	f.run(t, "update", 0)
	f.b.now += 86400
	f.run(t, "deduplicated", 0)
	f.b.in.Restart.RebootRequired = true
	f.run(t, "alert", 0)
	if strings.Contains(f.senders["telegram"].messages[1].Text, "3.4.0") {
		t.Fatal("already delivered version repeated")
	}
	f.b.in.Restart.RebootRequired = false
	f.run(t, "recovery", 0)
	f.run(t, "deduplicated", 0)
	release("3.5.0")
	f.run(t, "update", 0)
	f.b.cfg = loadDeliveryConfig(t, strings.Replace(noticeConfig, "-5", "-6", 1))
	f.run(t, "update", 0)
	if len(f.senders["feishu"].messages) != 4 || len(f.senders["telegram"].messages) != 5 {
		t.Fatal("target migration")
	}
}
func TestRecoveryRequiresPriorDeliveryAndConfirmation(t *testing.T) {
	f := newNoticeFixture(t, "DEDUP_MODE=once\nNOTIFY_RECOVERY=1\n")
	f.b.in.Restart.RestartAttention = true
	f.senders["feishu"].failed = true
	f.run(t, "alert", 1)
	f.b.in.Restart.RestartAttention = false
	f.b.in.RecoveryKnown = false
	f.run(t, "unknown", 0)
	f.b.in.RecoveryKnown = true
	f.senders["telegram"].failed = true
	f.senders["feishu"].failed = false
	f.run(t, "recovery", 1)
	f.senders["telegram"].failed = false
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
	if len(f.senders["feishu"].messages) != 0 || len(f.senders["telegram"].messages) != 2 || !strings.Contains(f.senders["telegram"].messages[1].Text, "resolved") {
		t.Fatal("wrong recovery recipient or retry")
	}
	f.b.in.Restart.RestartAttention = true
	f.run(t, "alert", 0)
	f.b.in.Restart.RestartAttention = false
	f.b.cfg = loadDeliveryConfig(t, strings.Replace(noticeConfig, "-5", "-7", 1)+"NOTIFY_RECOVERY=1\n")
	f.run(t, "recovery", 0)
	if len(f.senders["telegram"].messages) != 3 {
		t.Fatal("new recipient got a stale recovery")
	}
}
func TestPeriodicSummaryAndPreview(t *testing.T) {
	f := newNoticeFixture(t, "SUMMARY_DAYS=30\n")
	b := &f.b
	b.out = Assemble(b.in)
	if got := b.preview(); !strings.Contains(got, "scheduled summary") {
		t.Fatal(got)
	}
	files, _ := os.ReadDir(stateDirPath())
	if len(files) != 0 || f.lookups != 0 {
		t.Fatal("preview modified state or looked up IP")
	}
	f.run(t, "summary", 0)
	f.b.now += 29 * 86400
	f.run(t, "silent", 0)
	f.b.now += 86400
	f.b.in.RecoveryKnown = false
	f.run(t, "unknown", 0)
	if got := renderDryRun(b.out); !strings.Contains(got, "incomplete") {
		t.Fatal(got)
	}
	f.b.in.RecoveryKnown = true
	f.run(t, "summary", 0)
	if f.lookups != 2 {
		t.Fatal("cadence")
	}
}
func TestRunHistoryRealAndSimulated(t *testing.T) {
	f := newRecoveryFixture(t, false)
	if Execute(f.cfg, DryRunFlags{}) != 0 {
		t.Fatal("initial run")
	}
	h, err := readStatusHistory(stateDirPath())
	if err != nil || h == nil || h.Decision != "alert" || h.LastSuccess == nil || h.Channels["feishu"].LastDeliveredAt == nil {
		t.Fatalf("history=%v err=%v", h, err)
	}
	p := filepath.Join(stateDirPath(), "status.json")
	read := func() string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := read()
	if strings.Contains(before, "fixture") || strings.Contains(before, "-100") {
		t.Fatal("credentials leaked")
	}
	if Execute(f.cfg, DryRunFlags{Flags: Flags{TestReboot: true}}) != 0 || read() != before {
		t.Fatal("test replaced real history")
	}
	t.Setenv("SUN_RECOVERY_REBOOT", "0")
	t.Setenv("SUN_RECOVERY_QUERY_FAIL", "1")
	if Execute(f.cfg, DryRunFlags{}) != 0 {
		t.Fatal("unknown probe")
	}
	h, err = readStatusHistory(stateDirPath())
	if err != nil || h.Decision != "unknown" || h.ConsecutiveFailures != 1 || h.FailureReason == "" {
		t.Fatalf("missing failure: %+v, %v", h, err)
	}
}

func TestReleaseDuringSuppressedIncidentDoesNotResetClock(t *testing.T) {
	for _, mode := range []string{"once", "tiered"} {
		t.Run(mode, func(t *testing.T) {
			f := newNoticeFixture(t, "DEDUP_MODE="+mode+"\n")
			f.b.in.Restart.RebootRequired = true
			f.run(t, "alert", 0)
			hash, sent := channelStore("telegram").ReadLast()
			f.b.now += 86400
			f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{CurrentVersion: "3.4.0", LatestVersion: "3.5.0", SelfUpdateAvailable: true})
			f.run(t, "update", 0)
			f.run(t, "deduplicated", 0)
			if got, ts := channelStore("telegram").ReadLast(); hash == "" || got != hash || ts != sent {
				t.Fatal("a release changed maintenance delivery history")
			}
			if !strings.Contains(f.senders["telegram"].messages[1].Text, "3.5.0") {
				t.Fatal("missing new release")
			}
			if mode == "tiered" {
				f.b.now += 2 * 86400
				f.run(t, "alert", 0)
			}
		})
	}
}

func TestUnreadableReminderHistoryDoesNotRepeatLowPriorityMessages(t *testing.T) {
	f := newNoticeFixture(t, "DEDUP_MODE=once\nSUMMARY_DAYS=7\n")
	for _, channel := range []string{"telegram", "feishu"} {
		if err := os.WriteFile(filepath.Join(stateDirPath(), "reminders."+channel+".json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f.run(t, "state_error", 1)
	f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{CurrentVersion: "3.4.0", LatestVersion: "3.5.0", SelfUpdateAvailable: true})
	f.run(t, "state_error", 1)
	if f.lookups != 0 {
		t.Fatal("looked up address with unreadable history")
	}
	f.b.in.Restart.RebootRequired = true
	f.run(t, "alert", 1)
	f.run(t, "state_error", 1)
	for _, s := range f.senders {
		if len(s.messages) != 1 || strings.Contains(s.messages[0].Text, "3.5.0") {
			t.Fatal("expected a single maintenance alert without the release")
		}
	}
}
