package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xxvcc/security-update-notify/internal/backend"
	"github.com/xxvcc/security-update-notify/internal/dedup"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
)

const smartSettings = "DEDUP_MODE=tiered\nNOTIFY_RECOVERY=1\n"

func tieredFixture(t *testing.T) *noticeFixture {
	t.Helper()
	f := newNoticeFixture(t, smartSettings)
	f.b.in.HealthEnabled = true
	f.b.in.EOLEnabled = true
	return f
}

func stoppedTimer() watchdog.Health {
	return watchdog.CheckHealth(watchdog.HealthInput{Backend: "apt", TimerEnabled: true, TimerActiveKnown: true})
}

func (f *noticeFixture) latest(t *testing.T, text ...string) string {
	t.Helper()
	messages := f.senders["telegram"].messages
	if len(messages) == 0 {
		t.Fatal("no message")
	}
	s := messages[len(messages)-1].Text
	for _, part := range text {
		if !strings.Contains(s, part) {
			t.Fatalf("%q missing from %s", part, s)
		}
	}
	return s
}

func TestTieredRestartCalendarAndPromotion(t *testing.T) {
	f := tieredFixture(t)
	start := f.b.now
	f.b.in.Restart.RebootRequired = true
	for day := 0; day <= 10; day++ {
		f.b.now = calendarAfter(start, day).Unix() - int64(day*30)
		f.b.in.Restart.RebootPkgs = strings.Repeat("pkg\n", day+1)
		if day < 7 && day%3 != 0 {
			f.run(t, "deduplicated", 0)
			continue
		}
		f.run(t, "alert", 0)
		switch {
		case day < 6:
			f.latest(t, "[Normal]", "3 days")
		case day == 6:
			f.latest(t, "[Normal]", "Next reminder in 1 day")
		default:
			f.latest(t, "[Important]")
		}
		if !f.b.obs.next.IsZero() {
			t.Fatal("restart started temporary checks")
		}
	}
	f.b.in.Restart = backend.RestartState{}
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
	f.b.now++
	f.b.in.Restart.RebootRequired = true
	f.run(t, "alert", 0)
	f.latest(t, "[Normal]")
	f.b.in.Restart = backend.RestartState{}
	f.run(t, "silent", 0)
}

func TestTieredKernelOnlyAndServiceAreIndependent(t *testing.T) {
	f := newNoticeFixture(t, smartSettings+"RESTART_ALERT_DAYS=0\n")
	f.b.in.Restart = backend.ParseAPT(backend.APTInput{HasNeedrestart: true, NeedrestartB: "NEEDRESTART-KSTA: 2\n"})
	f.run(t, "alert", 0)
	f.latest(t, "[Normal]")
	f.b.in.Restart = backend.ParseAPT(backend.APTInput{HasNeedrestart: true, NeedrestartB: "NEEDRESTART-KSTA: 2\nNEEDRESTART-SVC: mail.service\n"})
	f.run(t, "alert", 0)
	f.b.now += 10 * 86400
	f.run(t, "alert", 0)
	f.latest(t, "[Normal]")
	f.b.in.Restart = backend.RestartState{}
	f.run(t, "silent", 0)
}

func TestCriticalRechecksAndIsolatedContent(t *testing.T) {
	f := tieredFixture(t)
	b := &f.b
	start := b.now
	b.in.Restart.RebootRequired = true
	b.in.Health = stoppedTimer()
	b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{BlockedPackages: []string{"held-patch"}})
	for _, s := range []struct {
		at, next int64
		want     string
	}{
		{0, 1800, "alert"}, {1799, 1800, "deduplicated"}, {1800, 7200, "alert"},
		{1801, 7200, "deduplicated"}, {7199, 7200, "deduplicated"}, {7200, 21600, "alert"},
		{21600, 36000, "alert"}, {36000, 50400, "alert"}, {50200, 50400, "deduplicated"}, {51200, 64800, "alert"}, {51201, 64800, "deduplicated"},
	} {
		b.now = start + s.at
		f.run(t, s.want, 0)
		if b.obs.next.Unix() != start+s.next {
			t.Fatalf("at %d, next=%d", s.at, b.obs.next.Unix()-start)
		}
		text := f.latest(t, "[Critical]", "apt-daily-upgrade.timer")
		if s.at == 0 {
			f.latest(t, "held-patch", "30 minutes")
		}
		if s.at >= 1800 && (strings.Contains(text, "held-patch") || strings.Contains(strings.ToLower(text), "reboot")) {
			t.Fatal(text)
		}
		if s.at == 1800 {
			f.latest(t, "1 hour 30 minutes")
		}
	}
	b.in.Health = watchdog.Health{}
	f.run(t, "recovery", 0)
	f.latest(t, "outstanding")
	if !b.obs.next.IsZero() {
		t.Fatal("deadline survived resolution")
	}
	f.run(t, "deduplicated", 0)
	b.in.Patch = watchdog.Patch{}
	b.in.Restart = backend.RestartState{}
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
}

func TestCriticalUnknownIsNotRecovery(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Health = stoppedTimer()
	f.run(t, "alert", 0)
	f.b.now += 1800
	f.b.in.Health = watchdog.Health{}
	f.b.in.RecoveryKnown = false
	f.run(t, "unknown", 0)
	if !f.b.obs.next.After(time.Unix(f.b.now, 0)) {
		t.Fatal("missing recheck")
	}
	f.b.in.RecoveryKnown = true
	f.b.in.Health = watchdog.CheckHealth(watchdog.HealthInput{Backend: "apt", SystemdQueryFailed: true, TimerEnabled: true})
	f.run(t, "alert", 0)
	msg := f.latest(t, "[Important]")
	if strings.Contains(msg, "resolved") || f.b.obs.next.IsZero() {
		t.Fatal(msg)
	}
	f.b.in.Health = watchdog.Health{}
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
	if !f.b.obs.next.IsZero() {
		t.Fatal("did not cancel")
	}
}

func TestNoUrgentLoopOnQueryFailure(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Health = watchdog.CheckHealth(watchdog.HealthInput{Backend: "apt", SystemdQueryFailed: true, TimerActiveKnown: true})
	f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{Issues: []watchdog.Issue{{Code: "dpkg-query-failed"}, {Code: "apt-check"}, {Code: "dnf-repository-failed"}}})
	f.run(t, "alert", 0)
	f.b.now += 7200
	f.run(t, "deduplicated", 0)
	f.latest(t, "[Important]")
	if !f.b.obs.next.IsZero() {
		t.Fatal("inconclusive check scheduled emergency")
	}
	for _, tc := range []struct{ backend, text, code string }{
		{"apt", "Failed to acquire lock", "apt-check"}, {"apt", "Unmet dependencies", "apt-broken"},
		{"dnf", "cannot resolve host", "dnf-check"}, {"dnf", "has missing requires of x", "dnf-broken"},
	} {
		if got := dependencyCode(tc.backend, sysexec.Result{Code: 1, Stderr: tc.text}); got != tc.code {
			t.Fatal(got)
		}
	}
}

func TestCriticalRequiresConfirmation(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{Issues: []watchdog.Issue{{Code: "dpkg-audit", EN: "broken"}}})
	f.run(t, "alert", 0)
	f.latest(t, "[Important]", "Next recheck in 30 minutes")
	f.b.now += 1799
	f.run(t, "deduplicated", 0)
	f.b.now++
	f.run(t, "alert", 0)
	f.latest(t, "[Critical]", "30 minutes")
	f.b.in.Patch = watchdog.Patch{}
	f.run(t, "recovery", 0)
	f.b.in.Pending = watchdog.Pending{Known: true, Count: 1, Crit: 1}
	failure := watchdog.HealthInput{Backend: "dnf", SvcResult: "exit-code", HaveSvcExit: true, TimerActiveKnown: true, TimerEnabled: true, TimerActive: true, SvcExitEpoch: f.b.now - 100, Now: f.b.now}
	f.b.in.Health = watchdog.CheckHealth(failure)
	f.run(t, "alert", 0)
	f.latest(t, "[Important]")
	f.b.now += 3600
	f.run(t, "deduplicated", 0)
	if !f.b.obs.next.IsZero() {
		t.Fatal("re-read of a single failed attempt")
	}
	failure.SvcExitEpoch++
	f.b.in.Health = watchdog.CheckHealth(failure)
	f.run(t, "alert", 0)
	f.latest(t, "[Critical]")
}

func TestTieredPerTargetRetryAndPreview(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Health = stoppedTimer()
	f.senders["feishu"].failed = true
	f.run(t, "alert", 1)
	if f.b.obs.next.IsZero() {
		t.Fatal("no follow-up after delivery failure")
	}
	f.senders["feishu"].failed = false
	f.b.now++
	f.run(t, "alert", 0)
	if len(f.senders["telegram"].messages) != 1 || len(f.senders["feishu"].messages) != 1 {
		t.Fatal("retried the wrong channel")
	}
	f.b.in.Health = watchdog.Health{}
	f.b.out = Assemble(f.b.in)
	p := filepath.Join(stateDirPath(), incidentFile)
	if !strings.Contains(strings.ToLower(f.b.preview()), "recovery") {
		t.Fatal(f.b.preview())
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("preview committed resolution")
	}
	f.senders["telegram"].failed = true
	f.run(t, "recovery", 1)
	f.senders["telegram"].failed = false
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
	for _, s := range f.senders {
		if len(s.messages) != 2 {
			t.Fatal(s.name)
		}
	}
}

func TestTieredUpgradeAndLegacyModeCompatibility(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Restart.RebootRequired = true
	out := Assemble(f.b.in)
	for _, channel := range []string{"telegram", "feishu"} {
		target, err := channelTargetFingerprint(f.b.cfg, channel)
		if err != nil {
			t.Fatal(err)
		}
		if err := channelStore(channel).WriteDelivery(dedup.Hash(maintenanceFields(out, f.b.in)), f.b.now, target); err != nil {
			t.Fatal(err)
		}
		if err := (reminderHistory{Target: target, Incident: true}).save(channel); err != nil {
			t.Fatal(err)
		}
	}
	f.b.now += 86400
	f.run(t, "deduplicated", 0)
	f.b.now += 2 * 86400
	f.run(t, "alert", 0)
	f.b.in.Health = stoppedTimer()
	f.run(t, "alert", 0)
	for _, mode := range []string{"once", "daily", "interval"} {
		f.b.cfg = loadDeliveryConfig(t, noticeConfig+"DEDUP_MODE="+mode+"\n")
		f.b.now += 1800
		f.run(t, "deduplicated", 0)
		if !f.b.obs.next.IsZero() {
			t.Fatal("scheduled extra checks in " + mode)
		}
	}
}

func TestTieredPreviewIsReadOnlyAndUsesRealAge(t *testing.T) {
	f := tieredFixture(t)
	b := &f.b
	b.in.Restart.RebootRequired = true
	b.in.Patch.RebootSince = calendarAfter(b.now, -7).Unix()
	b.out = Assemble(b.in)
	if got := b.preview(); !strings.HasPrefix(got, "HASH\t"+b.out.Hash()+"\n") || !strings.Contains(got, "[Important]") || !strings.Contains(got, "7 days") {
		t.Fatal(got)
	}
	files, err := os.ReadDir(stateDirPath())
	if err != nil || len(files) != 0 || f.lookups != 0 {
		t.Fatal("side effect in preview")
	}
	f.run(t, "alert", 0)
	f.latest(t, "[Important]", "7 days")
	b.now -= 9 * 86400
	f.run(t, "alert", 0)
	f.latest(t, "[Normal]")
}

func TestTieredRecoveryForDeliveredRecipientOnly(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Health = stoppedTimer()
	f.senders["feishu"].failed = true
	f.run(t, "alert", 1)
	f.senders["feishu"].failed = false
	f.b.in.Health = watchdog.Health{}
	f.run(t, "recovery", 0)
	if len(f.senders["feishu"].messages) != 0 {
		t.Fatal("no matching prior delivery")
	}
	f.b.in.Health = stoppedTimer()
	f.b.now++
	f.run(t, "alert", 0)
	f.b.in.Health = watchdog.Health{}
	f.b.cfg = loadDeliveryConfig(t, strings.Replace(noticeConfig, "-5", "-6", 1)+smartSettings)
	f.run(t, "recovery", 0)
	if len(f.senders["telegram"].messages) != 3 || len(f.senders["feishu"].messages) != 2 {
		t.Fatal("stale recovery crossed recipients")
	}
}

func TestTieredEscalationIsIndependentOfReleaseOrManualCheck(t *testing.T) {
	f := tieredFixture(t)
	b := &f.b
	b.in.Health = stoppedTimer()
	f.run(t, "alert", 0)
	due := b.obs.next
	b.now += 10
	b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{SelfUpdateAvailable: true, CurrentVersion: "3.5.0", LatestVersion: "3.6.0"})
	f.run(t, "update", 0)
	if s := f.latest(t, "[Info]", "3.6.0"); strings.Contains(s, "apt-daily-upgrade") {
		t.Fatal(s)
	}
	b.flags.NoDedupe = true
	f.run(t, "alert", 0)
	b.flags.NoDedupe = false
	if !due.Equal(b.obs.next) {
		t.Fatal("manual check rescheduled the incident")
	}
	b.now = due.Unix()
	f.run(t, "alert", 0)
	if s := f.latest(t, "[Critical]"); strings.Contains(s, "3.6.0") {
		t.Fatal(s)
	}
	f.b.in.Health = watchdog.Health{}
	f.run(t, "recovery", 0)
}

func TestTieredStateBoundaries(t *testing.T) {
	f := tieredFixture(t)
	f.b.in.Health = stoppedTimer()
	f.run(t, "alert", 0)
	path := filepath.Join(stateDirPath(), incidentFile)
	for _, name := range []string{incidentFile, "reminders.telegram.json", "reminders.feishu.json"} {
		p := filepath.Join(stateDirPath(), name)
		data, err := os.ReadFile(p)
		st, e := os.Stat(p)
		if e != nil || err != nil || st.Mode().Perm() != 0600 || strings.Contains(string(data), "fixture") || strings.Contains(string(data), "apt-daily") {
			t.Fatalf("unsafe state %s", name)
		}
	}
	f.b.in.Health = watchdog.Health{}
	for _, bad := range []string{"null", "{", "{\"bogus\":{\"since\":1,\"level\":2}}", "{\"timer\":{\"since\":1,\"level\":3}}"} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		f.run(t, "state_error", 1)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
	f.b.in.Health = stoppedTimer()
	f.b.now++
	f.run(t, "alert", 0)
	f.b.in.HealthEnabled = false
	f.b.in.Health = watchdog.Health{}
	f.run(t, "silent", 0)
	if !f.b.obs.next.IsZero() {
		t.Fatal("disabled check left a deadline")
	}
}

func TestTieredMultipleCriticalClocks(t *testing.T) {
	f := tieredFixture(t)
	b := &f.b
	b.in.Health = stoppedTimer()
	f.run(t, "alert", 0)
	start := b.now
	b.now += 300
	b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{Issues: []watchdog.Issue{{Code: "apt-unattended-disabled", EN: "policy disabled"}}})
	f.run(t, "alert", 0)
	if b.obs.next.Unix() != start+1800 {
		t.Fatal("earlier scheduled check lost")
	}
	if s := f.latest(t, "policy disabled"); strings.Contains(s, "apt-daily-upgrade.timer") {
		t.Fatal(s)
	}
	b.now = start + 1800
	f.run(t, "alert", 0)
	if b.obs.next.Unix() != start+2100 {
		t.Fatal("second clock overwritten")
	}
	if s := f.latest(t, "apt-daily-upgrade.timer"); strings.Contains(s, "policy disabled") {
		t.Fatal(s)
	}
	b.now = start + 2100
	f.run(t, "alert", 0)
	f.latest(t, "policy disabled")
	b.now = start + 16*3600
	f.run(t, "alert", 0)
	f.latest(t, "apt-daily-upgrade.timer", "policy disabled")
	f.run(t, "deduplicated", 0)
}

func TestUnrelatedUnknownMustNotKeepRecheckingRepairedSystem(t *testing.T) {
	f := tieredFixture(t)
	b := &f.b
	b.in.Health = stoppedTimer()
	b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{Issues: []watchdog.Issue{
		{Code: "apt-periodic-disabled", EN: "policy disabled"},
		{Code: "dpkg-audit", EN: "broken"},
	}})
	f.run(t, "alert", 0)
	b.now += 1800
	b.in.RecoveryKnown = false
	b.in.Health = watchdog.CheckHealth(watchdog.HealthInput{Backend: "apt", TimerEnabled: true, TimerActiveKnown: true, TimerActive: true})
	b.in.Patch = watchdog.Patch{SelfUpdateCheckErr: true}
	f.run(t, "unknown", 0)
	if !b.obs.next.IsZero() {
		t.Fatal("a SUN release lookup failure prolonged emergency checks")
	}
	b.in.Patch = watchdog.Patch{}
	b.in.RecoveryKnown = true
	f.run(t, "recovery", 0)
	f.run(t, "silent", 0)
}
