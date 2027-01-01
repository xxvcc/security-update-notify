package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/backend"
	"github.com/xxvcc/security-update-notify/internal/osrel"
)

func TestDNF4ApplyPolicyFollowsEffectiveTimer(t *testing.T) {
	const install = "dnf-automatic-install.timer"
	const base = "dnf-automatic.timer"
	dir := t.TempDir()
	writeTestCommand(t, dir, "dnf", `
case "$*" in
  "--version") printf '%s\n' '4.14.0' ;;
  *"updateinfo list security"|*"check-update --security"|"-q check") exit 0 ;;
  *) exit 3 ;;
esac
`)
	path := filepath.Join(dir, "automatic.conf")
	t.Setenv("SECURITY_UPDATE_NOTIFY_DNF_AUTOMATIC_CONF", path)
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", t.TempDir())
	cfg := patchTestConfig(t, "CHECK_SELF_UPDATE=0\nCHECK_EOL=0\n")
	for _, tt := range []struct {
		name, enabled, baseState, installState string
		override, usesConfig, stopped          bool
	}{
		{"dedicated", install, "inactive", "active", true, false, false},
		{"dedicated stopped", install, "inactive", "inactive", true, false, true},
		{"regular", base, "active", "inactive", false, true, false},
		{"both running", base, "active", "active", true, false, false},
		{"both stopped", base, "inactive", "inactive", false, false, true},
		{"only dedicated running", base, "inactive", "active", true, false, false},
		{"secondary unknown", base, "active", "", false, false, false},
		{"primary stopped secondary unknown", base, "inactive", "", false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			query := &recordingSystemdQuery{
				available: true, enabled: map[string]bool{tt.enabled: true},
				values:       map[string]string{base + "\x00ActiveState": tt.baseState, install + "\x00ActiveState": tt.installState},
				showFailures: map[string]bool{install + "\x00ActiveState": tt.installState == ""},
			}
			if err := os.WriteFile(path, []byte("[commands]\nupgrade_type=security\napply_updates=no\nreboot=never\n"), 0600); err != nil {
				t.Fatal(err)
			}
			h, _, p, _ := collectWatchdogWithSystemd(cfg, "dnf", osrel.OSRelease{}, backend.RestartState{}, "", false, false, true, query)
			if h.InstallTimer != tt.override || h.DNFUsesApplyUpdates != tt.usesConfig || h.Stopped != tt.stopped {
				t.Errorf("unexpected timer state: %+v", h)
			}
			active := (Input{Health: h, Patch: p}).detected()
			if (active["disabled"] == critical) != tt.usesConfig || (active["timer"] == critical) != tt.stopped {
				t.Errorf("unexpected escalation: %v", active)
			}
			d := collectDoctorWatchdog(cfg, "dnf", osrel.OSRelease{}, backend.RestartState{}, "", true, query)
			for _, sig := range []string{p.Sig, d.patch.Sig} {
				if strings.Contains(sig, "dnf-apply-updates-disabled") == tt.override {
					t.Errorf("wrong apply_updates diagnosis %q", sig)
				}
			}
			if tt.override && (p.RiskAttention || p.Urgent || p.TxtEN != "" || len(p.Details) > 0) {
				t.Errorf("inactive config option created a risk: %+v", p)
			}
			if err := os.WriteFile(path, []byte("[commands]\nupgrade_type=default\napply_updates=no\nreboot=never\n"), 0600); err != nil {
				t.Fatal(err)
			}
			_, _, p, _ = collectWatchdogWithSystemd(cfg, "dnf", osrel.OSRelease{}, backend.RestartState{}, "", false, false, true, query)
			if !strings.Contains(p.Sig, "dnf-upgrade-type-drift") {
				t.Errorf("independent configuration issue was suppressed: %q", p.Sig)
			}
		})
	}
}

func TestDNF5ApplyPolicyRequiresKnownTimer(t *testing.T) {
	writeTestCommand(t, t.TempDir(), "dnf5", "exit 1\n")
	const timer = "dnf5-automatic.timer"
	query := &recordingSystemdQuery{
		available: true, enabled: map[string]bool{timer: true},
		values: map[string]string{timer + "\x00ActiveState": "active"},
	}
	h := collectHealthWithSystemd("dnf", 7, query)
	if !h.DNFUsesApplyUpdates || h.InstallTimer {
		t.Fatalf("DNF5 timer not detected: %+v", h)
	}
	query.showFailures = map[string]bool{timer + "\x00ActiveState": true}
	if h = collectHealthWithSystemd("dnf", 7, query); h.DNFUsesApplyUpdates || h.Stopped {
		t.Errorf("unknown DNF5 timer escalated: %+v", h)
	}
}
