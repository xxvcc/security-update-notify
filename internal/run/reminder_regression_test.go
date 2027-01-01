package run

import (
	"fmt"
	"github.com/xxvcc/security-update-notify/internal/backend"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestKernelAndServiceAttentionStayDistinct(t *testing.T) {
	for _, svc := range []bool{false, true} {
		for _, compact := range []bool{false, true} {
			t.Run(fmt.Sprintf("svc=%t/compact=%t", svc, compact), func(t *testing.T) {
				batch := "NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: old\nNEEDRESTART-KEXP: new\nNEEDRESTART-KSTA: 3\n"
				if svc {
					batch += "NEEDRESTART-SVC: ssh.service\n"
				}
				in := Input{Backend: "apt", NotifyLang: i18n.EN, Compact: compact, Restart: backend.ParseAPT(backend.APTInput{HasNeedrestart: true, NeedrestartB: batch})}
				facts := historicalFacts(&in)
				if facts.ServiceRestart == nil || *facts.ServiceRestart != svc || !slices.Contains(facts.Risks, "kernel") || slices.Contains(facts.Risks, "service_restart") != svc || facts.RebootRequired != nil {
					t.Errorf("unexpected restart facts for kernel change: %+v", facts.Risks)
				}
				out := Assemble(in)
				if !out.Attention || !out.Fields.RestartAttention || out.Fields.RebootRequired {
					t.Fatal("legacy alert identity changed")
				}
				for _, msg := range []string{out.Message, string(out.FeishuCard)} {
					if !strings.Contains(strings.ToLower(msg), "kernel") || strings.Contains(msg, "Not required") || (!svc && (strings.Contains(msg, "restart the affected services") || strings.Contains(msg, "Services or processes need restarting"))) || strings.Contains(msg, "sudo reboot") {
						t.Error("misleading kernel-only or mixed restart guidance")
					}
				}
			})
		}
	}
}

func TestVersionSurvivesLongMaintenanceDetails(t *testing.T) {
	for _, mode := range []string{"daily", "tiered"} {
		t.Run(mode, func(t *testing.T) {
			f := newNoticeFixture(t, "DEDUP_MODE="+mode+"\n")
			f.b.in.Compact = mode == "tiered"
			f.b.in.Restart.RebootRequired = true
			f.b.in.Restart.RebootPkgs = strings.Repeat("linux-image-example\n", 260)
			f.b.in.Health = watchdog.Health{Attention: true, TxtZH: "机制异常", TxtEN: strings.Repeat("an update problem\n", 16)}
			f.b.in.Patch = watchdog.CheckPatch(watchdog.PatchInput{CurrentVersion: "3.5.0", LatestVersion: "3.5.1", SelfUpdateAvailable: true})
			f.run(t, "alert", 0)
			f.run(t, "deduplicated", 0)
			tg := []rune(f.senders["telegram"].messages[0].Text)
			if len(tg) > 4096 {
				tg = tg[:4000]
			}
			if !strings.Contains(string(tg), "3.5.1") || !strings.Contains(string(f.senders["feishu"].messages[0].FeishuCard), "3.5.1") {
				t.Error("release marked sent but missing from delivered message")
			}
		})
	}
}

func TestDamagedReminderRecordsDoNotSendSummaries(t *testing.T) {
	for label, body := range map[string]string{"empty": "", "invalid target": `{"target":"x"}`, "unknown field": `{"target":"%s","incident":true,"other":1}`, "invalid version": `{"target":"%s","version":"not a release"}`} {
		t.Run(label, func(t *testing.T) {
			f := newNoticeFixture(t, "SUMMARY_DAYS=30\n")
			for name := range f.senders {
				target, err := channelTargetFingerprint(f.b.cfg, name)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(stateDirPath(), "reminders."+name+".json")
				data := strings.ReplaceAll(body, "%s", target)
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			f.run(t, "state_error", 1)
			if f.lookups != 0 {
				t.Fatal("unexpected IP request")
			}
			f.b.in.Restart.RebootRequired = true
			f.run(t, "alert", 1)
			if len(f.senders["telegram"].messages) != 1 {
				t.Fatal("maintenance alert was lost")
			}
		})
	}
}

func TestFailedPatchAgeReadDoesNotRecordSuccessfulCheck(t *testing.T) {
	f := newRecoveryFixture(t, false)
	path := stateDirPath()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "reboot-required.first_seen"), []byte("damaged\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The maintenance alert can still be delivered. The check was incomplete.
	if rc := Execute(f.cfg, DryRunFlags{}); rc != 0 {
		t.Fatalf("delivery exit %d", rc)
	}
	h, err := readStatusHistory(path)
	if err != nil || h == nil || h.Check == nil {
		t.Fatalf("history: %v %v", h, err)
	}
	if h.Check.Complete || h.LastSuccess != nil || h.ConsecutiveFailures != 1 || h.FailureReason != "state_error" || h.Channels["telegram"].Decision != "sent" {
		t.Fatalf("complete=%v success=%v failures=%d reason=%q telegram=%s", h.Check.Complete, h.LastSuccess, h.ConsecutiveFailures, h.FailureReason, h.Channels["telegram"].Decision)
	}
}
