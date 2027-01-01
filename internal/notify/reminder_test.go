package notify

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/xxvcc/security-update-notify/internal/i18n"
)

// Compare the visible title and body, not substrings of the serialized card
// where the preview or a tag can mask a missing line.
func reminderTextAndCard(t *testing.T, m Message, color string) string {
	t.Helper()
	var card struct {
		Header struct {
			Title    struct{ Content string }
			Template string
		}
		Body struct {
			Elements []struct{ Text struct{ Content string } }
		}
	}
	if err := json.Unmarshal(RenderFeishuCard(m), &card); err != nil {
		t.Fatal(err)
	}
	text := Render(m)
	if card.Header.Template != color || len(card.Body.Elements) != 1 || card.Header.Title.Content+"\n"+card.Body.Elements[0].Text.Content != text {
		t.Fatalf("inconsistent notification: Telegram=%q, Feishu=%+v", text, card)
	}
	return text
}

func TestTieredNotification(t *testing.T) {
	const now = 1_800_000_000
	for _, tt := range []struct {
		level, color       string
		age, next          int64
		zh, en             string
		zhTiming, enTiming string
	}{
		{"info", "blue", 0, 0, "【信息】", "[Info]", "", ""},
		{"normal", "yellow", 0, 3 * 86400, "【普通】", "[Normal]", "首次发现 · 下次提醒预计在 3 天后", "First detected now · Next reminder in 3 days"},
		{"important", "orange", 7 * 86400, 86400, "【重要】", "[Important]", "已持续 7 天 · 下次提醒预计在 1 天后", "Ongoing for 7 days · Next reminder in 1 day"},
		{"critical", "red", 0, 1800, "【紧急】", "[Critical]", "首次发现 · 下次复查预计在 30 分钟后", "First detected now · Next recheck in 30 minutes"},
		{"critical", "red", 1800, 7200, "【紧急】", "[Critical]", "已持续 30 分钟 · 下次复查预计在 2 小时后", "Ongoing for 30 minutes · Next recheck in 2 hours"},
		{"critical", "red", 9000, 14400, "【紧急】", "[Critical]", "已持续 2 小时 30 分钟 · 下次复查预计在 4 小时后", "Ongoing for 2 hours 30 minutes · Next recheck in 4 hours"},
	} {
		for _, lang := range []i18n.Lang{i18n.ZH, i18n.EN} {
			m := Message{Lang: lang, Compact: true, Alert: true, Host: "qa", OS: "Debian", Severity: tt.level, ObservedUnix: now, SinceUnix: now - tt.age}
			action := "sudo security-update-notify doctor"
			switch tt.level {
			case "info":
				m.UpdateAvailable = true
				m.UpdateTxtZH, m.UpdateTxtEN = "运行 sudo security-update-notify --upgrade", "Run sudo security-update-notify --upgrade"
				action = "sudo security-update-notify --upgrade"
			case "critical":
				m.HealthAttention = true
			default:
				m.PatchAttention = true
			}
			if tt.next != 0 {
				m.NextUnix = now + tt.next
			}
			got := reminderTextAndCard(t, m, tt.color)
			if !strings.HasPrefix(got, lang.Pick(tt.zh, tt.en)) || !strings.Contains(got, lang.Pick(tt.zhTiming, tt.enTiming)) ||
				!strings.Contains(got, action) || strings.Contains(got, "sudo reboot") {
				t.Errorf("unexpected %s %s notification: %s", tt.level, lang, got)
			}
			if tt.level == "info" && (strings.Contains(got, lang.Pick("下次", "Next")) || strings.Contains(got, lang.Pick("首次发现", "First detected"))) {
				t.Errorf("one-time notice given an incident clock: %s", got)
			}
		}
	}
}

func TestImportantRecheckAndSummary(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.ZH, i18n.EN} {
		m := Message{Lang: lang, Host: "qa", OS: "Debian", Compact: true, Alert: true, PatchAttention: true, Severity: "important",
			SinceUnix: 10000, ObservedUnix: 10000, NextUnix: 11800, NextRecheck: true}
		got := reminderTextAndCard(t, m, "orange")
		if !strings.Contains(got, lang.Pick("下次复查预计在 30 分钟后", "Next recheck in 30 minutes")) || strings.Contains(got, lang.Pick("下次提醒", "Next reminder")) {
			t.Errorf("wrong recheck text: %s", got)
		}
		m = Message{Lang: lang, Compact: true, Notice: "summary", Severity: "info", Host: "qa", OS: "Debian", HealthKnown: true}
		got = reminderTextAndCard(t, m, "blue")
		if !strings.Contains(got, lang.Pick("待安装安全更新：0 个", "Pending security updates: 0")) {
			t.Errorf("missing pending count: %s", got)
		}
	}
}

func TestCriticalTitleDoesNotMisclassifySupportEnd(t *testing.T) {
	m := Message{Lang: i18n.EN, Compact: true, Alert: true, Host: "qa", OS: "Debian", Severity: "critical",
		EolAttention: true, EolTxtEN: "Plan an upgrade.", HealthAttention: true, HealthTxtEN: "Timer stopped."}
	got := reminderTextAndCard(t, m, "red")
	if strings.HasPrefix(got, "[Critical] Distribution security support ended") || !strings.Contains(got, "Timer stopped.") || !strings.Contains(got, "Plan an upgrade.") {
		t.Fatalf("misleading mixed alert: %s", got)
	}
}

func TestRecoveryScope(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.ZH, i18n.EN} {
		m := Message{Lang: lang, Host: "qa", OS: "Debian", Compact: true, Notice: "recovery", ObservedUnix: 8000, SinceUnix: 4400, NextUnix: 9000}
		got := reminderTextAndCard(t, m, "green")
		if !strings.Contains(got, lang.Pick("先前告警已恢复", "Previous alert resolved")) || !strings.Contains(got, lang.Pick("此前持续 1 小时", "Lasted 1 hour")) || strings.Contains(got, lang.Pick("下次", "Next")) {
			t.Errorf("wrong recovery: %s", got)
		}

		// Another issue is open but not yet due. Do not repeat it or its action.
		m.Recovered, m.Alert, m.RebootRequired = true, true, true
		m.PatchTxtZH, m.PatchTxtEN = "suppressed", "suppressed"
		got = reminderTextAndCard(t, m, "yellow")
		if !strings.Contains(got, lang.Pick("仍有其他", "Other issues remain")) || strings.Contains(got, lang.Pick("重启", "reboot")) ||
			strings.Contains(got, "suppressed") || strings.Contains(got, lang.Pick("检查正常", "check OK")) {
			t.Errorf("wrong partial recovery: %s", got)
		}

		// Both the active reminder and the recovery are due.
		m.Notice, m.Severity, m.PatchTxtZH, m.PatchTxtEN = "", "important", "", ""
		got = reminderTextAndCard(t, m, "orange")
		for _, want := range []string{lang.Pick("【重要】", "[Important]"), lang.Pick("重大告警已解除", "high-priority alert was resolved"), "sudo reboot", lang.Pick("下次提醒", "Next reminder")} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in %s", want, got)
			}
		}
	}
}

func TestTieredMetadataCompatibility(t *testing.T) {
	for _, m := range []Message{{Alert: true}, {Notice: "recovery"}, {Test: true, Compact: true, Alert: true}, {Test: true, Compact: true}} {
		before, card := Render(m), RenderFeishuCard(m)
		m.Severity, m.SinceUnix, m.ObservedUnix, m.NextUnix, m.Recovered = "critical", 100, 200, 300, true
		if Render(m) != before || !bytes.Equal(RenderFeishuCard(m), card) {
			t.Errorf("test/legacy output changed for %+v", m)
		}
	}
	m := Message{Compact: true, Lang: i18n.EN, Alert: true, Host: "qa", OS: "Debian", RebootRequired: true}
	before, card := Render(m), RenderFeishuCard(m)
	m.SinceUnix, m.ObservedUnix, m.NextUnix = 100, 200, 300
	if Render(m) != before || !bytes.Equal(RenderFeishuCard(m), card) {
		t.Fatal("legacy compact output changed without severity")
	}
	m.Severity, m.SinceUnix, m.NextUnix = "normal", 300, 0
	if got := reminderTextAndCard(t, m, "yellow"); strings.Contains(got, "Ongoing") || strings.Contains(got, "Next") {
		t.Errorf("invented timestamps: %s", got)
	}
}

func TestTieredNotificationBounds(t *testing.T) {
	m := Message{Compact: true, Alert: true, Severity: "critical", Lang: i18n.EN, Host: "qa\n\u202e", OS: "Debian",
		PublicIP: "hidden", ObservedUnix: 200, SinceUnix: 100, NextUnix: 2000, Recovered: true, HealthAttention: true,
		HealthTxtEN: strings.Repeat("<", 10000), UpdateAvailable: true, UpdateTxtEN: "SUN 3.6.0"}
	got := reminderTextAndCard(t, m, "red")
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) > 4096 || strings.Contains(got, "hidden") || strings.Contains(got, "\u202e") {
		t.Fatal("invalid, oversized or unsanitized message")
	}
	for _, want := range []string{"SUN 3.6.0", "Next recheck", "doctor", "resolved", "truncated"} {
		if !strings.Contains(got, want) {
			t.Errorf("lost %q before long output", want)
		}
	}
	outer, err := json.Marshal(map[string]string{"receive_id": "ou_abcdefghijklmnopqrstuvwxyz0123456789", "msg_type": "interactive", "content": string(RenderFeishuCard(m))})
	if err != nil || len(outer) > 30*1024 {
		t.Errorf("oversized Feishu body: %d bytes, error=%v", len(outer), err)
	}
}
