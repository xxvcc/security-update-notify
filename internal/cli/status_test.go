package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xxvcc/security-update-notify/internal/lock"
)

func TestOnlyLockedNormalRunsRecordConfigFailures(t *testing.T) {
	root := t.TempDir()
	lockPath := filepath.Join(root, "runtime.lock")
	state := filepath.Join(root, "state")
	cfg := writeRuntimeConfig(t, "malformed-private-value")
	t.Setenv("SECURITY_UPDATE_NOTIFY_ENV", cfg)
	t.Setenv("SECURITY_UPDATE_NOTIFY_LOCK_FILE", lockPath)
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", state)
	t.Setenv("SECURITY_UPDATE_NOTIFY_LOG_FILE", filepath.Join(root, "runtime.log"))
	check := func(want int, args ...string) {
		t.Helper()
		_, stderr, rc := captureCLIOutput(t, func() int { return Main("3.4.0", args) })
		if rc != want {
			t.Fatalf("%v returned %d, want %d: %s", args, rc, want, stderr)
		}
	}
	for _, args := range [][]string{
		{"run", "--dry-run"}, {"run", "--test-ok"}, {"run", "--test-reboot"},
		{"doctor"}, {"--notify-upgrade-event"}, {"test"}, {"test", "--channel", "telegram"},
	} {
		check(2, args...)
	}
	unlock, acquired, err := lock.Acquire(lockPath)
	if err != nil || !acquired {
		t.Fatalf("acquire test lock: %v", err)
	}
	check(0, "run")
	check(75, "run", "--wait-lock", "0")
	unlock()
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("test, diagnostic or skipped run wrote state: %v", err)
	}

	path := filepath.Join(state, "status.json")
	for i, args := range [][]string{nil, {"run", "--wait-lock", "0"}} {
		if i == 1 {
			if err := os.WriteFile(cfg, []byte("NOTIFY_CHANNELS=unsupported-private-value\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		check(2, args...)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var h struct {
			Started    string `json:"last_started"`
			Completed  string `json:"last_completed"`
			Unfinished bool   `json:"unfinished"`
			Failures   int    `json:"consecutive_failures"`
			Reason     string `json:"failure_reason"`
			Decision   string `json:"decision"`
			Check      any    `json:"check"`
		}
		if json.Unmarshal(data, &h) != nil || h.Started == "" || h.Completed == "" || h.Unfinished ||
			h.Failures != i+1 || h.Reason != "config_error" || h.Decision != "config_error" ||
			h.Check != nil || strings.Contains(string(data), "private-value") {
			t.Fatalf("unexpected run history after %v: %s", args, data)
		}
	}
}

func TestStatusLocalReadOnlyAndAlias(t *testing.T) {
	root := t.TempDir()
	cfg := writeRuntimeConfig(t, "CONFIG_VERSION=4\nNOTIFY_LANG=en\nHOST_LABEL=local-node\x1b[31m\u202e\nBACKEND=apt\nTELEGRAM_BOT_TOKEN=123:private-value\nTELEGRAM_CHAT_ID=-98648068765\n")
	t.Setenv("SECURITY_UPDATE_NOTIFY_ENV", cfg)
	t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", filepath.Join(root, "state"))
	t.Setenv("SECURITY_UPDATE_NOTIFY_LOG_FILE", filepath.Join(root, "notify.log"))
	t.Setenv("SECURITY_UPDATE_NOTIFY_LOCK_FILE", filepath.Join(root, "sun.lock"))
	t.Setenv("SECURITY_UPDATE_NOTIFY_LOCK_FD", "invalid")
	stdout, stderr, code := captureCLIOutput(t, func() int {
		return MainAs("3.4.0", "/usr/local/sbin/sun", []string{"status", "--json"})
	})
	var report struct {
		Schema       int    `json:"schema_version"`
		Host         string `json:"host"`
		Config       string `json:"config"`
		HistoryState string `json:"history_state"`
		History      any    `json:"history"`
	}
	if code != 0 || stderr != "" || json.Unmarshal([]byte(stdout), &report) != nil || report.Schema != 1 || report.Config != "loaded" || report.HistoryState != "missing" || report.History != nil {
		t.Fatalf("rc=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(report.Host, "local-node") || strings.ContainsAny(report.Host, "\x1b\u202e") || strings.Contains(stdout, "private-value") || strings.Contains(stdout, "-98648068765") {
		t.Fatalf("unsafe status=%q", stdout)
	}
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"status"}, "Local status"},
		{[]string{"status", "--lang", "zh"}, "本机状态"},
	} {
		out, errOut, rc := captureCLIOutput(t, func() int { return Main("3.4.0", test.args) })
		if rc != 0 || errOut != "" || !strings.Contains(out, test.want) || strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "private-value") {
			t.Fatalf("rc=%d stdout=%q stderr=%q", rc, out, errOut)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("status wrote files=%v err=%v", entries, err)
	}
	if err := os.WriteFile(cfg, []byte("sensitive_unexpected_key=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = captureCLIOutput(t, func() int { return Main("3.4.0", []string{"status", "--json", "--lang", "en"}) })
	if code != 1 || !json.Valid([]byte(stdout)) || !strings.Contains(stdout, `"config":"unreadable"`) || strings.Contains(stdout+stderr, "sensitive_unexpected_key") {
		t.Fatalf("partial report rc=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestStatusAndChannelTestRejectConflictingArguments(t *testing.T) {
	for _, args := range [][]string{
		{"status", "--lang"}, {"status", "--lang", "fr"}, {"status", "--dry-run"}, {"status", "--send-test"},
		{"test", "--channel"}, {"test", "--channel", "sms"}, {"test", "--channel", "telegram", "--channel", "feishu"},
		{"test", "--channel", "telegram", "--send-test"}, {"test", "--simulate-reboot", "--channel", "feishu"},
		{"test", "--channel", "telegram", "--no-dedupe"},
	} {
		_, _, rc := captureCLIOutput(t, func() int { return Main("3.4.0", args) })
		if rc != 2 {
			t.Fatalf("%q returned %d", args, rc)
		}
	}
}

func TestChannelTestDeliveryIsIsolated(t *testing.T) {
	for _, test := range []struct {
		name, channel, lang                  string
		disabled, rejected, locked, badToken bool
		wantCode                             int
		wantRequests                         int32
	}{
		{name: "Telegram only", channel: "telegram", lang: "en", wantRequests: 1},
		{name: "Feishu only", channel: "feishu", lang: "zh", wantRequests: 2},
		{name: "channel disabled", channel: "feishu", disabled: true, wantCode: 2},
		{name: "bad token syntax", channel: "telegram", badToken: true, wantCode: 2},
		{name: "API rejected", channel: "telegram", rejected: true, wantCode: 1, wantRequests: 1},
		{name: "busy lock", channel: "telegram", locked: true, wantCode: 75},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := t.TempDir()
			lockPath := filepath.Join(t.TempDir(), "runtime.lock")
			cfg := "CONFIG_VERSION=4\nHOST_LABEL=local-node\nBACKEND=invalid\nNOTIFY_CHANNELS=telegram,feishu\nTELEGRAM_BOT_TOKEN=123:private-token\nTELEGRAM_CHAT_ID=-98648068765\nFEISHU_APP_ID=cli_test\nFEISHU_RECEIVE_ID=ou_hidden_id\n"
			if test.badToken {
				cfg = strings.Replace(cfg, "123:private-token", "private-token", 1)
			}
			if test.disabled {
				cfg = strings.Replace(cfg, "telegram,feishu", "telegram", 1)
			}
			t.Setenv("SECURITY_UPDATE_NOTIFY_ENV", writeRuntimeConfig(t, cfg))
			t.Setenv("SECURITY_UPDATE_NOTIFY_LOCK_FILE", lockPath)
			t.Setenv("SECURITY_UPDATE_NOTIFY_STATE_DIR", state)
			t.Setenv("SECURITY_UPDATE_NOTIFY_LOG_FILE", filepath.Join(state, "runtime.log"))
			t.Setenv("CREDENTIALS_DIRECTORY", "")
			t.Setenv("SECURITY_UPDATE_NOTIFY_FEISHU_APP_SECRET_FILE", writeRuntimeConfig(t, "private-secret"))
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if unlock, acquired, err := lock.Acquire(lockPath); err != nil || acquired {
					if acquired {
						unlock()
					}
					t.Errorf("channel send did not hold lock: %v", err)
				}
				var text string
				switch {
				case test.channel == "telegram" && strings.HasSuffix(r.URL.Path, "/sendMessage"):
					text = r.FormValue("text")
					if test.rejected {
						w.WriteHeader(http.StatusUnauthorized)
						io.WriteString(w, `{"ok":false,"description":"private-server-error"}`)
					} else {
						io.WriteString(w, `{"ok":true}`)
					}
				case test.channel == "feishu" && strings.Contains(r.URL.Path, "tenant_access_token"):
					io.WriteString(w, `{"code":0,"tenant_access_token":"private-access-token","expire":7200}`)
					return
				case test.channel == "feishu" && r.URL.Path == "/open-apis/im/v1/messages":
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["msg_type"] != "text" {
						t.Error("expected a Feishu text message")
					}
					text = body["content"]
					io.WriteString(w, `{"code":0}`)
				default:
					t.Error("unexpected request or full doctor was called")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				want := "channel test"
				if test.lang != "en" {
					want = "渠道测试"
				}
				if !strings.Contains(text, "TEST-MODE") || !strings.Contains(text, "local-node") || !strings.Contains(text, want) || strings.Contains(text, "private-") {
					t.Error("message was not an isolated labelled channel test")
				}
			}))
			defer server.Close()
			t.Setenv("SECURITY_UPDATE_NOTIFY_TELEGRAM_BASE_URL", server.URL)
			t.Setenv("SECURITY_UPDATE_NOTIFY_FEISHU_BASE_URL", server.URL)
			if test.locked {
				unlock, acquired, err := lock.Acquire(lockPath)
				if err != nil || !acquired {
					t.Fatalf("acquire lock=%v err=%v", acquired, err)
				}
				defer unlock()
			}
			args := []string{"test", "--channel", test.channel, "--wait-lock", "0"}
			if test.lang != "" {
				args = append(args, "--lang", test.lang)
			}
			stdout, stderr, code := captureCLIOutput(t, func() int { return MainAs("3.4.0", "sun", args) })
			if code != test.wantCode || requests.Load() != test.wantRequests || strings.Contains(stdout+stderr, "private-") || strings.Contains(stdout+stderr, "ou_hidden_id") {
				t.Fatalf("rc=%d requests=%d stdout=%q stderr=%q", code, requests.Load(), stdout, stderr)
			}
			if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
				t.Fatalf("channel test wrote files=%v err=%v", entries, err)
			}
		})
	}
}
