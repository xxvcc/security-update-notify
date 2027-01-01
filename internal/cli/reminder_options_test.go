package cli

import "testing"

func TestReminderOptionsFreshAndInherited(t *testing.T) {
	for _, tc := range []struct{ name, mode string }{
		{"new", "tiered"}, {"previous", "interval"}, {"legacy", "daily"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var existing map[string]string
			if tc.name != "new" {
				existing = map[string]string{"CONFIG_VERSION": "3"}
			}
			if tc.name == "previous" {
				existing["DEDUP_MODE"] = "interval"
				existing["DEDUP_INTERVAL_DAYS"] = "6"
			}
			cmd, fake, _, errout := newInstallTestCommand(t, existing, "", nil)
			fake.token = "123:token"
			code := cmd.run([]string{"--non-interactive", "-y", "--notify-channels", "telegram", "--telegram-token-file", "/run/token", "--telegram-chat-id", "-100123", "--skip-notify-test", "--notify-recovery", "1", "--summary-days", "30", "--skip-post-install-check"}, false)
			c := fake.options.Config
			if code != 0 || c["NOTIFY_RECOVERY"] != "1" || c["SUMMARY_DAYS"] != "30" {
				t.Fatalf("options: %d %s", code, errout.String())
			}
			if tc.name == "previous" {
				if _, changed := c["DEDUP_MODE"]; changed {
					t.Fatal("overwrote existing policy")
				}
			} else if c["DEDUP_MODE"] != tc.mode {
				t.Errorf("stored mode %q want %q", c["DEDUP_MODE"], tc.mode)
			}
		})
	}
}
