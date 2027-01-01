package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/run"
)

// testMode holds one mandatory lock across the full diagnostic workflow
// or an isolated channel test. Neither path can silently skip a busy lock.
func testMode(ver string, args []string, systemdQuery run.SystemdQuery) int {
	var sendOK, simulateReboot, noDedupe bool
	var channel string
	lang := ""
	wait := 60 * time.Second
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--channel":
			value, ok := takeValue(args, &i)
			if !ok {
				return 2
			}
			if channel != "" || (value != "telegram" && value != "feishu") {
				fmt.Fprintln(os.Stderr, "Select one --channel (telegram or feishu)")
				return 2
			}
			channel = value
		case "--send-test":
			sendOK = true
		case "--simulate-reboot":
			simulateReboot = true
		case "--no-dedupe":
			noDedupe = true
		case "--verbose":
			// Kept as a compatibility no-op. Go diagnostics never print secrets and currently do not mask IDs.
		case "--wait-lock":
			value, ok := takeValue(args, &i)
			if !ok {
				return 2
			}
			seconds, valid := parseWaitLockSeconds(value)
			if !valid {
				fmt.Fprintln(os.Stderr, "Invalid --wait-lock (expected 0..3600 seconds)")
				return 2
			}
			wait = time.Duration(seconds) * time.Second
		case "--lang":
			value, ok := takeValue(args, &i)
			if !ok {
				return 2
			}
			if value != "zh" && value != "en" {
				fmt.Fprintln(os.Stderr, "Invalid --lang (expected zh or en)")
				return 2
			}
			lang = value
		case "-h", "--help":
			fmt.Fprintln(os.Stderr, "Usage: security-update-notify test [--send-test] [--simulate-reboot] [--no-dedupe] [--verbose] [--wait-lock SECONDS] [--lang zh|en]")
			fmt.Fprintln(os.Stderr, "       security-update-notify test --channel telegram|feishu [--wait-lock SECONDS] [--lang zh|en]")
			return 0
		default:
			fmt.Fprintf(os.Stderr, "Unknown test argument: %s\n", safeCLIText(args[i]))
			return 2
		}
	}
	if channel != "" && (sendOK || simulateReboot || noDedupe) {
		fmt.Fprintln(os.Stderr, "--channel sends a separate test and cannot be combined with --send-test, --simulate-reboot or --no-dedupe")
		return 2
	}
	if noDedupe && !sendOK && !simulateReboot {
		fmt.Fprintln(os.Stderr, "test --no-dedupe requires --send-test or --simulate-reboot")
		return 2
	}

	release, acquired, exitCode := run.AcquireExecutionLock(true, wait)
	if !acquired {
		return exitCode
	}
	defer release()
	path := envFile()
	cfg, err := config.Load(path)
	if err != nil {
		if channel != "" {
			fmt.Fprintln(os.Stderr, i18n.Display(lang, "").Pick("无法读取通知配置。", "Cannot read notification configuration."))
			return 2
		}
		fmt.Fprintln(os.Stderr, safeCLIText(err.Error()))
		return 2
	}
	displayLang := i18n.Display(lang, cfg.Get("NOTIFY_LANG"))
	if channel != "" {
		return run.ChannelTest(cfg, channel, displayLang)
	}
	if rc := run.Doctor(cfg, run.DoctorOpts{
		Version: ver, Lang: displayLang, EnvPath: path, Systemd: systemdQuery,
	}); rc != 0 {
		return rc
	}
	flags := run.DryRunFlags{
		Flags:    run.Flags{Version: ver, Lang: lang, NoDedupe: noDedupe},
		LockHeld: true,
	}
	if sendOK {
		flags.TestOK = true
		if rc := run.Execute(cfg, flags); rc != 0 {
			return rc
		}
	}
	if simulateReboot {
		flags.TestOK, flags.TestReboot = false, true
		return run.Execute(cfg, flags)
	}
	return 0
}
