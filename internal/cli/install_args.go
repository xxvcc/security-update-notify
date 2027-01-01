package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/delivery"
	"github.com/xxvcc/security-update-notify/internal/feishu"
	"github.com/xxvcc/security-update-notify/internal/installer"
	"github.com/xxvcc/security-update-notify/internal/telegram"
)

// The first pass reads command-line options only. The locked pass replays
// argument order, including any --env-file, after transaction recovery.
func (c *installCommand) parse(args []string, readFiles bool) (installArguments, error) {
	parsed := installArguments{config: make(map[string]string)}
	if value := os.Getenv("SECURITY_UPDATE_NOTIFY_LOCK_WAIT_SECONDS"); value != "" {
		if seconds, valid := parseWaitLockSeconds(value); valid {
			parsed.lockWait = time.Duration(seconds) * time.Second
			parsed.lockWaitSet = true
		}
	}
	for index := 0; index < len(args); index++ {
		arg := args[index]
		next := func() (string, error) {
			index++
			if index >= len(args) || args[index] == "" {
				return "", fmt.Errorf("missing value for %s", arg)
			}
			return args[index], nil
		}
		var value string
		var err error
		switch arg {
		case "--env-file":
			if value, err = next(); err == nil && readFiles {
				err = c.loadInstallEnv(value, &parsed)
			}
		case "--notify-channels":
			value, err = next()
			parsed.config["NOTIFY_CHANNELS"] = value
		case "--telegram-token":
			value, err = next()
			parsed.config["TELEGRAM_BOT_TOKEN"] = value
			parsed.telegramTokenFile = ""
			if !readFiles {
				fmt.Fprintln(c.console.errOut, "WARNING: --telegram-token exposes the token in the process list; prefer --telegram-token-file.")
			}
		case "--telegram-token-file":
			value, err = next()
			parsed.telegramTokenFile = value
			delete(parsed.config, "TELEGRAM_BOT_TOKEN")
		case "--telegram-chat-id":
			value, err = next()
			parsed.config["TELEGRAM_CHAT_ID"] = value
		case "--feishu-app-id":
			value, err = next()
			parsed.config["FEISHU_APP_ID"] = value
		case "--feishu-app-secret-file":
			value, err = next()
			parsed.feishuSecretFile = value
		case "--feishu-receive-id":
			value, err = next()
			parsed.config["FEISHU_RECEIVE_ID"] = value
		case "--time":
			value, err = next()
			parsed.checkTime = value
		case "--host-label":
			value, err = next()
			parsed.config["HOST_LABEL"] = value
		case "--public-ip":
			value, err = next()
			parsed.config["PUBLIC_IP"] = value
		case "--include-public-ip":
			value, err = next()
			parsed.config["INCLUDE_PUBLIC_IP"] = value
		case "--notify-ok":
			value, err = next()
			parsed.config["NOTIFY_OK"] = value
		case "--notify-upgrade":
			value, err = next()
			parsed.config["NOTIFY_UPGRADE"] = value
		case "--notify-recovery":
			value, err = next()
			parsed.config["NOTIFY_RECOVERY"] = value
		case "--summary-days":
			value, err = next()
			parsed.config["SUMMARY_DAYS"] = value
		case "--dedup-mode":
			value, err = next()
			parsed.config["DEDUP_MODE"] = value
		case "--dedup-interval-days":
			value, err = next()
			parsed.config["DEDUP_INTERVAL_DAYS"] = value
		case "--notify-lang":
			value, err = next()
			parsed.config["NOTIFY_LANG"] = value
		case "--backend":
			value, err = next()
			parsed.config["BACKEND"] = value
		case "--lock-wait":
			if value, err = next(); err == nil {
				seconds, valid := parseWaitLockSeconds(value)
				if !valid {
					err = errors.New("invalid --lock-wait (expected 0..3600 seconds)")
				} else {
					parsed.lockWait = time.Duration(seconds) * time.Second
					parsed.lockWaitSet = true
				}
			}
		case "--lang":
			value, err = next()
			parsed.lang = value
		case "--allow-best-effort":
			parsed.allowBestEffort = true
		case "--configure-notifications":
			parsed.configure = true
		case "--send-test":
			parsed.sendTest = true
		case "--skip-telegram-test":
			parsed.skipTelegram = true
		case "--skip-feishu-test":
			parsed.skipFeishu = true
		case "--skip-notify-test":
			parsed.skipTelegram, parsed.skipFeishu = true, true
		case "--skip-post-install-check":
			parsed.skipPostInstallCheck = true
		case "--non-interactive":
			parsed.nonInteractive = true
		case "-y", "--yes":
			parsed.assumeYes = true
		case "-h", "--help":
			parsed.help = true
		default:
			return parsed, fmt.Errorf("unknown install argument: %s", arg)
		}
		if err != nil {
			return parsed, err
		}
	}
	if parsed.lang != "" && parsed.lang != "zh" && parsed.lang != "en" {
		return parsed, fmt.Errorf("invalid --lang (expected zh or en)")
	}
	return parsed, nil
}

func normalizeCLIChannels(raw string) (string, error) {
	return delivery.NormalizeSelection(raw)
}

func selectedCLIChannel(channels, channel string) bool {
	for _, item := range strings.Split(channels, ",") {
		if item == channel {
			return true
		}
	}
	return false
}

func cloneCLIConfig(source map[string]string) map[string]string {
	clone := make(map[string]string, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func validCLICheckTime(value string) bool {
	if len(value) != len("HH:MM") || value[2] != ':' {
		return false
	}
	_, err := time.Parse("15:04", value)
	return err == nil
}

func positiveCLIInteger(value string) bool {
	if value == "" || value[0] < '1' || value[0] > '9' {
		return false
	}
	for index := 1; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func invalidCLI(err error) error { return &installer.ExitError{Code: 2, Err: err} }

func (c *installCommand) loadInstallEnv(name string, parsed *installArguments) error {
	abs, err := filepath.Abs(name)
	if err != nil {
		return err
	}
	file, err := openRegularNoFollow(abs)
	if err != nil {
		return fmt.Errorf("env file must be a regular non-symlink file no larger than 1 MiB: %s", name)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect env file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 1<<20 {
		return fmt.Errorf("env file must be a regular non-symlink file no larger than 1 MiB: %s", name)
	}
	return config.ScanEnv(file, func(key, value string) error { return applyInstallEnv(key, value, parsed) })
}

func applyInstallEnv(key, value string, parsed *installArguments) error {
	if config.IsKey(key) {
		parsed.config[key] = value
		return nil
	}
	switch key {
	case "CHECK_TIME":
		parsed.checkTime = value
	case "FEISHU_APP_SECRET_FILE":
		parsed.feishuSecretFile = value
	case "UI_LANG":
		parsed.lang = value
	case "SEND_TEST", "SKIP_TELEGRAM_TEST", "SKIP_FEISHU_TEST", "NON_INTERACTIVE", "ASSUME_YES", "ALLOW_BEST_EFFORT", "POST_INSTALL_CHECK":
		boolean, err := envBool(value)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s", key)
		}
		switch key {
		case "SEND_TEST":
			parsed.sendTest = boolean
		case "SKIP_TELEGRAM_TEST":
			parsed.skipTelegram = boolean
		case "SKIP_FEISHU_TEST":
			parsed.skipFeishu = boolean
		case "NON_INTERACTIVE":
			parsed.nonInteractive = boolean
		case "ASSUME_YES":
			parsed.assumeYes = boolean
		case "ALLOW_BEST_EFFORT":
			parsed.allowBestEffort = boolean
		case "POST_INSTALL_CHECK":
			parsed.skipPostInstallCheck = !boolean
		}
	default:
		return fmt.Errorf("unsupported env key: %s", key)
	}
	return nil
}

func envBool(value string) (bool, error) {
	switch strings.ToLower(value) {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	default:
		return false, errors.New("invalid boolean")
	}
}

var _ telegramPreflight = (*telegram.Client)(nil)
var _ feishuPreflight = (*feishu.Client)(nil)
