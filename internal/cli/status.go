package cli

import (
	"fmt"
	"os"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/run"
)

func statusMode(ver string, args []string, systemdQuery run.SystemdQuery) int {
	var lang string
	opts := run.StatusOpts{Version: ver, Systemd: systemdQuery}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--lang":
			value, ok := takeValue(args, &i)
			if !ok {
				return 2
			}
			if value != "en" && value != "zh" {
				fmt.Fprintln(os.Stderr, "Invalid --lang (expected zh or en)")
				return 2
			}
			lang = value
		case "--json":
			opts.JSON = true
		case "-h", "--help":
			fmt.Fprintln(os.Stdout, "Usage: security-update-notify status [--json] [--lang zh|en]")
			return 0
		default:
			fmt.Fprintf(os.Stderr, "Unknown status argument: %s\n", safeCLIText(args[i]))
			return 2
		}
	}
	cfg, err := config.Load(envFile())
	if err != nil {
		// Still show safe local facts and historical results. Never print a
		// parser error containing arbitrary configuration text.
		cfg = nil
	} else if lang == "" {
		lang = cfg.Get("NOTIFY_LANG")
	}
	opts.Lang = i18n.Display(lang, "")
	return run.Status(cfg, opts)
}
