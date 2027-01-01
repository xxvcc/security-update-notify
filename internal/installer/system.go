package installer

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/xxvcc/security-update-notify/internal/aptconfig"
	"github.com/xxvcc/security-update-notify/internal/installer/policybackup"
)

const aptPeriodicConfig = aptconfig.Periodic
const aptUnattendedPath = "/etc/apt/apt.conf.d/52unattended-upgrades-security-update-notify"
const needrestartPolicyPath = "/etc/needrestart/conf.d/99-security-update-notify-report-only.conf"

const (
	aptPeriodicPath          = policybackup.APTPath
	aptStableBackupPath      = aptPeriodicPath + policybackup.Stable
	aptAbsentMarkerPath      = aptPeriodicPath + policybackup.Absent
	aptLegacyAbsentPath      = aptPeriodicPath + policybackup.LegacyAbsent
	aptDependencyProofPath   = aptPeriodicPath + policybackup.Proof
	aptAbsentMarkerContents  = policybackup.APTAbsent
	dnfAutomaticPath         = policybackup.DNFPath
	dnfStableBackupPath      = dnfAutomaticPath + policybackup.Stable
	dnfAbsentMarkerPath      = dnfAutomaticPath + policybackup.Absent
	dnfDependencyProofPath   = dnfAutomaticPath + policybackup.Proof
	dnfAbsentMarkerContents  = policybackup.DNF4Absent
	dnf5AbsentMarkerContents = policybackup.DNF5Absent
)

const aptUnattendedPolicy = `// 本地策略：永不自动重启。发行版软件包保留其默认 Origins-Pattern 安全规则。
// Local policy: never reboot automatically. The distribution package keeps
// its default Origins-Pattern security rules.
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Dependencies "false";
Unattended-Upgrade::SyslogEnable "true";
`

func renderTimer(checkTime string) string {
	return `[Unit]
Description=每日检查安全补丁维护风险、重启需求与 SUN 新版本 / Daily check for security patch maintenance risks, restart needs, and new SUN releases

[Timer]
OnCalendar=*-*-* ` + checkTime + `:00
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
`
}

func (i *Installer) requiredCommand(op string, command Command) error {
	return i.requiredCommandContext(context.Background(), op, command)
}

func (i *Installer) requiredCommandContext(ctx context.Context, op string, command Command) error {
	result := i.runner.Run(ctx, command)
	if commandResultIncomplete(result) || result.Err != nil || result.Code != 0 {
		return failure(op, commandResultError(result))
	}
	return nil
}

func commandResultError(result CommandResult) error {
	if result.Err != nil {
		return result.Err
	}
	if commandResultIncomplete(result) {
		return errors.New("command output exceeded the capture limit")
	}
	detail := strings.TrimSpace(string(result.Stderr))
	if detail == "" {
		detail = strings.TrimSpace(string(result.Stdout))
	}
	if len(detail) > 4096 {
		detail = detail[:4096]
	}
	if detail == "" {
		detail = fmt.Sprintf("command exited with status %d", result.Code)
	}
	return errors.New(detail)
}

func commandResultIncomplete(result CommandResult) bool {
	return result.StdoutTruncated || result.StderrTruncated
}
