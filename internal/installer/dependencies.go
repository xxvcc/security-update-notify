package installer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/xxvcc/security-update-notify/internal/dnfconfig"
	"github.com/xxvcc/security-update-notify/internal/dpkgstatus"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
)

// installDependencies reports whether the package installation command was
// attempted. A non-zero package-manager result may still leave installed packages
// and their configuration behind, so callers must snapshot those side effects
// before rolling back SUN-owned files.
func (i *Installer) installDependencies(ctx context.Context, plan installPlan, confirm ConfirmDependenciesFunc, beforeMutation func() error) (bool, error) {
	profile := plan.profile
	if profile.Backend != plan.backend || profile.PackageProbe.Name == "" || len(profile.PackageManagers) == 0 {
		return false, failure("install dependencies", errors.New("distribution profile is incomplete"))
	}
	switch plan.backend {
	case "apt":
		if !i.runner.LookPath("apt-get") || !i.runner.LookPath("dpkg") {
			return false, failure("install dependencies", errors.New("apt-get and dpkg are required"))
		}
	case "dnf":
		if !i.runner.LookPath("rpm") {
			return false, failure("install dependencies", errors.New("rpm is required for the dnf backend"))
		}
	}
	packages := append([]string(nil), profile.Packages...)
	missing := make([]string, 0, len(packages))
	for _, pkg := range packages {
		args := append(append([]string(nil), profile.PackageProbe.Args...), pkg)
		result := i.runner.Run(ctx, Command{Name: profile.PackageProbe.Name, Args: args, Timeout: 30 * time.Second})
		installed := !commandResultIncomplete(result) && result.Err == nil && result.Code == 0
		if profile.PackageProbe.Name == "dpkg" {
			installed = installed && dpkgstatus.Installed(string(result.Stdout))
		}
		if !installed {
			missing = append(missing, pkg)
		}
	}
	if len(missing) == 0 {
		return false, nil
	}
	if confirm == nil {
		return false, failure("confirm dependency installation", errors.New("required packages are missing and no confirmation callback was provided"))
	}
	approved, err := confirm(ctx, DependencyRequest{Backend: plan.backend, Packages: append([]string(nil), missing...)})
	if err != nil {
		return false, failure("confirm dependency installation", err)
	}
	if !approved {
		return false, failure("confirm dependency installation", errors.New("required package installation was declined"))
	}
	manager := profile.PackageManagers[0]
	if plan.backend == "dnf" {
		manager = ""
		for _, candidate := range profile.PackageManagers {
			if i.runner.LookPath(candidate) {
				manager = candidate
				break
			}
		}
		if manager == "" {
			return false, failure("install dependencies", errors.New("dnf, microdnf, or yum is required"))
		}
	}
	if beforeMutation == nil {
		return false, failure("prepare dependency installation", errors.New("transaction phase callback is required"))
	}
	if err := beforeMutation(); err != nil {
		return false, err
	}
	if plan.backend == "apt" {
		if err := i.requiredCommandContext(ctx, "update apt package lists", Command{Name: manager, Args: []string{"update"}, Timeout: 15 * time.Minute}); err != nil {
			return false, err
		}
		return true, i.requiredCommandContext(ctx, "install apt dependencies", Command{
			Name: manager, Args: append([]string{"install", "-y"}, missing...),
			Env: map[string]string{"DEBIAN_FRONTEND": "noninteractive"}, Timeout: 30 * time.Minute,
		})
	}
	return true, i.requiredCommandContext(ctx, "install dnf dependencies", Command{Name: manager, Args: append([]string{"install", "-y"}, missing...), Timeout: 30 * time.Minute})
}

func (i *Installer) verifyBackendCommands(ctx context.Context, plan installPlan) error {
	for _, command := range plan.profile.RequiredCommands {
		if !i.runner.LookPath(command) {
			return failure("verify backend readiness", fmt.Errorf("required command is unavailable: %s", command))
		}
	}
	probe := plan.profile.AutomaticProbe
	if probe.Name == "" || !i.runner.LookPath(probe.Name) {
		return failure("verify backend readiness", errors.New("automatic-update command is unavailable"))
	}
	return i.requiredCommandContext(ctx, "verify automatic-update command", Command{
		Name: probe.Name, Args: append([]string(nil), probe.Args...), Timeout: 30 * time.Second,
	})
}

func (i *Installer) verifyBackendPolicyFile(ctx context.Context, plan *installPlan) error {
	if plan.profile.AutomaticConfig == "" {
		return failure("verify backend readiness", errors.New("automatic-update configuration path is unavailable"))
	}
	limit := int64(4 << 20)
	if plan.backend == "dnf" {
		limit = dnfconfig.MaxAutomaticConfigBytes
	}
	data, exists, err := i.readTrustedRegularFile(plan.profile.AutomaticConfig, limit)
	if err != nil {
		return failure("verify automatic-update configuration", err)
	}
	if !exists {
		return failure("verify automatic-update configuration", fs.ErrNotExist)
	}
	if plan.backend == "apt" {
		// Later administrator snippets can override the managed periodic file.
		// Check the effective switch even when post-install doctor is skipped.
		result := i.runner.Run(ctx, Command{Name: "apt-config", Args: []string{"dump"}, Timeout: 30 * time.Second})
		if commandResultIncomplete(result) || result.Err != nil || result.Code != 0 {
			return failure("verify effective APT configuration", commandResultError(result))
		}
		dump := string(result.Stdout)
		if !watchdog.APTPeriodicEnabled(dump) {
			return failure("verify effective APT configuration", errors.New("APT::Periodic::Enable is disabled or invalid; inspect administrator overrides in apt.conf and apt.conf.d"))
		}
		plan.securityUpdates, plan.automaticReboot = aptPolicySummary(dump)
	}
	if plan.backend == "dnf" {
		values, err := parseStrictINI(data)
		if err != nil {
			return failure("verify automatic-update configuration", err)
		}
		for key, want := range map[string]string{
			"commands.upgrade_type":  "security",
			"commands.apply_updates": "yes",
			"commands.reboot":        "never",
		} {
			if values[key] != want {
				return failure("verify automatic-update configuration", fmt.Errorf("%s must equal %s", key, want))
			}
		}
		plan.securityUpdates, plan.automaticReboot = PolicyEnabled, PolicyDisabled
	}
	return nil
}

// Reuse the effective dump checked above. The managed snippets alone do not
// establish either setting when a later administrator override is present.
func aptPolicySummary(dump string) (PolicyState, PolicyState) {
	updates, reboot := PolicyEnabled, PolicyUnknown
	// Timer enablement is verified separately. Only report the policy here.
	for _, issue := range watchdog.CheckAPTPolicy(dump, true) {
		if issue.Code != "apt-auto-reboot-enabled" {
			updates = PolicyUnknown
		}
	}
	for _, line := range strings.Split(dump, "\n") {
		name, value, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found {
			continue
		}
		if strings.EqualFold(name, "APT::Periodic::Unattended-Upgrade") && strings.TrimSpace(value) == `"0";` {
			updates = PolicyDisabled
		}
		if !strings.EqualFold(name, "Unattended-Upgrade::Automatic-Reboot") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case `"false";`, `"0";`, `"no";`, `"off";`:
			reboot = PolicyDisabled
		case `"true";`, `"1";`, `"yes";`, `"on";`:
			reboot = PolicyEnabled
		}
	}
	return updates, reboot
}
