package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/xxvcc/security-update-notify/internal/filetrust"
	"github.com/xxvcc/security-update-notify/internal/osrel"
	"github.com/xxvcc/security-update-notify/internal/recheck"
	"github.com/xxvcc/security-update-notify/internal/version"
)

// New constructs an installer. Zero dependencies select the real host
// implementations; tests normally provide all four boundaries explicitly.
func New(dependencies Dependencies) (*Installer, error) {
	customFilesystem := dependencies.FS != nil
	if dependencies.FS == nil {
		root, err := NewRootFS("/")
		if err != nil {
			return nil, err
		}
		dependencies.FS = root
	}
	if dependencies.Runner == nil {
		if customFilesystem {
			return nil, errors.New("a custom filesystem requires an explicit command runner")
		}
		dependencies.Runner = ExecRunner{}
	}
	if dependencies.Locker == nil {
		dependencies.Locker = FileLocker{FS: dependencies.FS, OwnerUID: dependencies.RootOwnerUID}
	}
	if dependencies.EffectiveUID == nil {
		dependencies.EffectiveUID = os.Geteuid
	}
	if dependencies.Now == nil {
		dependencies.Now = time.Now
	}
	return &Installer{
		fs: dependencies.FS, runner: dependencies.Runner, locker: dependencies.Locker,
		uid: dependencies.EffectiveUID, rootOwnerUID: dependencies.RootOwnerUID, now: dependencies.Now,
	}, nil
}

// Install installs or upgrades the runtime as one rollback-protected
// transaction. It is intentionally non-interactive; the CLI owns prompts and
// passes only explicit overrides in Options.Config.
func (i *Installer) Install(ctx context.Context, options Options) (result Result, returnErr error) {
	if i.uid() != 0 {
		return Result{}, failure("require root", errors.New("please run as root"))
	}
	if options.LockWait < 0 {
		return Result{}, invalid("lock wait must not be negative")
	}
	if options.LockWait == 0 && !options.LockWaitSet {
		options.LockWait = 60 * time.Second
	}
	if options.LockWait > time.Hour {
		return Result{}, invalid("lock wait exceeds 3600 seconds")
	}
	if err := i.ensureDir("/run", 0o755); err != nil {
		return Result{}, failure("prepare installer lock", err)
	}
	installLock, err := i.locker.Acquire(ctx, InstallLockPath, 0)
	if err != nil {
		if errors.Is(err, ErrLockBusy) {
			return Result{}, temporary("acquire installer lock", errors.New("another install or upgrade transaction is running"))
		}
		return Result{}, failure("acquire installer lock", err)
	}
	defer func() {
		if err := installLock.Unlock(); err != nil {
			returnErr = errors.Join(returnErr, failure("release installer lock", err))
		}
	}()
	// An earlier process may have stopped after changing the host but before its
	// in-memory defers ran. Finish that transaction under the install lock before
	// parsing a new request or making any new installation change.
	if err := i.recoverInterruptedTransaction(ctx, options.LockWait); err != nil {
		return Result{}, err
	}
	if err := installContextError(ctx); err != nil {
		return Result{}, err
	}

	var promptConfig []byte
	var promptExists bool
	prompted := options.BeforePrepare != nil
	if prompted {
		promptConfig, promptExists, err = i.readExistingConfig()
		if err != nil {
			return Result{}, err
		}
		wait := options.LockWait
		if err := options.BeforePrepare(ctx, &options); err != nil {
			return Result{}, err
		}
		options.LockWait = wait
		if err := installContextError(ctx); err != nil {
			return Result{}, err
		}
	}

	plan, err := i.prepare(ctx, options)
	if err != nil {
		return Result{}, err
	}
	if prompted {
		if err := plan.checkExistingConfig(promptConfig, promptExists, nil); err != nil {
			return Result{}, err
		}
	}
	if !options.ConfigureOnly {
		if _, err := i.validateLogrotateDirectory(); err != nil {
			return Result{}, err
		}
	}
	if err := i.requireSystemd(); err != nil {
		return Result{}, err
	}
	var automaticUnits []unitSnapshot
	runtimeLock, err := i.acquireRuntimeLock(ctx, options.LockWait)
	if err != nil {
		return Result{}, err
	}
	// Register this before the rollback defer below so failures are restored
	// while the transaction still excludes every normal runtime invocation.
	defer func() {
		if err := runtimeLock.Unlock(); err != nil {
			returnErr = errors.Join(returnErr, failure("release runtime lock", err))
		}
	}()
	previousVersion := i.currentInstalledVersion(ctx, runtimeLock)
	if err := i.checkInstallIntent(options, plan, previousVersion); err != nil {
		return Result{}, err
	}
	// Configuration can validate the recipient under both locks before
	// creating any backups or pausing the timer. A full installation needs
	// the package prerequisites first, so it preflights inside the transaction.
	var credentialSecret []byte
	defer func() { zeroBytes(credentialSecret) }()
	scope := plan.profile.Engine
	if options.ConfigureOnly {
		scope = scopeConfigure
		if options.CheckTime != "" {
			scope = scopeConfigureTimer
		}
		credentialSecret, err = i.preflightNotifications(ctx, options, &plan)
		if err != nil {
			return Result{}, err
		}
		if err := installContextError(ctx); err != nil {
			return Result{}, err
		}
	} else if scope == scopeLegacy {
		return Result{}, invalid("missing automatic-update engine")
	}
	// A manual edit can bypass both SUN locks while we wait for the runtime
	// or a recipient confirmation. Reject a stale plan before taking backups.
	if err := plan.checkExistingConfig(i.readExistingConfig()); err != nil {
		return Result{}, err
	}
	private, err := i.snapshotPrivateCredentials()
	if err != nil {
		return Result{}, err
	}
	defer func() {
		for _, snapshot := range private {
			zeroBytes(snapshot.data)
		}
	}()
	timer, err := i.snapshotTimer(ctx)
	if err != nil {
		return Result{}, err
	}
	b, err := i.createScopedBackup(scope)
	if err != nil {
		return Result{}, err
	}
	// Until we actually start replacing the config, even crash recovery must
	// leave an operator's edits made during package setup or preflight alone.
	snapshot := b.snapshots[ConfigPath]
	snapshot.preserveCurrent = true
	b.snapshots[ConfigPath] = snapshot
	b.skipDependencyCapturePath[ConfigPath] = true
	tx, err := i.beginTransaction(b, private, timer)
	if err != nil {
		return Result{}, err
	}
	transactionActive := true
	defer func() {
		if returnErr == nil || !transactionActive {
			return
		}
		if !tx.journal.RecoverySafe {
			returnErr = &ExitError{
				Code: 1,
				Op:   "installation failed during an unsafe dependency phase; automatic rollback was skipped",
				Err: errors.Join(returnErr, errors.New(
					"the package-manager state requires manual inspection; the transaction journal and private recovery material were retained")),
			}
			return
		}
		rollbackErr := i.restoreBackup(b, private, timer, automaticUnits)
		if rollbackErr == nil {
			_, rollbackErr = tx.finish(transactionStateRevert)
		}
		if rollbackErr != nil {
			returnErr = &ExitError{
				Code: 1,
				Op:   "installation failed and rollback was incomplete",
				Err: errors.Join(
					fmt.Errorf("original error: %w", returnErr),
					fmt.Errorf("rollback error: %w", rollbackErr),
				),
			}
		}
	}()

	if err := installContextError(ctx); err != nil {
		return Result{}, err
	}
	if err := i.quiesceExisting(ctx, plan.upgrade, options.ConfigureOnly, timer); err != nil {
		return Result{}, err
	}
	if err := installContextError(ctx); err != nil {
		return Result{}, err
	}
	if !options.ConfigureOnly {
		// A newly installed dependency may preset every timer. Only preserve an
		// install timer from an existing DNF4 setup, not a fresh vendor preset.
		existingDNF4 := plan.profile.Engine == osrel.EngineDNF4 && b.snapshots[dnfAutomaticPath].exists
		if err := i.prepareBackend(ctx, plan, options, b, tx); err != nil {
			return Result{}, err
		}
		automaticUnits, err = i.snapshotAutomaticUnits(ctx, plan)
		if err != nil {
			return Result{}, err
		}
		if err := tx.captureAutomaticUnits(automaticUnits); err != nil {
			return Result{}, err
		}
		if existingDNF4 {
			plan.preserveDNF4InstallTimer(automaticUnits)
		}
		credentialSecret, err = i.preflightNotifications(ctx, options, &plan)
		if err != nil {
			return Result{}, err
		}
	}
	if err := i.markChangedDeliveryTargets(ctx, b, plan); err != nil {
		return Result{}, err
	}

	storage, err := i.installFiles(ctx, plan, options, credentialSecret, b)
	if err != nil {
		return Result{}, err
	}
	// Only preserve a pending escalation across an uninterrupted tiered
	// configuration. Switching back must not revive an old deadline.
	if !plan.originalTiered || plan.values["DEDUP_MODE"] != "tiered" {
		if err := i.cancelPendingRecheck(b); err != nil {
			return Result{}, failure("cancel pending urgent recheck", err)
		}
	}
	if !options.ConfigureOnly {
		if err := i.verifyBackendPolicyFile(ctx, &plan); err != nil {
			return Result{}, err
		}
	}
	// Adding or removing a credential drop-in also requires a daemon reload
	// when the timer itself was not rewritten.
	if scope != scopeConfigure || b.snapshots[FeishuCredentialDropIn].exists || storage == "encrypted" {
		if err := i.requiredCommandContext(ctx, "reload systemd", Command{Name: "systemctl", Args: []string{"daemon-reload"}, Timeout: 30 * time.Second}); err != nil {
			return Result{}, err
		}
	}
	postInstallTest, postInstallDoctor, err := i.activateAndVerify(ctx, plan, options, timer, automaticUnits, runtimeLock)
	if err != nil {
		return Result{}, err
	}
	if err := installContextError(ctx); err != nil {
		return Result{}, err
	}
	noRollback, err := tx.finish(transactionStateCommit)
	if noRollback {
		transactionActive = false
	}
	if err != nil {
		return Result{}, err
	}
	// No external success event is allowed while rollback is still possible.
	if plan.upgrade && plan.values["NOTIFY_UPGRADE"] == "1" && !options.ConfigureOnly {
		i.notifyCommittedUpgrade(ctx, previousVersion, postInstallDoctor, runtimeLock)
	}
	var warnings []string
	if !options.ConfigureOnly {
		if warning := i.installCommandAlias(); warning != "" {
			warnings = append(warnings, warning)
		}
	}
	return Result{
		Summary: i.settingsSummary(ctx, plan, options),
		Upgrade: plan.upgrade, Backend: plan.backend, SupportTier: plan.supportTier,
		PreviousVersion: previousVersion, BackupDir: b.dir, CredentialStorage: storage,
		PostInstallTest: postInstallTest, PostInstallDoctor: postInstallDoctor,
		Warnings: warnings,
	}, nil
}

// The hook may edit or replace its own secret buffer. Preserve the caller's
// input and never rewrite an existing credential just because we read it.
func (i *Installer) preflightNotifications(ctx context.Context, options Options, plan *installPlan) ([]byte, error) {
	if options.Preflight == nil {
		return bytes.Clone(options.FeishuSecret), nil
	}
	var baseline []byte
	if channelSelected(plan.values["NOTIFY_CHANNELS"], "feishu") {
		baseline = options.FeishuSecret
		if len(baseline) == 0 {
			var err error
			baseline, err = i.loadFeishuSecret(ctx)
			if err != nil {
				return nil, err
			}
			defer zeroBytes(baseline)
		}
	}
	prepared := Prepared{
		Config: cloneConfig(plan.values), CheckTime: plan.checkTime, Backend: plan.backend,
		Upgrade: plan.upgrade, FeishuSecret: bytes.Clone(baseline), ExistingSetup: plan.existingConfig,
	}
	// Capture the original buffer now and any replacement on return.
	defer zeroBytes(prepared.FeishuSecret)
	defer func() { zeroBytes(prepared.FeishuSecret) }()
	if err := options.Preflight(ctx, &prepared); err != nil {
		return nil, err
	}
	if err := applyPreparedConfig(plan, &prepared); err != nil {
		return nil, err
	}
	if bytes.Equal(prepared.FeishuSecret, baseline) {
		return bytes.Clone(options.FeishuSecret), nil
	}
	if err := validateSecret(prepared.FeishuSecret); err != nil {
		return nil, err
	}
	return bytes.Clone(prepared.FeishuSecret), nil
}

func (i *Installer) prepareBackend(ctx context.Context, plan installPlan, options Options, b *backup, tx *installTransaction) error {
	p, err := policyForEngine(plan.profile.Engine)
	if err != nil {
		return err
	}
	if p.backend == "apt" {
		if err := i.migrateAPTMetadata(b); err != nil {
			return err
		}
	}
	originallyAbsent := !b.snapshots[p.current].exists
	if originallyAbsent {
		if err := i.recordAbsentBaseline(p); err != nil {
			return err
		}
	}
	packageInstallAttempted := false
	var dependencyErr error
	if !options.SkipDependencies {
		packageInstallAttempted, dependencyErr = i.installDependencies(ctx, plan, options.ConfirmDependencies, func() error {
			return tx.markDependencyMutation(b, plan)
		})
	}
	// The package transaction is retained, even on partial failure. Preserve
	// every new default before a later SUN error can initiate rollback.
	var proofErr error
	if packageInstallAttempted {
		if originallyAbsent && p.proof != "" {
			proofErr = i.recordDependencyProof(p)
		}
		if captureErr := i.captureDependencyDefaults(b); captureErr != nil {
			return failure("capture dependency installation", errors.Join(dependencyErr, proofErr, captureErr))
		}
	}
	if dependencyErr != nil {
		return errors.Join(dependencyErr, proofErr)
	}
	// A completed package transaction can establish provenance in this
	// process even if writing the proof failed. Promote before returning.
	baselineErr := i.persistDependencyBaseline(p, b, originallyAbsent && packageInstallAttempted)
	if proofErr != nil || baselineErr != nil {
		return failure("preserve dependency installation", errors.Join(proofErr, baselineErr))
	}
	return i.verifyBackendCommands(ctx, plan)
}

func installContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return failure("installation canceled", err)
	}
	return nil
}

func deliveryStatePaths(channel string) []string {
	if channel == "telegram" {
		return []string{
			TelegramAlertHashPath, TelegramAlertTimePath,
			TelegramTargetPath, TelegramTargetPendingPath,
		}
	}
	return []string{
		FeishuAlertHashPath, FeishuAlertTimePath,
		FeishuTargetPath, FeishuTargetPendingPath,
	}
}

func targetPendingPath(channel string) string {
	if channel == "telegram" {
		return TelegramTargetPendingPath
	}
	return FeishuTargetPendingPath
}

func (i *Installer) markChangedDeliveryTargets(ctx context.Context, b *backup, plan installPlan) error {
	channels := changedDeliveryTargetChannels(plan)
	if len(channels) == 0 {
		return nil
	}
	// Every changed channel must be recoverable before publishing the
	// first pending marker.
	for _, channel := range channels {
		for _, statePath := range deliveryStatePaths(channel) {
			if err := i.snapshotAdditionalPath(b, statePath); err != nil {
				return err
			}
		}
	}
	if err := i.ensureManagedDir(StateDirPath, 0o750); err != nil {
		return failure("prepare delivery target state", err)
	}
	for _, channel := range channels {
		if err := installContextError(ctx); err != nil {
			return err
		}
		if err := i.fs.WriteFileAtomic(targetPendingPath(channel), []byte("pending\n"), 0o600); err != nil {
			return failure("invalidate changed "+channel+" delivery target", err)
		}
	}
	return nil
}

// The install variant applies updates even when the original automatic.conf
// says apply_updates=no. Keep that timer across purge without inventing an
// original timer state from the restored file. Leave journal order unchanged.
func (plan *installPlan) preserveDNF4InstallTimer(units []unitSnapshot) {
	const install = "dnf-automatic-install.timer"
	for _, unit := range units {
		if unit.name != install || unit.enablement != "enabled" {
			continue
		}
		profile := &plan.profile
		if index := slices.Index(profile.AutomaticTimerVariants, install); index >= 0 {
			profile.AutomaticTimerVariants = slices.Clone(profile.AutomaticTimerVariants)
			profile.AutomaticTimerVariants[index] = profile.AutomaticTimer
			profile.AutomaticTimer = install
			profile.AutomaticService = "dnf-automatic-install.service"
		}
		return
	}
}

func (i *Installer) enableAndVerifyUnits(ctx context.Context, plan installPlan, options Options, automaticUnits []unitSnapshot, runtimeLock *HeldLock) error {
	automaticTimer := plan.profile.AutomaticTimer
	if automaticTimer == "" {
		return failure("enable automatic-update timer", errors.New("distribution profile does not define a timer"))
	}
	if err := i.disableAutomaticTimerVariants(ctx, plan, automaticUnits); err != nil {
		return err
	}
	if plan.backend == "apt" {
		if err := i.requiredCommandContext(ctx, "enable automatic-update timers", Command{Name: "systemctl", Args: []string{"enable", "--now", "apt-daily.timer", automaticTimer}, Timeout: 30 * time.Second}); err != nil {
			return err
		}
		_ = i.runner.Run(ctx, Command{Name: "systemctl", Args: []string{"enable", "--now", "unattended-upgrades.service"}, Timeout: 30 * time.Second})
	} else {
		if err := i.requiredCommandContext(ctx, "enable automatic-update timer", Command{Name: "systemctl", Args: []string{"enable", "--now", automaticTimer}, Timeout: 30 * time.Second}); err != nil {
			return err
		}
	}
	enablement := i.runner.Run(ctx, Command{Name: "systemctl", Args: []string{"is-enabled", automaticTimer}, Timeout: 30 * time.Second})
	if commandResultIncomplete(enablement) || enablement.Err != nil || enablement.Code != 0 {
		return failure("verify automatic-update timer", commandResultError(enablement))
	}
	state := strings.TrimSpace(string(enablement.Stdout))
	if state != "enabled" && state != "enabled-runtime" {
		return failure("verify automatic-update timer", fmt.Errorf(
			"%s has enablement state %q; want enabled or enabled-runtime", automaticTimer, state))
	}
	if !options.SkipPostInstallCheck {
		command, err := commandWithRuntimeLock(Command{Name: BinaryPath, Args: []string{"--version"}, Timeout: 30 * time.Second}, runtimeLock)
		if err != nil {
			return failure("verify installed runtime", err)
		}
		if err := i.requiredCommandContext(ctx, "verify installed runtime", command); err != nil {
			return err
		}
		if !i.runner.LookPath("systemd-analyze") {
			return failure("verify systemd units", errors.New("systemd-analyze is required"))
		}
		if err := i.requiredCommandContext(ctx, "verify systemd units", Command{
			Name: "systemd-analyze", Args: []string{"verify", ServicePath, TimerPath, recheck.PathFile, recheck.ServiceFile}, Timeout: 30 * time.Second,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) activateAndVerify(ctx context.Context, plan installPlan, options Options, timer timerSnapshot, automaticUnits []unitSnapshot, runtimeLock *HeldLock) (*CommandResult, *CommandResult, error) {
	if !options.ConfigureOnly {
		if err := i.enableAndVerifyUnits(ctx, plan, options, automaticUnits, runtimeLock); err != nil {
			return nil, nil, err
		}
	}
	var postInstallTest *CommandResult
	if options.SendTest {
		command, lockErr := commandWithRuntimeLock(Command{
			Name: BinaryPath, Args: []string{"--test-ok", "--no-dedupe", "--wait-lock", lockSeconds(options.LockWait)}, Timeout: options.LockWait + 30*time.Second,
		}, runtimeLock)
		if lockErr != nil {
			return nil, nil, failure("prepare post-install notification test", lockErr)
		}
		result := i.runner.Run(ctx, command)
		postInstallTest = &result
	}
	if options.ConfigureOnly {
		if timer.active {
			if err := i.requiredCommandContext(ctx, "resume project timer", Command{Name: "systemctl", Args: []string{"start", "security-update-notify.timer"}, Timeout: 30 * time.Second}); err != nil {
				return postInstallTest, nil, err
			}
		}
	} else {
		if err := i.fs.Remove(RuntimeTimerLink); err != nil {
			return postInstallTest, nil, failure("remove stale runtime timer link", err)
		}
		if err := i.requiredCommandContext(ctx, "enable project timer", Command{Name: "systemctl", Args: []string{"enable", "--now", "security-update-notify.timer"}, Timeout: 30 * time.Second}); err != nil {
			return postInstallTest, nil, err
		}
	}
	var postInstallDoctor *CommandResult
	if !options.SkipPostInstallCheck {
		command, lockErr := commandWithRuntimeLock(Command{
			Name: BinaryPath, Args: []string{"--doctor", "--skip-notify", "--lang", plan.values["NOTIFY_LANG"]}, Timeout: 2 * time.Minute,
		}, runtimeLock)
		if lockErr != nil {
			return postInstallTest, nil, failure("prepare post-install doctor", lockErr)
		}
		result := i.runner.Run(ctx, command)
		postInstallDoctor = &result
		if plan.profile.Inferred && (commandResultIncomplete(result) || result.Err != nil || result.Code != 0) {
			return postInstallTest, postInstallDoctor, failure("verify inferred derivative with doctor", commandResultError(result))
		}
	}
	if err := i.requiredCommandContext(ctx, "list project timer", Command{
		Name: "systemctl", Args: []string{"list-timers", "security-update-notify.timer", "--no-pager"}, Timeout: 30 * time.Second,
	}); err != nil {
		return postInstallTest, postInstallDoctor, err
	}
	return postInstallTest, postInstallDoctor, nil
}

// Compare against the installation seen after recovery, with both locks held.
// A configuration request cannot install a different build of the same version.
func (i *Installer) checkInstallIntent(options Options, plan installPlan, previous string) error {
	switch {
	case options.ConfigureOnly && options.UpgradeOnly:
		return invalid("cannot combine configuration and upgrade")
	case options.ConfigureOnly:
		if !plan.existingConfig || previous == "none" || previous == "unknown" {
			return invalid("configure requires an existing, readable installation")
		}
		current, exists, err := i.readTrustedRegularFile(BinaryPath, 256<<20)
		if err != nil {
			return failure("verify installed runtime", err)
		}
		if !exists || !bytes.Equal(current, options.Payload.Runtime) {
			return invalid("configure must use the installed runtime; upgrade separately")
		}
	case options.UpgradeOnly:
		order, err := version.Compare(options.RuntimeVersion, previous)
		if err != nil {
			return invalid("cannot verify the installed and candidate versions for upgrade")
		}
		if order < 0 {
			return invalid("refusing to downgrade an existing installation")
		}
	}
	return nil
}

func (i *Installer) notifyCommittedUpgrade(ctx context.Context, previous string, doctor *CommandResult, runtimeLock *HeldLock) {
	current := i.currentInstalledVersion(ctx, runtimeLock)
	if order, err := version.Compare(current, previous); err != nil || order <= 0 {
		return
	}
	check := "skipped"
	if doctor != nil {
		check = "passed"
		if doctor.Code != 0 || doctor.Err != nil || commandResultIncomplete(*doctor) {
			check = "failed"
		}
	}
	command, err := commandWithRuntimeLock(Command{
		Name:    BinaryPath,
		Args:    []string{"--notify-upgrade-event", "--upgrade-from", previous, "--upgrade-to", current, "--upgrade-check", check},
		Timeout: 2 * time.Minute,
	}, runtimeLock)
	if err == nil {
		_ = i.runner.Run(ctx, command)
	}
}

func (i *Installer) currentInstalledVersion(ctx context.Context, runtimeLock *HeldLock) string {
	pathInfo, err := i.fs.Lstat(BinaryPath)
	if err != nil || pathInfo.Mode()&fs.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() {
		return "none"
	}
	if err := i.validateInstalledBinaryParent(); err != nil {
		return "unknown"
	}
	file, err := i.fs.OpenFileNoFollow(BinaryPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "unknown"
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || filetrust.ValidateRegular(info, int(i.rootOwnerUID), 0o022, true) != nil ||
		info.Mode().Perm()&0o111 == 0 || info.Size() < 0 || info.Size() > 256<<20 {
		return "unknown"
	}
	command, err := commandWithRuntimeLock(Command{
		Name: "env", Args: []string{"/proc/self/fd/3", "--version"}, ExtraFiles: []*os.File{file}, Timeout: 15 * time.Second,
	}, runtimeLock)
	if err != nil {
		return "unknown"
	}
	result := i.runner.Run(ctx, command)
	if commandResultIncomplete(result) || result.Err != nil || result.Code != 0 {
		return "unknown"
	}
	fields := strings.Fields(string(result.Stdout))
	if len(fields) != 2 || fields[0] != "security-update-notify" || len(fields[1]) > 128 || len(result.Stderr) != 0 {
		return "unknown"
	}
	return fields[1]
}

func commandWithRuntimeLock(command Command, runtimeLock *HeldLock) (Command, error) {
	if runtimeLock == nil || runtimeLock.File == nil {
		return Command{}, errors.New("runtime lock descriptor is unavailable")
	}
	command.Args = append([]string(nil), command.Args...)
	command.ExtraFiles = append(append([]*os.File(nil), command.ExtraFiles...), runtimeLock.File)
	command.Env = cloneConfig(command.Env)
	command.Env["SECURITY_UPDATE_NOTIFY_LOCK_FD"] = fmt.Sprintf("%d", 2+len(command.ExtraFiles))
	return command, nil
}

func (i *Installer) validateInstalledBinaryParent() error {
	for _, directory := range []string{"/usr/local", "/usr/local/sbin"} {
		info, err := i.fs.Lstat(directory)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			if directory == "/usr/local/sbin" {
				return i.validateLocalSbinAlias(info)
			}
			return errors.New("privileged binary parent must be a real directory")
		}
		if !info.IsDir() {
			return errors.New("privileged binary parent must be a real directory")
		}
		if err := i.validateTrustedDirectory(directory, info); err != nil {
			return err
		}
	}
	return nil
}

func lockSeconds(wait time.Duration) string {
	seconds := int(wait.Round(time.Second) / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	if seconds > 3600 {
		seconds = 3600
	}
	return fmt.Sprintf("%d", seconds)
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
