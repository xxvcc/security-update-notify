package run

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xxvcc/security-update-notify/internal/backend"
	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/httpx"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/osrel"
	"github.com/xxvcc/security-update-notify/internal/sysexec"
	"github.com/xxvcc/security-update-notify/internal/systemd"
	"github.com/xxvcc/security-update-notify/internal/watchdog"
)

const (
	osReleasePath              = "/etc/os-release"
	osReleaseFallbackPath      = "/usr/lib/os-release"
	maxRebootPkgsBytes         = 1 << 20
	maxHostnameBytes           = 253
	maxKernelReleaseBytes      = 256
	restartProbeCommandTimeout = 30 * time.Second
	identityCommandTimeout     = 5 * time.Second
	ubuntu2004ESMSupportEnd    = "2030-04-30"
)

// Flags 是影响采集/决策的运行时标志。
type Flags struct {
	TestReboot    bool   // --test-reboot：用固定夹具，不读真实重启状态
	TestOK        bool   // --test-ok：无关注时也发 OK
	NoDedupe      bool   // --no-dedupe
	Lang          string // --lang（UI_LANG），空表示未指定
	Version       string // 编译期注入的 SUN 版本，仅用于通知展示
	NoStateWrites bool   // dry-run/diagnostic paths must not create patch-age state
}

// SystemdQuery is the narrow systemd query surface used by runtime collection.
// Production callers leave it unset and use the trusted-path implementation;
// tests can inject deterministic results without making PATH part of the trust boundary.
type SystemdQuery interface {
	Available() bool
	IsEnabled(unit string) bool
	ShowValue(unit, prop string) (string, bool)
}

type trustedSystemdQuery struct{}

func (trustedSystemdQuery) Available() bool {
	return fileExists("/run/systemd/system") && systemd.Available()
}
func (trustedSystemdQuery) IsEnabled(unit string) bool { return systemd.IsEnabled(unit) }
func (trustedSystemdQuery) ShowValue(unit, prop string) (string, bool) {
	return systemd.ShowValue(unit, prop)
}

func systemdQueryOrDefault(query SystemdQuery) SystemdQuery {
	if query != nil {
		return query
	}
	return trustedSystemdQuery{}
}

// --test-reboot 的固定摘要（与 check_apt/check_dnf 的测试分支一致）。
const (
	aptTestRebootSummary = "NEEDRESTART-VER: test\nNEEDRESTART-KCUR: test-current\nNEEDRESTART-KEXP: test-expected\nNEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: ssh.service"
	dnfTestRebootSummary = "needs-restarting -r:\nReboot is required to ensure that your system benefits from these updates.\n\nneeds-restarting -s:\ntest-service.service"
)

// Collect 从系统与配置采集 run 路径的全部输入。纯逻辑在 Assemble；此处集中所有 IO/exec。
func Collect(cfg *config.Config, f Flags) Input {
	o := osrel.ReadFirst(osReleasePath, osReleaseFallbackPath)

	be := cfg.Get("BACKEND")
	if be == "" || be == "auto" {
		be = osrel.AutoBackend(o)
	}
	notifyLang := i18n.NormalizeNotify(orDefault(cfg.Get("NOTIFY_LANG"), "zh"))

	// Resolve an external IP only after at least one channel is ready to send.
	includeIP := truthyLooseDefault(cfg.Get("INCLUDE_PUBLIC_IP"), true)
	publicIP := ""
	if includeIP {
		publicIP = cfg.Get("PUBLIC_IP")
	}

	in := Input{
		Host:            hostLabel(cfg),
		Backend:         be,
		NotifyLang:      notifyLang,
		IncludePublicIP: includeIP && publicIP != "",
		Compact:         cfg.Get("DEDUP_MODE") == "tiered",
		PublicIP:        publicIP,
		OS:              orDefault(o.PrettyName, "unknown"),
		Kernel:          kernelRelease(),
		Now:             time.Now().Format("2006-01-02 15:04:05 MST"),
		Version:         f.Version,
		SendOK:          f.TestOK || cfg.Get("NOTIFY_OK") == "1",
		NoDedupe:        f.NoDedupe,
		Test:            f.TestOK || f.TestReboot,
		HealthEnabled:   truthyLooseDefault(cfg.Get("CHECK_UPDATE_HEALTH"), true),
		EOLEnabled:      truthyLooseDefault(cfg.Get("CHECK_EOL"), true),
	}

	if f.TestReboot {
		in.Restart = testRebootState(be)
	} else if be == "apt" {
		in.Restart = collectAPT()
	} else if be == "dnf" {
		in.Restart = collectDNF()
	}

	persistPatchState := !f.NoStateWrites && !f.TestReboot && !f.TestOK
	skipSelfUpdate := f.NoStateWrites || f.TestReboot || f.TestOK
	in.Health, in.Pending, in.Patch, in.EOL = collectWatchdog(cfg, be, o, in.Restart, f.Version, persistPatchState, false, skipSelfUpdate)
	in.RecoveryKnown = in.Restart.ProbeIssue == "" && in.Pending.Known && !in.Patch.StateError && !in.Patch.SelfUpdateCheckErr &&
		(!in.EOLEnabled || in.EOL.Known)
	if !f.TestReboot && be == "dnf" && len(in.Pending.Packages) > 0 {
		pkgs := in.Pending.Packages
		if len(pkgs) > 40 {
			pkgs = pkgs[:40]
		}
		in.Restart.RebootPkgs = strings.Join(pkgs, "\n")
	}
	return in
}

// collectWatchdog 采集看门狗三项（健康/待装/EOL），受各自的配置开关门控。Collect 与 Doctor 共用。
func collectWatchdog(cfg *config.Config, be string, o osrel.OSRelease, restart backend.RestartState, currentVersion string, persistPatchState, forceSelfUpdate, skipSelfUpdate bool) (watchdog.Health, watchdog.Pending, watchdog.Patch, watchdog.EOL) {
	return collectWatchdogWithSystemd(cfg, be, o, restart, currentVersion, persistPatchState, forceSelfUpdate, skipSelfUpdate, nil)
}

func collectWatchdogWithSystemd(cfg *config.Config, be string, o osrel.OSRelease, restart backend.RestartState, currentVersion string, persistPatchState, forceSelfUpdate, skipSelfUpdate bool, systemdQuery SystemdQuery) (watchdog.Health, watchdog.Pending, watchdog.Patch, watchdog.EOL) {
	var h watchdog.Health
	query := systemdQueryOrDefault(systemdQuery)
	if truthyLooseDefault(cfg.Get("CHECK_UPDATE_HEALTH"), true) {
		h = collectHealthWithSystemd(be, staleDays(cfg), query)
	}
	patch, p := collectPatchWatchdog(cfg, be, restart, currentVersion, patchCollectOptions{
		DNFInstallTimer: h.InstallTimer, PersistState: persistPatchState, ForceSelfUpdate: forceSelfUpdate, SkipSelfUpdate: skipSelfUpdate,
	})
	var e watchdog.EOL
	if truthyLooseDefault(cfg.Get("CHECK_EOL"), true) {
		if supportEnd := effectiveSupportEnd(o); supportEnd != "" {
			e = watchdog.CheckEOLDate(supportEnd, time.Now().Unix())
		}
	}
	return h, p, patch, e
}

func effectiveSupportEnd(o osrel.OSRelease) string {
	if o.ID == "ubuntu" && o.VersionID == "20.04" {
		if ubuntuESMInfraEnabled(identityCommandTimeout) {
			return ubuntu2004ESMSupportEnd
		}
		// Ubuntu 20.04 is past standard maintenance. Do not let generic
		// os-release metadata extend it without local entitlement evidence.
		return watchdog.EolDateFor(o.ID, o.VersionID, o.PrettyName)
	}
	if supportEnd := osrel.SupportEndDate(o); supportEnd != "" {
		return supportEnd
	}
	return watchdog.EolDateFor(o.ID, o.VersionID, o.PrettyName)
}

func ubuntuESMInfraEnabled(timeout time.Duration) bool {
	command := ""
	for _, candidate := range []string{"pro", "ua"} {
		if sysexec.Look(candidate) {
			command = candidate
			break
		}
	}
	if command == "" {
		return false
	}
	result := sysexec.RunTimeout(timeout, command, "api", "u.pro.status.enabled_services.v1")
	return result.Err == nil && result.Code == 0 && !result.StdoutTruncated && !result.StderrTruncated &&
		strings.TrimSpace(result.Stderr) == "" && parseUbuntuESMInfraStatus(result.Stdout)
}

func parseUbuntuESMInfraStatus(output string) bool {
	var response struct {
		SchemaVersion string             `json:"_schema_version"`
		Result        string             `json:"result"`
		Errors        *[]json.RawMessage `json:"errors"`
		Data          struct {
			Type       string `json:"type"`
			Attributes struct {
				EnabledServices *[]struct {
					Name string `json:"name"`
				} `json:"enabled_services"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(output), &response); err != nil ||
		response.SchemaVersion != "v1" || response.Result != "success" ||
		response.Data.Type != "EnabledServices" || response.Errors == nil || len(*response.Errors) != 0 ||
		response.Data.Attributes.EnabledServices == nil {
		return false
	}
	for _, service := range *response.Data.Attributes.EnabledServices {
		if service.Name == "esm-infra" {
			return true
		}
	}
	return false
}

// resolvePublicIP 复刻 INCLUDE_PUBLIC_IP + PUBLIC_IP + 运行时自动获取 的解析。
func resolvePublicIP(cfg *config.Config) (include bool, ip string) {
	if !truthyLooseDefault(cfg.Get("INCLUDE_PUBLIC_IP"), true) {
		return false, ""
	}
	if v := cfg.Get("PUBLIC_IP"); v != "" {
		return true, v
	}
	return true, fetchPublicIP()
}

func testRebootState(be string) backend.RestartState {
	if be == "dnf" {
		return backend.RestartState{RebootRequired: true, RebootPkgs: "kernel\nTEST-MODE-no-real-reboot", RestartAttention: true, RestartSummary: dnfTestRebootSummary}
	}
	return backend.RestartState{RebootRequired: true, RebootPkgs: "linux-image-amd64\nTEST-MODE-no-real-reboot", RestartAttention: true, RestartSummary: aptTestRebootSummary}
}

func collectAPT() backend.RestartState {
	return collectAPTWithTimeout(restartProbeCommandTimeout)
}

func collectAPTWithTimeout(timeout time.Duration) backend.RestartState {
	pkgs := readFilePrefix("/var/run/reboot-required.pkgs", maxRebootPkgsBytes)
	hasNR := sysexec.Look("needrestart")
	nrb := ""
	probeIssue := ""
	if hasNR {
		result := sysexec.RunTimeout(timeout, "needrestart", "-b")
		nrb = result.Stdout
		if result.Err != nil || result.Code != 0 || result.StdoutTruncated || result.StderrTruncated ||
			strings.TrimSpace(result.Stderr) != "" || !validNeedrestartBatch(result.Stdout) {
			probeIssue = "apt-restart-probe-failed"
			nrb = ""
		}
	} else {
		probeIssue = "apt-restart-probe-failed"
	}
	state := backend.ParseAPT(backend.APTInput{
		RebootRequiredExists: fileExists("/var/run/reboot-required"),
		RebootRequiredPkgs:   pkgs,
		HasNeedrestart:       hasNR,
		NeedrestartB:         nrb,
	})
	state.ProbeIssue = probeIssue
	return state
}

func validNeedrestartBatch(output string) bool {
	seenVersion := false
	seenKernelCurrent := false
	seenKernelExpected := false
	seenKernelStatus := false
	for _, line := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
		key, value, ok := strings.Cut(line, ": ")
		if !ok || !strings.HasPrefix(key, "NEEDRESTART-") || value == "" ||
			strings.ContainsAny(value, "\r\x00") {
			return false
		}
		switch key {
		case "NEEDRESTART-VER":
			if seenVersion || len(value) > 128 || len(strings.Fields(value)) != 1 {
				return false
			}
			seenVersion = true
		case "NEEDRESTART-KCUR":
			if seenKernelCurrent {
				return false
			}
			seenKernelCurrent = true
		case "NEEDRESTART-KEXP":
			if seenKernelExpected {
				return false
			}
			seenKernelExpected = true
		case "NEEDRESTART-KSTA":
			if seenKernelStatus || value != "0" && value != "1" && value != "2" && value != "3" {
				return false
			}
			seenKernelStatus = true
		}
	}
	kernelFieldsPresent := seenKernelCurrent || seenKernelExpected || seenKernelStatus
	return seenVersion && (!kernelFieldsPresent || seenKernelCurrent && seenKernelStatus)
}

func readFilePrefix(path string, limit int64) string {
	b, _, err := readRegularFileBounded(path, limit, false)
	if err != nil {
		return ""
	}
	return b
}

func readFilePrefixChecked(path string, limit int64) (string, os.FileInfo, error) {
	return readRegularFileBounded(path, limit, true)
}

func readRegularFileBounded(path string, limit int64, rejectTruncation bool) (string, os.FileInfo, error) {
	if limit < 0 {
		return "", nil, fmt.Errorf("invalid file size limit")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		if err == nil {
			err = fmt.Errorf("not a regular file: %s", path)
		}
		return "", nil, err
	}
	if rejectTruncation && info.Size() > limit {
		return "", nil, fmt.Errorf("file exceeds %d bytes: %s", limit, path)
	}
	readLimit := limit
	if rejectTruncation && limit < math.MaxInt64 {
		readLimit++
	}
	b, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return "", nil, err
	}
	if rejectTruncation && int64(len(b)) > limit {
		return "", nil, fmt.Errorf("file exceeds %d bytes: %s", limit, path)
	}
	return string(b), info, nil
}

func collectDNF() backend.RestartState {
	return collectDNFWithTimeout(restartProbeCommandTimeout)
}

func collectDNFWithTimeout(timeout time.Duration) backend.RestartState {
	runtime := detectDNFRuntime(timeout)
	if !runtime.GenerationKnown {
		return backend.RestartState{
			RestartSummary: "无法识别 DNF 代际；已跳过 needs-restarting 检查 / DNF generation probe failed; skipped needs-restarting checks",
			ProbeIssue:     "dnf-restart-probe-failed",
		}
	}
	if runtime.isDNF5() {
		return collectDNF5WithRuntime(timeout, runtime)
	}
	hasNR := sysexec.Look("needs-restarting")
	var nrR, nrS string
	var rcR int
	hasS := false
	probeIssue := ""
	rebootValid := false
	if hasNR {
		r := sysexec.RunTimeout(timeout, "needs-restarting", "-r")
		nrR = r.Stdout
		rcR = r.Code
		_, rebootValid = backend.DNFRebootDecision(nrR, rcR)
		rebootValid = rebootValid && r.Err == nil && !r.StdoutTruncated && !r.StderrTruncated && strings.TrimSpace(r.Stderr) == ""
		if !rebootValid {
			probeIssue = "dnf-restart-probe-failed"
		}
		help := sysexec.RunTimeout(timeout, "needs-restarting", "--help")
		if help.Err != nil || help.Code != 0 || help.StdoutTruncated || help.StderrTruncated {
			probeIssue = "dnf-restart-probe-failed"
		} else {
			hasS = strings.Contains(help.Stdout+help.Stderr, "-s")
		}
		if hasS {
			services := sysexec.RunTimeout(timeout, "needs-restarting", "-s")
			var valid bool
			nrS, valid = backend.NormalizeDNFServiceList(services.Stdout)
			if services.Err != nil || services.Code != 0 || services.StdoutTruncated || services.StderrTruncated || strings.TrimSpace(services.Stderr) != "" || !valid {
				probeIssue = "dnf-restart-probe-failed"
				nrS = ""
			}
		}
	} else {
		probeIssue = "dnf-restart-probe-failed"
	}
	state := backend.ParseDNF(backend.DNFInput{
		Generation:         runtime.Generation,
		HasNeedsRestarting: hasNR,
		NeedsRestartingR:   nrR,
		NeedsRestartingRC:  rcR,
		HasS:               hasS,
		NeedsRestartingS:   nrS,
		UpdateInfo:         "",
	})
	if !rebootValid {
		state.RebootRequired = false
	}
	state.ProbeIssue = probeIssue
	return state
}

func collectDNF5WithRuntime(timeout time.Duration, runtime dnfRuntime) backend.RestartState {
	help := sysexec.RunTimeout(timeout, runtime.Command, "needs-restarting", "--help")
	hasNR := help.Err == nil && help.Code == 0 && !help.StdoutTruncated && !help.StderrTruncated
	var nrR, nrS string
	var rcR int
	hasS := false
	probeIssue := ""
	rebootValid := false
	if hasNR {
		r := sysexec.RunTimeout(timeout, runtime.Command, "-q", "needs-restarting")
		nrR = r.Stdout
		rcR = r.Code
		_, rebootValid = backend.DNFRebootDecision(nrR, rcR)
		rebootValid = rebootValid && r.Err == nil && !r.StdoutTruncated && !r.StderrTruncated && strings.TrimSpace(r.Stderr) == ""
		if !rebootValid {
			probeIssue = "dnf-restart-probe-failed"
		}
		hasS = strings.Contains(help.Stdout+help.Stderr, "-s") || strings.Contains(help.Stdout+help.Stderr, "--services")
		if hasS {
			services := sysexec.RunTimeout(timeout, runtime.Command, "-q", "needs-restarting", "-s")
			var valid bool
			nrS, valid = backend.NormalizeDNFServiceList(services.Stdout)
			wantCode := 0
			if nrS != "" {
				wantCode = 1
			}
			if services.Err != nil || services.Code != wantCode || services.StdoutTruncated || services.StderrTruncated || strings.TrimSpace(services.Stderr) != "" || !valid {
				probeIssue = "dnf-restart-probe-failed"
				nrS = ""
			}
		} else {
			probeIssue = "dnf-restart-probe-failed"
		}
	} else {
		probeIssue = "dnf-restart-probe-failed"
	}
	state := backend.ParseDNF(backend.DNFInput{
		Generation:         runtime.Generation,
		HasNeedsRestarting: hasNR,
		NeedsRestartingR:   nrR,
		NeedsRestartingRC:  rcR,
		HasS:               hasS,
		NeedsRestartingS:   nrS,
	})
	if !rebootValid {
		state.RebootRequired = false
	}
	state.ProbeIssue = probeIssue
	return state
}

func collectHealth(be string, stale int) watchdog.Health {
	return collectHealthWithSystemd(be, stale, nil)
}

func collectHealthWithSystemd(be string, stale int, systemdQuery SystemdQuery) watchdog.Health {
	query := systemdQueryOrDefault(systemdQuery)
	if !query.Available() {
		return watchdog.CheckHealth(watchdog.HealthInput{
			Backend: be, TimerEnabled: true, SystemdQueryFailed: true, Disks: collectDisks(),
		})
	}
	var timer, svc string
	timerEnabled := false
	var dnfUnit dnfAutomaticUnit
	var installTimer, usesApplyUpdates bool
	switch be {
	case "apt":
		timer, svc = "apt-daily-upgrade.timer", "apt-daily-upgrade.service"
		timerEnabled = query.IsEnabled(timer)
	case "dnf":
		runtime := detectDNFRuntime(restartProbeCommandTimeout)
		if !runtime.GenerationKnown {
			return watchdog.Health{}
		}
		dnfUnit = selectDNFAutomaticUnit(runtime.Generation, query.IsEnabled)
		timer, svc, timerEnabled = dnfUnit.Timer, dnfUnit.Service, dnfUnit.Enabled
		installTimer = timer == "dnf-automatic-install.timer"
		usesApplyUpdates = runtime.isDNF5()
		if !usesApplyUpdates && !installTimer {
			// DNF4 can run both variants concurrently. Unknown state cannot
			// establish that apply_updates=no stops automatic installation.
			if state, ok := query.ShowValue("dnf-automatic-install.timer", "ActiveState"); ok {
				installTimer = state == "active"
				usesApplyUpdates = state == "inactive" || state == "failed"
			}
		}
	default:
		return watchdog.Health{}
	}
	lastTs, lastTsOK := query.ShowValue(svc, "ExecMainExitTimestamp")
	timerTrig, timerTrigOK := query.ShowValue(timer, "LastTriggerUSec")
	svcResult, svcResultOK := query.ShowValue(svc, "Result")
	timerActiveState, timerActiveOK := query.ShowValue(timer, "ActiveState")
	timerActiveState = strings.TrimSpace(timerActiveState)
	timerActiveKnown := timerActiveOK && (timerActiveState == "active" || timerActiveState == "inactive" || timerActiveState == "failed")
	timerActive := timerActiveKnown && timerActiveState == "active"
	queryFailed := !lastTsOK || !timerTrigOK || !svcResultOK || !timerActiveKnown
	health := watchdog.CheckHealth(watchdog.HealthInput{
		Backend:            be,
		TimerEnabled:       timerEnabled,
		TimerActiveKnown:   timerActiveKnown,
		TimerActive:        timerActive,
		SystemdQueryFailed: queryFailed,
		SvcResult:          svcResult,
		HaveSvcExit:        lastTs != "",
		SvcExitEpoch:       parseSystemdTime(lastTs),
		HaveTimerTrigger:   timerTrig != "" && timerTrig != "n/a",
		TimerTriggerEpoch:  parseSystemdTime(timerTrig),
		Now:                time.Now().Unix(),
		StaleDays:          stale,
		Disks:              collectDisks(),
	})
	if be == "dnf" {
		health.InstallTimer = installTimer
		health.DNFUsesApplyUpdates = usesApplyUpdates && timerEnabled && timerActive && !queryFailed
		// A stopped generic DNF4 timer is still a finding. Escalating it to
		// a complete stoppage also requires ruling out the install timer.
		health.Stopped = health.Stopped && (timer == "dnf-automatic-install.timer" || usesApplyUpdates)
		for i, d := range health.Details {
			health.Details[i].ZH = rewriteDNFHealthUnitNames(d.ZH, dnfUnit)
			health.Details[i].EN = rewriteDNFHealthUnitNames(d.EN, dnfUnit)
		}
		health.TxtZH = rewriteDNFHealthUnitNames(health.TxtZH, dnfUnit)
		health.TxtEN = rewriteDNFHealthUnitNames(health.TxtEN, dnfUnit)
	}
	return health
}

func collectDisks() []watchdog.DiskAvail {
	var out []watchdog.DiskAvail
	for _, mp := range []string{"/", "/boot"} {
		fi, err := os.Stat(mp)
		if err != nil || !fi.IsDir() {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(mp, &st); err != nil {
			continue
		}
		// 用 f_frsize（碎片/基本块大小）而非 f_bsize：GNU df -P -k（Bash 运行时的取值来源）以
		// f_bavail * f_frsize 计算可用量，二者在少数 fs（NFS/overlay 等）上不等；用 frsize 保证与
		// df 一致，从而 Go 与 Bash 的 HEALTH_SIG（去重 hash 字段）不漂移。frsize 为 0 时回退 bsize。
		// 类型随架构而异（386/s390x），一律显式转 int64。
		bs := int64(st.Frsize)
		if bs == 0 {
			bs = int64(st.Bsize)
		}
		availKB := diskAvailableKB(st.Bavail, bs)
		out = append(out, watchdog.DiskAvail{Mount: mp, AvailKB: availKB})
	}
	return out
}

func diskAvailableKB(blocks uint64, blockSize int64) int64 {
	if blockSize <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(blocks, uint64(blockSize))
	// Divide the 128-bit byte count by 1024 without first overflowing uint64.
	if hi >= 1<<10 {
		return math.MaxInt64
	}
	kb := hi<<54 | lo>>10
	if kb > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(kb)
}

// parseSystemdTime 复刻 `date -d "$ts" +%s`：保留一个极小的 date exec 以精确匹配 systemd 人类时间戳
// 到 epoch 的换算（该值进入 HEALTH_SIG，属去重 hash，故要求字节级一致）。空/解析失败返回 0。
func parseSystemdTime(ts string) int64 {
	return parseSystemdTimeWithTimeout(ts, identityCommandTimeout)
}

func parseSystemdTimeWithTimeout(ts string, timeout time.Duration) int64 {
	if ts == "" {
		return 0
	}
	r := sysexec.RunTimeout(timeout, "date", "-d", ts, "+%s")
	if r.Code != 0 || commandOutputIncomplete(r) || strings.TrimSpace(r.Stderr) != "" {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(r.Stdout), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func hostLabel(cfg *config.Config) string {
	return hostLabelWithTimeout(cfg, identityCommandTimeout)
}

func hostLabelWithTimeout(cfg *config.Config, timeout time.Duration) string {
	if v := cfg.Get("HOST_LABEL"); v != "" {
		return v
	}
	if r := sysexec.RunTimeout(timeout, "hostname", "-f"); r.Code == 0 && !commandOutputIncomplete(r) && strings.TrimSpace(r.Stderr) == "" {
		if h := strings.TrimSpace(r.Stdout); h != "" && len(h) <= maxHostnameBytes {
			return h
		}
	}
	if r := sysexec.RunTimeout(timeout, "hostname"); r.Code == 0 && !commandOutputIncomplete(r) && strings.TrimSpace(r.Stderr) == "" {
		if h := strings.TrimSpace(r.Stdout); h != "" && len(h) <= maxHostnameBytes {
			return h
		}
	}
	return "unknown"
}

func kernelRelease() string {
	return kernelReleaseWithTimeout(identityCommandTimeout)
}

func kernelReleaseWithTimeout(timeout time.Duration) string {
	if r := sysexec.RunTimeout(timeout, "uname", "-r"); r.Code == 0 && !commandOutputIncomplete(r) && strings.TrimSpace(r.Stderr) == "" {
		if k := strings.TrimSpace(r.Stdout); k != "" && len(k) <= maxKernelReleaseBytes {
			return k
		}
	}
	return "unknown"
}

// fetchPublicIP 复刻 get_public_ip：依次尝试 ipify / ifconfig.me，校验是合法 IP，失败返回 unknown。
func fetchPublicIP() string {
	return fetchPublicIPFrom(httpx.New(5*time.Second), []string{"https://api.ipify.org", "https://ifconfig.me/ip"})
}

func fetchPublicIPFrom(client *http.Client, urls []string) string {
	for _, url := range urls {
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		// 读到 EOF（上限 128 字节），而非单次 Read：分片响应下单次 Read 可能只拿到半个 IP。
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 129))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 || len(b) > 128 {
			continue
		}
		ip := strings.Fields(strings.TrimSpace(string(b)))
		if len(ip) != 1 {
			continue
		}
		if net.ParseIP(ip[0]) != nil {
			return ip[0]
		}
	}
	return "unknown"
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func truthyLooseDefault(v string, dflt bool) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	case "":
		return dflt
	default:
		return dflt // 无效值回退默认（运行时对这些键无效即按默认）
	}
}

func staleDays(cfg *config.Config) int {
	v := cfg.Get("STALE_UPDATE_DAYS")
	if v == "" {
		return 7
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 7
	}
	return n
}
