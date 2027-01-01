// Package watchdog 复刻安全更新看门狗的纯逻辑：自动更新机制健康（check_update_health）、待安装安全
// 更新统计（collect_security_updates）、发行版 EOL（check_eol / eol_date_for）。产出进入去重 hash 的
// HEALTH_SIG / EOL_SIG（成帧敏感：HEALTH_SIG 尾逗号）与进入正文的双语文案。系统采集（systemctl/df/
// date）在 run 层完成，此处只对已采集值做纯函数处理，便于表驱动测试。
//
// Package watchdog reproduces the security-update watchdog's pure logic: auto-update health, pending
// security-update counts, and distro EOL. It produces HEALTH_SIG / EOL_SIG (hashed; HEALTH_SIG has a
// trailing comma) and the bilingual body text. System collection (systemctl/df/date) happens in the run
// layer; here we operate on already-collected values so the logic is table-testable.
package watchdog

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Health 是 check_update_health 的结果。
type Health struct {
	SystemdKnown        bool
	Details             []Issue
	Stopped             bool
	FailureUnix         int64
	InstallTimer        bool // dedicated DNF4 install unit overrides apply_updates
	DNFUsesApplyUpdates bool // active, configuration-controlled timer was confirmed
	Attention           bool
	Sig                 string // sort -u 的 reason 逗号连接，带尾逗号；无则空
	TxtZH               string
	TxtEN               string
}

// DiskAvail 是一个挂载点的可用空间（KB）。仅传入实际存在的挂载点，顺序 / 然后 /boot。
type DiskAvail struct {
	Mount   string
	AvailKB int64
}

// HealthInput 是 check_update_health 的已采集输入。
type HealthInput struct {
	Backend            string // apt|dnf；其它直接返回空 Health
	TimerEnabled       bool   // systemctl is-enabled <timer> 成功
	TimerActiveKnown   bool   // ActiveState 查询成功且非空
	TimerActive        bool   // ActiveState == active
	SystemdQueryFailed bool   // one or more required systemctl show queries failed
	SvcResult          string // systemctl show <svc> -p Result --value（可空）
	HaveSvcExit        bool   // ExecMainExitTimestamp 是否非空
	SvcExitEpoch       int64  // 解析后的 epoch（解析失败为 0）
	HaveTimerTrigger   bool   // LastTriggerUSec 是否非空且非 n/a
	TimerTriggerEpoch  int64
	Now                int64
	StaleDays          int
	Disks              []DiskAvail
}

// CheckHealth 检查定时器启用/激活、上次失败、超期未成功与磁盘空间。
// reason 排序并保留尾逗号，作为稳定的 HEALTH_SIG 去重输入。
func CheckHealth(in HealthInput) Health {
	var h Health
	var timer, svc string
	switch in.Backend {
	case "apt":
		timer, svc = "apt-daily-upgrade.timer", "apt-daily-upgrade.service"
	case "dnf":
		timer, svc = "dnf-automatic.timer", "dnf-automatic.service"
	default:
		return h
	}
	var reasons []string
	var zh, en strings.Builder
	add := func(code, z, e string) {
		h.Attention = true
		h.Details = append(h.Details, Issue{code, z, e})
		reasons = append(reasons, code)
		zh.WriteString("• " + z + "\n")
		en.WriteString("• " + e + "\n")
	}

	queryFailed := in.SystemdQueryFailed || in.TimerEnabled && !in.TimerActiveKnown
	h.SystemdKnown = !queryFailed && in.TimerActiveKnown
	h.Stopped = h.SystemdKnown && !in.TimerActive
	if queryFailed {
		add("query", "无法可靠查询 systemd 自动安全更新状态", "Could not reliably query systemd automatic-update state")
	}
	if !in.TimerEnabled {
		add("disabled", fmt.Sprintf("自动安全更新定时器未启用（%s）", timer), fmt.Sprintf("Automatic security-update timer is not enabled (%s)", timer))
	} else if in.TimerActiveKnown && !in.TimerActive {
		add("inactive", fmt.Sprintf("自动安全更新定时器已启用但未激活（%s）", timer), fmt.Sprintf("Automatic security-update timer is enabled but not active (%s)", timer))
	}
	if in.SvcResult != "" && in.SvcResult != "success" {
		if !queryFailed && in.HaveSvcExit && in.SvcExitEpoch > 0 && in.SvcExitEpoch <= in.Now {
			h.FailureUnix = in.SvcExitEpoch
		}
		add("failed", fmt.Sprintf("上次自动更新运行失败（%s：%s）", svc, in.SvcResult), fmt.Sprintf("The last automatic-update run failed (%s: %s)", svc, in.SvcResult))
	}
	staleDays := in.StaleDays
	if staleDays < 0 {
		staleDays = 7
	}
	if staleDays > 0 {
		if in.HaveSvcExit {
			if in.SvcExitEpoch <= 0 || (in.Now > 0 && in.SvcExitEpoch > in.Now) {
				add("timestamp", fmt.Sprintf("无法解析自动安全更新服务的上次运行时间（%s）", svc), fmt.Sprintf("Could not validate the last automatic-update run time (%s)", svc))
			} else if olderThanDays(in.Now, in.SvcExitEpoch, staleDays) {
				days := (in.Now - in.SvcExitEpoch) / 86400
				add("stale", fmt.Sprintf("已 %d 天没有成功的自动安全更新（阈值 %d 天）", days, staleDays), fmt.Sprintf("No successful automatic security update for %d days (threshold %d)", days, staleDays))
			}
		} else if in.HaveTimerTrigger {
			if in.TimerTriggerEpoch <= 0 || (in.Now > 0 && in.TimerTriggerEpoch > in.Now) {
				add("timestamp", fmt.Sprintf("无法解析自动安全更新定时器的上次触发时间（%s）", timer), fmt.Sprintf("Could not validate the last automatic-update timer trigger (%s)", timer))
			} else if olderThanDays(in.Now, in.TimerTriggerEpoch, staleDays) {
				days := (in.Now - in.TimerTriggerEpoch) / 86400
				add("never-success", fmt.Sprintf("自动安全更新定时器已触发过，但没有成功运行记录（最近触发约 %d 天前）", days), fmt.Sprintf("The automatic-update timer has triggered, but no successful run was recorded (last trigger ~%d days ago)", days))
			}
		}
	}
	for _, d := range in.Disks {
		if d.AvailKB < 204800 {
			add("disk", fmt.Sprintf("%s 剩余空间不足（%d MB），可能导致更新失败", d.Mount, d.AvailKB/1024), fmt.Sprintf("Low free space on %s (%d MB); updates may fail", d.Mount, d.AvailKB/1024))
		}
	}
	h.TxtZH = strings.TrimRight(zh.String(), "\n")
	h.TxtEN = strings.TrimRight(en.String(), "\n")
	if len(reasons) > 0 {
		h.Sig = sortUniqCSV(reasons)
	}
	return h
}

func olderThanDays(now, then int64, days int) bool {
	if days < 0 || then <= 0 || now <= then {
		return false
	}
	const secondsPerDay int64 = 86400
	if int64(days) > int64(^uint64(0)>>1)/secondsPerDay {
		return false
	}
	return now-then > int64(days)*secondsPerDay
}

// sortUniqCSV 复刻 `printf '%s\n' reasons | sort -u | tr '\n' ','`：字节序去重排序后逗号连接，带尾逗号。
func sortUniqCSV(xs []string) string {
	cp := append([]string(nil), xs...)
	sort.Strings(cp)
	var out []string
	var prev string
	for i, x := range cp {
		if i == 0 || x != prev {
			out = append(out, x)
		}
		prev = x
	}
	return strings.Join(out, ",") + ","
}

// Pending 是 collect_security_updates 的结果（信息项，不单独触发发送）。
type Pending struct {
	Known    bool // the runtime completed the entire package query, including parsing
	Count    int
	Crit     int // critical + important security advisories
	Packages []string
	TxtZH    string
	TxtEN    string
}

// archTail 复刻 `$NF ~ /\.(x86_64|noarch|aarch64|i686|ppc64le|s390x)$/`。
var archTails = []string{".x86_64", ".noarch", ".aarch64", ".i686", ".ppc64le", ".s390x"}

func hasArchTail(s string) bool {
	for _, a := range archTails {
		if strings.HasSuffix(s, a) {
			return true
		}
	}
	return false
}

// CollectPending 解析包管理器已经筛选或模拟出的更新：
//   - dnf：按归一化后的包名.架构计数，仅从倒数第二列读取 Critical/Important；
//   - apt：只采信 `Inst` 候选版本来源中明确的 Debian/Ubuntu security 或 ESM pocket。
func CollectPending(backend, out string) Pending {
	if backend == "apt" {
		pending, _ := CollectAPTPending(out)
		return pending
	}
	var p Pending
	var packages []string
	switch backend {
	case "dnf":
		for _, ln := range strings.Split(out, "\n") {
			f := strings.Fields(ln)
			if len(f) == 0 {
				continue
			}
			last := f[len(f)-1]
			if hasArchTail(last) {
				p.Count++
				packages = append(packages, last)
				if len(f) >= 2 && (strings.EqualFold(f[len(f)-2], "Critical/Sec.") || strings.EqualFold(f[len(f)-2], "Important/Sec.")) {
					p.Crit++
				}
			}
		}
	default:
		return p
	}
	return finishPending(p, packages)
}

// CollectAPTPending also reports whether every apt `Inst` record was
// structurally parseable. A successful command with an unparseable record is
// not proof that security updates are absent.
func CollectAPTPending(out string) (Pending, bool) {
	var p Pending
	var packages []string
	complete := true
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		name, sources, ok := parseAPTInstall(line)
		if !ok {
			complete = false
			continue
		}
		if aptSecuritySource(sources) {
			p.Count++
			packages = append(packages, name)
		}
	}
	return finishPending(p, packages), complete
}

func parseAPTInstall(line string) (string, []string, bool) {
	rest := strings.TrimPrefix(line, "Inst ")
	nameEnd := strings.IndexByte(rest, ' ')
	if nameEnd <= 0 {
		return "", nil, false
	}
	name := rest[:nameEnd]
	open := strings.Index(rest[nameEnd:], "(")
	if open < 0 {
		return "", nil, false
	}
	open += nameEnd
	close := strings.LastIndex(rest[open+1:], ")")
	if close < 0 {
		return "", nil, false
	}
	close += open + 1
	fields := strings.Fields(rest[open+1 : close])
	if len(fields) < 2 { // candidate version followed by one or more source fields
		return "", nil, false
	}
	sources := fields[1:]
	hasDescriptor := false
	for _, source := range sources {
		if !strings.HasPrefix(source, "[") {
			hasDescriptor = true
			break
		}
	}
	if !hasDescriptor {
		return "", nil, false
	}
	return name, sources, true
}

func aptSecuritySource(fields []string) bool {
	for _, field := range fields {
		descriptor := strings.Trim(strings.ToLower(field), ",")
		if descriptor == "" || strings.HasPrefix(descriptor, "[") {
			continue
		}
		origin, release, hasRelease := strings.Cut(descriptor, ":")
		compactOrigin := strings.NewReplacer("-", "", "_", "").Replace(origin)
		allowedOrigin := compactOrigin == "debian" || compactOrigin == "debiansecurity" ||
			compactOrigin == "ubuntu" || compactOrigin == "ubuntuesmapps" || compactOrigin == "ubuntuesminfra"
		if !allowedOrigin {
			continue
		}
		// Debian-Security is itself a security-only label in older apt output.
		if !hasRelease {
			if compactOrigin == "debiansecurity" {
				return true
			}
			continue
		}
		pocket := release
		if slash := strings.LastIndexByte(pocket, '/'); slash >= 0 {
			pocket = pocket[slash+1:]
		}
		if pocket == "security" || strings.HasSuffix(pocket, "-security") {
			return true
		}
	}
	return false
}

func finishPending(p Pending, packages []string) Pending {
	p.Packages = sortUniqStrings(packages)
	if p.Count > 0 {
		if p.Crit > 0 {
			p.TxtZH = fmt.Sprintf("待安装安全更新：%d 个（其中高危/重要 %d 个）", p.Count, p.Crit)
			p.TxtEN = fmt.Sprintf("Pending security updates: %d (%d critical/important)", p.Count, p.Crit)
		} else {
			p.TxtZH = fmt.Sprintf("待安装安全更新：%d 个", p.Count)
			p.TxtEN = fmt.Sprintf("Pending security updates: %d", p.Count)
		}
	}
	return p
}

// BlockedAPT returns explicitly held packages that appear only when apt's hold gate is ignored.
func BlockedAPT(normal, ignoreHold Pending, heldOutput string) []string {
	normalSet := stringSet(normal.Packages)
	heldSet := map[string]bool{}
	for _, line := range strings.Split(heldOutput, "\n") {
		name := strings.TrimSpace(line)
		if name != "" {
			heldSet[name] = true
		}
	}
	var blocked []string
	for _, name := range ignoreHold.Packages {
		// APT qualifies foreign architectures, while an unqualified hold
		// refers to the native package. Never collapse two architectures
		// before comparing the normal and --ignore-hold simulations.
		if heldSet[name] && !normalSet[name] {
			blocked = append(blocked, name)
		}
	}
	return sortUniqStrings(blocked)
}

// BlockedDNF returns security-update package tokens hidden by versionlock or exclude. The unrestricted
// input must come from the same query with both constraints disabled.
func BlockedDNF(normal, unrestricted Pending) []string {
	normalSet := stringSet(normal.Packages)
	var blocked []string
	for _, pkg := range unrestricted.Packages {
		if !normalSet[pkg] {
			blocked = append(blocked, pkg)
		}
	}
	return sortUniqStrings(blocked)
}

func stringSet(xs []string) map[string]bool {
	out := make(map[string]bool, len(xs))
	for _, x := range xs {
		out[x] = true
	}
	return out
}

// EOL 是 check_eol 的结果。
type EOL struct {
	Known     bool // a valid support-end date was available, even when no notice is due
	Attention bool
	Sig       string // "past" | "soon" | ""
	TxtZH     string
	TxtEN     string
}

// EolDateFor 复刻 eol_date_for：各发行版“安全支持终止”近似日期（best-effort）。无匹配返回 ""。
func EolDateFor(id, ver, pretty string) string {
	major := ver
	if i := strings.IndexByte(ver, '.'); i >= 0 {
		major = ver[:i]
	}
	switch id {
	case "debian":
		switch ver {
		case "11":
			return "2026-08-31"
		case "12":
			return "2028-06-30"
		case "13":
			return "2030-06-30"
		}
	case "ubuntu":
		switch ver {
		case "20.04":
			return "2025-05-31"
		case "22.04":
			return "2027-06-01"
		case "24.04":
			return "2029-05-31"
		case "26.04":
			return "2031-05-31"
		}
	case "fedora":
		switch ver {
		case "43":
			return "2026-12-02"
		case "44":
			return "2027-05-19"
		}
	case "rhel", "rocky", "ol", "cloudlinux":
		switch major {
		case "8":
			return "2029-05-31"
		case "9":
			return "2032-05-31"
		case "10":
			return "2035-05-31"
		}
	case "almalinux":
		switch major {
		case "8":
			return "2029-03-01"
		case "9":
			return "2032-05-31"
		case "10":
			return "2035-05-31"
		}
	case "centos":
		if strings.Contains(pretty, "Stream") {
			switch major {
			case "8":
				return "2024-05-31"
			case "9":
				return "2027-05-31"
			case "10":
				return "2030-05-31"
			}
		} else {
			switch major {
			case "7":
				return "2024-06-30"
			case "8":
				return "2021-12-31"
			}
		}
	case "amzn":
		switch ver {
		case "2023":
			return "2029-06-30"
		}
	}
	return ""
}

// CheckEOL 复刻 check_eol：已过 EOL 触发告警（sig=past）；90 天内临近仅信息（sig=soon）。
// now 为当前 epoch；EOL 日期按本地时区 00:00 解释（对应 Bash `date -d "$eol" +%s`）。
func CheckEOL(id, ver, pretty string, now int64) EOL {
	return CheckEOLDate(EolDateFor(id, ver, pretty), now)
}

// CheckEOLDate evaluates a validated distribution support-end date. Callers may pass a strict SUPPORT_END
// value from os-release; malformed dates produce an empty result rather than relying on permissive parsing.
func CheckEOLDate(eol string, now int64) EOL {
	var e EOL
	if eol == "" {
		return e
	}
	t, err := time.ParseInLocation("2006-01-02", eol, time.Local)
	if err != nil || t.Format("2006-01-02") != eol {
		return e
	}
	eolEpoch := t.Unix()
	if eolEpoch <= 0 {
		return e
	}
	e.Known = true
	const warnDays = 90
	if now > eolEpoch {
		e.Attention = true
		e.Sig = "past"
		e.TxtZH = fmt.Sprintf("⛔ 本系统的安全支持已于 %s 终止，将不再收到安全更新，请尽快规划升级发行版。", eol)
		e.TxtEN = fmt.Sprintf("⛔ Security support for this release ended on %s; it no longer receives security updates. Plan a distro upgrade.", eol)
	} else if eolEpoch-now < warnDays*86400 {
		days := (eolEpoch - now) / 86400
		e.Sig = "soon"
		e.TxtZH = fmt.Sprintf("⚠️ 本系统的安全支持将于 %s 终止（约剩 %d 天），请规划升级。", eol, days)
		e.TxtEN = fmt.Sprintf("⚠️ Security support for this release ends on %s (~%d days left). Plan an upgrade.", eol, days)
	}
	return e
}
