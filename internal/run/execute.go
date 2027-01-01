package run

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/dedup"
	"github.com/xxvcc/security-update-notify/internal/delivery"
	"github.com/xxvcc/security-update-notify/internal/filetrust"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/lock"
	"github.com/xxvcc/security-update-notify/internal/recheck"
	"github.com/xxvcc/security-update-notify/internal/textsafe"
)

const (
	inheritedLockFDEnv = "SECURITY_UPDATE_NOTIFY_LOCK_FD"
	maxInheritedLockFD = 1024
)

// DryRunFlags 扩展 Flags：仅计算并打印 hash 与将发送的正文，不加锁、不发送、不写状态、不记日志。
// 用于人工观察与 bash↔Go 差分测试。
type DryRunFlags struct {
	Flags
	DryRun      bool
	RequireLock bool
	LockWait    time.Duration
	LockHeld    bool
}

func (f DryRunFlags) recordsRunHistory() bool {
	return !f.DryRun && !f.TestOK && !f.TestReboot && !f.NoStateWrites
}

// RecordConfigFailure covers failures before collection starts. Only a caller
// already holding the execution lock may change the normal run history.
func RecordConfigFailure(f DryRunFlags) {
	if !f.LockHeld || !f.recordsRunHistory() {
		return
	}
	rec, err := beginRunStatus(time.Now())
	if err == nil {
		err = rec.finish(nil, "config_error", 2, time.Now())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot save run history:", err)
	}
}

// AcquireExecutionLock applies the runtime's public lock contract. Default contention is a quiet success;
// an explicit wait timeout returns 75; lock filesystem or flock failures return 1.
func AcquireExecutionLock(require bool, wait time.Duration) (release func(), acquired bool, exitCode int) {
	if inheritedRelease, present, err := inheritedExecutionLock(); present {
		if err != nil {
			fmt.Fprintln(os.Stderr, "lock error: "+err.Error())
			return nil, false, 1
		}
		return inheritedRelease, true, 0
	}
	var err error
	if require {
		release, acquired, err = lock.AcquireWait(lockFilePath(), wait)
	} else {
		release, acquired, err = lock.Acquire(lockFilePath())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "lock error: "+err.Error())
		return nil, false, 1
	}
	if !acquired {
		if require {
			fmt.Fprintln(os.Stderr, "Timed out waiting for the security-update-notify lock")
			return nil, false, 75
		}
		return nil, false, 0
	}
	return release, true, 0
}

// inheritedExecutionLock adopts the installer's lock capability. The
// descriptor number is not itself trusted: lock.AcquireInherited binds it to
// the canonical runtime-lock inode and proves that its open file description
// can hold the flock. A malformed or forged capability fails closed.
func inheritedExecutionLock() (release func(), present bool, err error) {
	value, present := os.LookupEnv(inheritedLockFDEnv)
	if !present {
		return nil, false, nil
	}
	if value == "" || strings.TrimLeft(value, "0123456789") != "" {
		return nil, true, fmt.Errorf("invalid inherited runtime lock descriptor %q", value)
	}
	descriptor, parseErr := strconv.Atoi(value)
	if parseErr != nil || descriptor < 3 || descriptor > maxInheritedLockFD || strconv.Itoa(descriptor) != value {
		return nil, true, fmt.Errorf("invalid inherited runtime lock descriptor %q", value)
	}
	release, err = lock.AcquireInherited(lockFilePath(), descriptor)
	return release, true, err
}

// Execute 跑完整的 检查→通知→去重→落盘 流程，返回进程退出码。复刻运行时末尾的决策、日志事件与退出码：
// 0=成功/无关注/静默OK/去重抑制/默认模式下的锁竞争；1=发送失败；2=配置错误；
// 75=显式 --wait-lock 超时（安装器据此拒绝把“未发送”误判为验证成功）。
func Execute(cfg *config.Config, f DryRunFlags) (code int) {
	if f.DryRun {
		flags := f.Flags
		flags.NoStateWrites = true
		in := Collect(cfg, flags)
		out := Assemble(in)
		if f.Lang != "" {
			out.Lang = i18n.Display(f.Lang, cfg.Get("NOTIFY_LANG"))
		}
		batch := notificationBatch{cfg: cfg, in: in, out: out, flags: flags, now: time.Now().Unix()}
		fmt.Println(batch.preview())
		return 0
	}

	channels, err := configuredChannels(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid NOTIFY_CHANNELS: "+err.Error())
		RecordConfigFailure(f)
		return 2
	}
	// 单实例锁（与 Bash 一样尽早获取，抢不到说明已有实例在跑，静默退出 0）。
	if err := filetrust.EnsureDirectory(stateDirPath(), os.Geteuid()); err != nil {
		fmt.Fprintln(os.Stderr, "state directory error: "+err.Error())
		return 1
	}
	if !f.LockHeld {
		release, acquired, exitCode := AcquireExecutionLock(f.RequireLock, f.LockWait)
		if !acquired {
			return exitCode
		}
		defer release()
	}

	var rec *runStatusRecorder
	var in *Input
	decision := "config_error"
	if f.recordsRunHistory() {
		var err error
		rec, err = beginRunStatus(time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, "Cannot start run history:", err)
		}
		defer func() {
			if finishErr := rec.finish(in, decision, code, time.Now()); finishErr != nil {
				fmt.Fprintln(os.Stderr, "Cannot save run history:", finishErr)
				err = finishErr
			}
			if err != nil && code == 0 {
				code = 1
			}
		}()
	}
	collected := Collect(cfg, f.Flags)
	in = &collected
	if in.Backend != "apt" && in.Backend != "dnf" {
		decision = "unsupported_backend"
		fmt.Fprintf(os.Stderr, "不支持的后端 / Unsupported backend: %s\n", in.Backend)
		return 2
	}
	out := Assemble(*in)
	if !out.Attention && !in.RecoveryKnown && !in.Test {
		decision = "unknown"
		logEvent(fmt.Sprintf("check unknown backend=%s host=%s recovery_unconfirmed=1", in.Backend, in.Host))
		if cfg.Get("DEDUP_MODE") != "tiered" {
			if f.recordsRunHistory() {
				if err := recheck.Set(stateDirPath(), time.Time{}); err != nil {
					decision = "state_error"
					return 1
				}
			}
			return 0
		}
	} else if out.Attention {
		logEvent(alertLogLine(*in))
	} else {
		logEvent(fmt.Sprintf("check ok backend=%s host=%s no_attention=1 pending_sec=%d", in.Backend, in.Host, in.Pending.Count))
	}
	batch := notificationBatch{cfg: cfg, in: *in, out: out, flags: f.Flags, now: time.Now().Unix(), record: rec, factory: senderFor, lookup: fetchPublicIP}
	decision, code = batch.send(channels, dedup.Hash(maintenanceFields(out, *in)))
	if f.recordsRunHistory() && (decision != "state_error" || !batch.obs.next.IsZero()) {
		if err := recheck.Set(stateDirPath(), batch.obs.next); err != nil {
			fmt.Fprintln(os.Stderr, "Cannot update urgent recheck:", err)
			if code == 0 {
				decision = "state_error"
				code = 1
			}
		}
	}
	return code
}

func renderDryRun(out Output) string {
	text := "HASH\t" + out.Hash() + "\n"
	if out.Send {
		text += textsafe.Multiline(out.Message)
	} else if !out.RecoveryKnown {
		text += out.Lang.Pick("本次检查结果不完整，无法确认恢复。请运行 sudo security-update-notify doctor。", "Check incomplete. Recovery is unconfirmed. Run sudo security-update-notify doctor.")
	} else {
		text += out.Lang.Pick("本次检查正常，无需发送告警。", "Check complete. No alert needed.")
	}
	return text
}

func alertLogLine(in Input) string {
	return fmt.Sprintf("alert backend=%s host=%s reboot=%s svc_attn=%s health=%s patch=%s update=%s eol=%s pending_sec=%d",
		in.Backend, in.Host, b01(in.Restart.RebootRequired), b01(in.Restart.ServiceRestart()),
		b01(in.Health.Attention), b01(in.Patch.RiskAttention), b01(in.Patch.UpdateAvailable),
		b01(in.EOL.Attention), in.Pending.Count)
}

type senderFactory func(*config.Config, string) (delivery.Sender, error)

func channelTargetFingerprint(cfg *config.Config, name string) (string, error) {
	switch name {
	case "telegram":
		token := cfg.Get("TELEGRAM_BOT_TOKEN")
		botID, secret, ok := strings.Cut(token, ":")
		if !ok || botID == "" || secret == "" {
			return "", fmt.Errorf("invalid TELEGRAM_BOT_TOKEN")
		}
		for _, char := range botID {
			if char < '0' || char > '9' {
				return "", fmt.Errorf("invalid TELEGRAM_BOT_TOKEN")
			}
		}
		chatID := cfg.Get("TELEGRAM_CHAT_ID")
		if chatID == "" {
			return "", fmt.Errorf("missing TELEGRAM_CHAT_ID")
		}
		return dedup.TargetFingerprint("telegram", botID, chatID), nil
	case "feishu":
		appID := cfg.Get("FEISHU_APP_ID")
		receiveID := cfg.Get("FEISHU_RECEIVE_ID")
		if appID == "" || receiveID == "" {
			return "", fmt.Errorf("missing FEISHU_APP_ID or FEISHU_RECEIVE_ID")
		}
		if !feishuOpenIDPattern.MatchString(receiveID) {
			return "", fmt.Errorf("FEISHU_RECEIVE_ID must be an open_id")
		}
		return dedup.TargetFingerprint("feishu", appID, receiveID), nil
	default:
		return "", fmt.Errorf("unsupported notification channel: %s", name)
	}
}

func channelStore(name string) *dedup.Store {
	if name == "telegram" {
		return dedup.NewStore(stateDirPath())
	}
	return dedup.NewChannelStore(stateDirPath(), name)
}

func dedupInterval(cfg *config.Config) int {
	n, err := strconv.Atoi(cfg.Get("DEDUP_INTERVAL_DAYS"))
	if err != nil || n < 1 {
		return 3
	}
	return n
}
