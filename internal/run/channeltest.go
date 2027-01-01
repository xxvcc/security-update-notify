package run

import (
	"context"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/xxvcc/security-update-notify/internal/config"
	"github.com/xxvcc/security-update-notify/internal/delivery"
	"github.com/xxvcc/security-update-notify/internal/i18n"
	"github.com/xxvcc/security-update-notify/internal/telegram"
)

// ChannelTest requires the caller's runtime lock. Send only a labelled text
// message to a configured recipient, without probing the OS, other channels,
// or the release service. No deduplication, log or history state is written.
func ChannelTest(cfg *config.Config, name string, lang i18n.Lang) int {
	channels, err := configuredChannels(cfg)
	if err != nil || !slices.Contains(channels, name) {
		say(os.Stderr, lang, "未启用所选渠道，请检查 NOTIFY_CHANNELS。", "The selected channel is not enabled. Check NOTIFY_CHANNELS.")
		return 2
	}
	label := channelLabel(name)
	if name == "feishu" && lang == i18n.ZH {
		label = "飞书"
	}
	sender, err := senderFor(cfg, name)
	if err != nil {
		say(os.Stderr, lang, label+" 配置不可用，请检查凭据和接收人。", label+" configuration is unavailable. Check credentials and recipient.")
		return 2
	}
	host := localHostLabel(cfg)
	msg := delivery.Message{Text: "[SUN TEST-MODE] " + label + lang.Pick(" 渠道测试 · 主机 ", " channel test · Host ") + host}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := sender.Send(ctx, msg); err != nil {
		if errors.Is(err, telegram.ErrBadToken) {
			say(os.Stderr, lang, "Telegram Bot Token 格式无效。", "Invalid Telegram Bot Token format.")
			return 2
		}
		// Remote error text may contain credentials, IDs, or terminal controls.
		say(os.Stderr, lang, label+" 测试消息发送失败，请检查网络、凭据和接收权限。", label+" test message failed. Check network, credentials and recipient permissions.")
		return 1
	}
	say(os.Stdout, lang, label+" 测试消息已发送。", label+" test message sent.")
	return 0
}
