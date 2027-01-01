package notify

import "github.com/xxvcc/security-update-notify/internal/i18n"

// UpgradeMessage 是 --notify-upgrade-event 的显示数据。
type UpgradeMessage struct {
	Check           string
	Lang            i18n.Lang
	Host            string
	IncludePublicIP bool
	PublicIP        string
	From            string
	To              string
	Now             string
}

func (m UpgradeMessage) checkStatus() (string, string) {
	en := m.Lang == i18n.EN
	switch m.Check {
	case "passed":
		return pick(en, "升级后自检通过。", "Post-upgrade self-check passed."), "green"
	case "failed":
		return pick(en, "升级后自检失败，请运行 doctor 查看详情。", "Post-upgrade self-check failed. Run doctor for details."), "red"
	case "skipped":
		return pick(en, "已跳过升级后自检。", "Post-upgrade self-check skipped."), "grey"
	default:
		return pick(en, "升级后自检结果未知。", "Post-upgrade self-check status unknown."), "grey"
	}
}

// RenderUpgrade renders the stable bilingual upgrade-success notification.
func RenderUpgrade(m UpgradeMessage) string {
	status, _ := m.checkStatus()
	if m.Lang == i18n.EN {
		host := "Host: " + m.Host
		if m.IncludePublicIP {
			host += "\nPublic IP: " + m.PublicIP
		}
		return "✅ SUN upgraded\n\n" + host +
			"\nVersion: " + m.From + " → " + m.To +
			"\nTime: " + m.Now +
			"\n\n" + status
	}
	host := "主机：" + m.Host
	if m.IncludePublicIP {
		host += "\n公网 IP：" + m.PublicIP
	}
	return "✅ SUN 已升级\n\n" + host +
		"\n版本：" + m.From + " → " + m.To +
		"\n时间：" + m.Now +
		"\n\n" + status
}
