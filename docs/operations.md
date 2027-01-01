# 日常运维与恢复

[English](operations.en.md) | [返回 README](../README.md)

本页说明提醒策略、补丁维护检查、受管文件、APT/DNF 行为、日常命令和卸载恢复语义。

## 重复提醒策略

| 模式 | 行为 |
| --- | --- |
| `tiered` | 新安装默认使用。按问题类别和接收目标分别计时，按本次到期的最高等级合并发送。 |
| `once` | 同一个告警只发送一次，直到状态变化（旧名 `always`，仍兼容接受）。 |
| `daily` | 同一个告警每天最多发送一次。 |
| `interval` | 同一个告警每 N 天发送一次，默认 `3` 天。 |

### 智能分级提醒

| 等级 | 举例 | 持续未解决时 |
| --- | --- | --- |
| 信息 | SUN 新版本 | 每个版本一次 |
| 普通 | 需要重启、服务重启、达到提醒阈值的待装补丁 | 首次发现及每 3 个本地日历日 |
| 重要 | 更新受阻、检查失败、系统已过支持期、超期重启 | 当次及之后每天 |
| 紧急 | 确认自动更新已停止、重复安装失败且仍有重要或高危补丁、复查确认软件包损坏 | 确认时立即提醒，30 分钟和 2 小时后复查，之后每 4 小时复查 |

以首次报告整机重启为第 0 天，默认在第 0、3、6 天提醒。持续到第 7 天时升级为重要，当天提醒，以后每天提醒。`RESTART_ALERT_DAYS=0` 可关闭这项升级。收到提醒后可安排维护窗口。SUN 不会自动重启主机或服务。

首次明确发现软件包不完整或依赖损坏，先按重要问题报告，30 分钟后再确认。单次查询超时、网络故障或反复读到同一次失败记录不会单独触发紧急提醒。加密复查从检查发现问题时开始，日常检查之间新出现的故障要等到下次检查才能发现。只有仍存在且到期的问题才会重复提醒，错过的时点不会逐条补发。

正常每天按原计划检查。`recheck.at` 保存下一次复查时间，systemd 只在需要复查时启动临时等待进程，到期调用原检查服务，沿用同一把锁。停止 SUN 每日定时器会暂停复查，重新启动时读取保留的截止时间。问题解除或切出分级模式后结束复查。可运行 `systemctl status security-update-notify-recheck.path` 和 `journalctl -u security-update-notify-recheck.service` 查看状态与日志。

升级保留已有策略。即使有持续告警，每个接收目标对同一 SUN 新版本也只提醒一次。`--no-dedupe` 可显式重发。`tiered` 使用简洁消息。定时检查只有在至少一个渠道需要实际投递时才查询公网 IP，`INCLUDE_PUBLIC_IP=0` 可完全关闭。

如果某个渠道的提醒记录损坏，SUN 会报告状态错误，暂停该渠道的摘要和版本提醒，仍会尝试发送到期的维护告警。请先检查该渠道的 `reminders.<channel>.json` 文件和目录权限。

`NOTIFY_RECOVERY=1` 只在全部相关检查确认恢复后，向实际收到过本轮异常的目标发送一次恢复通知。`SUMMARY_DAYS=30` 会在第一次确认正常时发摘要，此后间隔至少 30 天，设为 `0` 可关闭。新安装的分级模式默认只通知重要或紧急问题的恢复，仍有其他问题时会注明。其他模式默认关闭恢复通知。摘要默认关闭。两者同时到期时合并发送，恢复优先。安装选项为 `--notify-recovery BOOL` 和 `--summary-days N`。

## 本机状态和预览

`sudo sun status` 或菜单 `S` 只读取本机状态。`status --json` 输出 schema_version 1。`timer` 是即时查询，`history` 是最近一次正式执行的记录。`history_state` 区分缺失、无法读取、时钟异常、未知、有效和超过 36 小时的旧记录。时间是 RFC 3339，未确认的数值可为 `null`。`last_success` 表示最近一次检查完整且命令成功，可能仍有需要处理的告警。即使主机或定时器停止，历史记录仍会保留，实时宕机检测需要外部监控。

APT 的 `needrestart` 仅报告内核变化时，`risks` 会包含 `kernel`。没有明确的整机重启标记时，`reboot_required` 为 `null`。只有实际报告服务时，`service_restart` 才为真。补丁状态无法读取或保存时，即使通知投递成功，检查仍记为不完整。

`status.json` 保存运行起止、连续失败和原因、待装数量、重启状态以及分渠道投递结果。`incidents.json` 保存未结问题的类别、等级和时间。`reminders.<channel>.json` 保存接收目标指纹、分项投递记录、版本和摘要时间。文件位于 `/var/lib/security-update-notify`，不保存通知正文或令牌。`run --dry-run` 保留第一行 `HASH`，同时说明当前状态和各渠道预计决策。预览不刷新 SUN 版本、不投递、不写入状态。`test --channel telegram` 和 `test --channel feishu` 单独验证投递。

双发时每个渠道有独立状态：Telegram 成功而飞书失败时，下一次只重试飞书，不会重复发送 Telegram。

渠道状态还会绑定稳定接收目标：Telegram 使用 bot 数字身份与 Chat ID，飞书使用 App ID 与应用级 `open_id`，磁盘只保存不可逆指纹。通过 `configure notifications` 更换目标时，安装器会在新配置可见前、同一回滚事务中标记该渠道，使下一条真实告警不受旧目标的 `once`/间隔状态压制；发送失败不会推进目标，只有成功投递才提交新指纹。升级前已有的无指纹状态会在首次去重压制时静默绑定当前目标，不发送消息；之后运行时也能识别受保护配置文件中的手工目标变化。

所有启用的检查都得到可信结果并确认无需关注时，各渠道会分别结束上一次告警周期。同一问题随后复发，即使使用 `once` 也会再次通知。探针失败、结果不完整、dry-run 或测试调用不算恢复；只有成功投递才更新上次发送的 hash 和时间。

即使 `NOTIFY_OK=1`，也要在确认检查正常后才发送正常通知。模拟测试使用 `last-alert.test-telegram.*` 和 `last-alert.test-feishu.*` 文件，不改变实际告警的投递时间或恢复标记。`doctor` 同时查询 SUN 定时器是否已启用、是否处于 `active`，停止或无法确认时返回非零状态。

## 安全更新看门狗

除了原有内核、服务重启和发行版 EOL 检测，SUN 默认还会执行七类补丁维护检查：

1. 待安装安全补丁连续存在达到阈值后告警，默认 `3` 天。
2. 发现 APT hold，或 DNF versionlock/exclude 阻止安全补丁时立即告警。
3. 检测 APT/dnf-automatic 的安全更新策略与定时器配置漂移。
4. 运行 `dpkg --audit`、`apt-get -s check` 或 `dnf check` 检查包管理器状态。APT 依赖检查采用模拟模式，避免争抢安装锁。并发安装时，检查结果可能反映过渡状态。
5. 检查 APT InRelease 是否缺失、过期或长期未刷新，并区分软件源刷新失败与签名/TLS 错误；DNF 同样区分元数据读取与签名/TLS 错误。
6. 整机或服务重启需求持续达到阈值后升级告警，默认 `7` 天。
7. 默认每 `7` 天检查一次 SUN 最新发布，只发送新版本提示，**绝不自动升级 SUN**。

| 配置项 | 默认 | 说明 |
| --- | --- | --- |
| `CHECK_UPDATE_HEALTH` | `1` | 检测自动更新机制、有效策略、包管理器一致性和软件源健康：包括定时器禁用或未激活、上次运行失败、长时间无成功记录、磁盘不足、配置漂移、包状态损坏、元数据缺失/过期/陈旧及签名/TLS 错误。设为 `0` 会关闭这一组检查，但不会关闭补丁滞留、重启时长、EOL 或 SUN 版本提示。 |
| `STALE_UPDATE_DAYS` | `7` | 多少天没有成功的自动安全更新即视为异常；设为 `0` 关闭该子项。 |
| `PENDING_ALERT_DAYS` | `3` | 待安装安全更新连续存在多少天后告警；设为 `0` 关闭补丁滞留告警。首次发现时间保存在 root-only 状态文件中，补丁清空后自动移除。 |
| `RESTART_ALERT_DAYS` | `7` | 整机或服务重启需求持续多少天后升级告警；设为 `0` 关闭时长升级。不会自动重启机器或服务。 |
| `CHECK_SELF_UPDATE` | `1` | 周期检查 SUN 新版本；只提示，不自动升级。 |
| `SELF_UPDATE_CHECK_DAYS` | `7` | SUN 版本检查间隔；成功结果会缓存，`security-update-notify doctor` 可强制只读刷新。 |
| `CHECK_EOL` | `1` | 发行版安全支持终止（EOL）提醒：已过 EOL 触发提醒，临近（90 天内）仅作信息展示。Ubuntu 20.04 会自动核对本机 `esm-infra` 状态；只有使用 SUN 无法识别的外部延长支持时，才应考虑设 `0`，并接受这会关闭全部 EOL 检查。 |

待安装数量在阈值以内仍是信息项；达到 `PENDING_ALERT_DAYS` 后才转为风险告警。DNF 的高危子计数同时包含 `critical` 和 `important`。自动更新 timer 即使已经 enabled，只要不是 active 仍会告警；active 且尚无成功或触发历史时按等待首次运行处理。补丁积压、整机重启和服务重启的持续时间使用三态观测：明确存在才累计，明确不存在才清除；命令失败、输出截断或解析不完整属于未知，本轮不计算陈旧告警，也不会丢失之前的 `first_seen`。

可随时用 `security-update-notify doctor` 查看七项检测、当前待装数量和 SUN 版本结果；每项会明确显示 `OK`、`SKIP` 或 `UNKNOWN`，未知结果以非零状态退出，配置明确禁用的跳过项不会单独导致失败。诊断不会写入时长或版本缓存状态。`security-update-notify test` 的模拟模式和 `security-update-notify run --dry-run` 不写这些状态，也不会发起周期版本请求。

## 安装后写入的内容

```text
/usr/local/sbin/security-update-notify
/usr/local/sbin/sun -> security-update-notify                              # 安装时路径未被占用
/etc/security-update-notify/telegram.env
/etc/systemd/system/security-update-notify.service
/etc/systemd/system/security-update-notify.service.d/credentials.conf  # 使用加密飞书凭据时
/etc/systemd/system/security-update-notify.timer
/etc/systemd/system/security-update-notify-recheck.path
/etc/systemd/system/security-update-notify-recheck.service
/etc/systemd/system/security-update-notify.timer.wants/security-update-notify-recheck.path
/etc/systemd/system/timers.target.wants/security-update-notify.timer   # systemd 持久 enablement 链接
/run/systemd/system/timers.target.wants/security-update-notify.timer   # 仅升级旧 runtime enablement 时可能存在
/var/lib/systemd/timers/stamp-security-update-notify.timer             # systemd 的 Persistent timer 状态
/etc/credstore.encrypted/security-update-notify-feishu-app-secret.cred # 新 systemd
/etc/security-update-notify/credentials/feishu-app-secret              # 旧 systemd 回退
/etc/logrotate.d/security-update-notify
/var/lib/security-update-notify/
/var/backups/security-update-notify/
/var/log/security-update-notify.log
```

根据后端，安装器还会管理 apt 的 `/etc/apt/apt.conf.d/20auto-upgrades`、`/etc/apt/apt.conf.d/52unattended-upgrades-security-update-notify` 和 `/etc/needrestart/conf.d/99-security-update-notify-report-only.conf`，或 DNF 的 `/etc/dnf/automatic.conf`。对应原始基线、缺失标记、proof 和时间戳备份与受管配置位于同一配置目录；下文的后端说明给出具体恢复规则。

通知选项、Telegram Bot Token、飞书 App ID 和接收人 `open_id` 保存在：

```text
/etc/security-update-notify/telegram.env
```

安装器会将该文件设置为 root-only（`0600`）。飞书 App Secret 不写入其中：支持 `systemd-creds` 时使用加密 credential，否则回退到独立的 root-only `0600` 文件；普通升级备份不会复制 App Secret。但 `TELEGRAM_BOT_TOKEN` 就在这个文件里，因此每次升级都会把它连同其余配置一起复制到 `/var/backups/security-update-notify/<timestamp>/`（同样 `0600`，保留当前及前两次事务）。普通 `uninstall` 会原样保留这些备份，只有 `--purge-config` 会删除，因此轮换或作废 Telegram Bot Token 时也要一并处理该目录。

## 安装事务与中断恢复

安装器在停止现有 unit 或改写任一受管路径前，会先把事务日志持久化到当前 `/var/backups/security-update-notify/<timestamp>/transaction.json`。已有飞书 App Secret 不进入该备份目录或日志；需要回滚时，安装器只在原凭据旁创建固定名称、root-only 的私密恢复副本。正常错误、取消以及第一次 `SIGHUP`、`SIGINT` 或 `SIGTERM` 会等待事务回滚完成后再退出。若进程遭 `SIGKILL`、内核崩溃或主机掉电，下一次安装会在解析新请求前、持有安装锁后扫描全部合法备份目录；它会先完整校验日志状态、路径白名单、全部快照和私密恢复材料，再执行第一条 `systemctl` 或文件恢复操作。

完整安装或升级回滚时，SUN 会单独恢复发行版的自动更新单元。SUN 程序、通知凭据或备份元数据恢复失败时，只要自动更新策略已恢复，原本启用的系统定时器仍会恢复。如果自动更新策略文件本身恢复失败，SUN 会尝试停用依赖该文件的单元并列出名称。请保留事务日志和恢复材料，排除故障后重新运行安装以重试恢复，随后确认所列单元的启用和运行状态。

包管理器调用是单独的失败关闭边界。调用前日志会先持久标记为“不适合自动恢复”；只有依赖产生的配置基线和相关 automatic unit 状态都已可信捕获并再次落盘后，事务才恢复为可自动回滚。若在此期间中断或无法完成可信捕获，安装器不会用 `dpkg --audit`、`apt-get check`、`rpm --verifydb` 等事后探测猜测可恢复性，也不会自动改回部分主机状态；事务日志和私密恢复材料会原样保留。此时后续安装与卸载都会在运行 systemd 命令或删除文件前拒绝继续，管理员必须先检查并修复包管理器现场，再根据日志完成受信的人工恢复；不要先删除这些定位与恢复材料。

自升级的父进程也会在第一次信号后等待安装器子进程完成回滚；第二次终止信号仍会强制退出，安装器仍有一小时超时。

安装器等待依赖确认、通知配置或隐藏凭据输入时，同样响应第一次终止信号，无需再按回车；隐藏输入退出时会恢复终端回显。若尚未进入包管理器修改阶段，取消会按正常事务路径恢复原有配置与 timer，并释放锁。

该包管理器边界包括 `apt-get update`：它可能在安装软件包前执行特权 APT 钩子。因此，旧 timer 停止后的源刷新失败也可能留下不适合自动恢复的日志，并使该 timer 继续停止。人工恢复前需检查日志和钩子副作用，不能仅凭网络错误推断系统未被修改。

安装器清理时会保留无法验证所有权的 `.security-update-notify-remove.*` 项，包括旧版本遗留项；只有身份校验通过的 `.security-update-notify-remove-owned.*` 项才能自动继续删除。若报冲突，应先核对原路径和保留项，再决定恢复或删除。

卸载和 purge 递归清理目录时也执行相同检查。父目录的删除授权不能替代子项的身份校验；嵌套的 pending、旧格式或身份不匹配隔离项会保留，并阻止继续删除其父目录。

如果提交日志写入返回错误，安装器会核实是否仍保留完整的活动事务记录。无法确认时会停止回滚，保留日志和恢复材料。下次恢复会重新确认程序与日志状态。若报告程序缺失或同步失败，请保留现场并查明存储错误。安装后的备份轮换只选择时间戳、权限、清单和目录内容均符合规则的备份。请把自行保存的归档放在 SUN 目录之外，彻底卸载会清理项目备份目录。

## 后端说明

### Debian / Ubuntu (`apt`)

SUN 会配置或使用：

- `unattended-upgrades`
- `needrestart`
- `apt-listchanges`
- apt periodic timers

安装器会启用 unattended-upgrades 的安全更新周期任务。仅在 `/etc/apt/apt.conf.d/20auto-upgrades` 内容需要改写时，才在覆盖前保存带时间戳的 SUN 专用备份；如果安装前已有该文件，首次安装还会固定保存原始基线；如果原本不存在，则在包管理器写入前记录一个受校验、可回滚的“原始缺失”标记。如果 SUN 本次安装的 `unattended-upgrades` 依赖包创建了发行版默认文件，SUN 会用内容绑定的 SHA-256 proof 确认来源，再把该文件提升为固定基线并移除缺失标记；因此 purge 保留依赖包和发行版 timer 时，也会恢复一份可用的 vendor 配置。部分依赖事务只在 proof 精确匹配当前文件时允许重试或 purge 保留它；proof 缺失、损坏或不匹配时会失败关闭并保留现场。若依赖包没有创建文件，原始缺失标记仍然有效，purge 会恢复为不存在。APT 目录内的标记、proof 和时间戳备份都以 `.bak` 结尾，避免 apt 对非配置文件输出扩展名提示；升级会迁移旧命名。`--purge-config` 最后会删除 SUN 的基线、标记、proof 及时间戳备份，并清理 1.1.x 遗留的 `/etc/apt/apt.conf.d/52unattended-upgrades-local`；但只有当该文件的内容与 1.1.x 当年写入的策略逐字节一致时才会删除。3.x 从不创建这个文件，因此管理员自己放在同一路径的文件会原样保留。

受管周期配置明确设置 `APT::Periodic::Enable "1"`。安装器在提交事务前读取实际生效的 `apt-config dump`；若后置管理员配置仍关闭总开关，或查询失败、输出不完整，安装会失败并回滚，不会修改该管理员配置。运行时分别按整数总开关、周期值和布尔重启策略检查，周期支持正整数天数、`always` 及 APT 的 `s`、`m`、`h`、`d` 单位；`true`、`yes`、`on` 不能代替周期值。旧版 SUN 周期模板仍可被识别，以保留升级和卸载的原始基线。

若全部安全 Origins-Pattern 都指定固定 codename，SUN 会与可读的本地安全 InRelease 中的 Codename 对照，报告所有规则均不匹配的情况。变量、通配符、Allowed-Origins 或额外宽泛规则需要 unattended-upgrades 自身解释，此检查不模拟其完整来源匹配和依赖求解；SUN 未报告策略异常不代表每个安全候选都能自动安装。

检测方式：

- `/var/run/reboot-required`
- `/var/run/reboot-required.pkgs`
- `needrestart -b`

### RHEL 兼容发行版 / Fedora (`dnf`)

`BACKEND` 对 DNF4 和 DNF5 都保持为稳定值 `dnf`，SUN 在内部识别实际代际。

DNF4（RHEL-compatible 8–10；生命周期在 Rocky/AlmaLinux 实测，以及尽力支持的 EL 衍生版）会配置或使用：

- `dnf-automatic`
- `yum-utils`（Amazon Linux 2023 使用实际包名 `dnf-utils`）
- `ca-certificates`
- EL10 极简系统还会显式安装 `dnf`，因为初始镜像可能只有 `microdnf`

DNF4 检测方式：

- `needs-restarting -r`（判断是否需要整机重启）
- `needs-restarting -s`（列出需要重启的 systemd 服务；不再用裸 `needs-restarting` 的整表进程，避免误报）
- `dnf -q updateinfo list security`

DNF4 还会使用 `dnf -q --setopt=autocheck_running_kernel=False check-update --security` 核对可安装的候选版本。只有已安装新内核、仍运行旧内核的公告不会累积待装天数。被版本锁或排除规则阻塞的更新单独报告。查询不完整时保留已有计时。

DNF 配置读写上限均为 4 MiB。改写已有策略不会增加读取权限。彻底卸载只使用 SUN 专属备份，不会自动采用管理员的 `automatic.conf.bak.*`。如需使用早期通用名称的归档，请管理员先核对来源及内容。

DNF5（Fedora 43/44）会使用 `dnf5-plugin-automatic`、`dnf5-plugins` 和 `ca-certificates`，并启用原生 `dnf5-automatic.timer`。该软件包还会安装独立的兼容名称 `dnf-automatic.timer`；若其原本已启用，SUN 会将它禁用，避免同一任务重复执行，安装失败则精确恢复原状态。运行时健康检查仍兼容两种 unit 名。DNF5 检测使用：

- `dnf -q advisory list --security --updates --json`
- `dnf -q check-upgrade --security`（正确处理有更新时的退出码 `100`）
- `dnf needs-restarting` 和 `dnf needs-restarting -s`

DNF5 的公告 JSON 会与实际可执行事务做交集，避免把仅有公告、但不适用于当前事务的包误报为可安装更新。SUN 另行清除普通 exclude 取得完整公告集合，并用单次查询选项 `--setopt=disable_excludes=*` 计算忽略 versionlock/exclude 的事务候选；两组差集用于发现被锁定、排除或事务约束阻塞的安全包。该查询不会改写 `/etc/dnf/versionlock.toml` 或持久 DNF 配置。

两代 DNF 都使用 `/etc/dnf/automatic.conf`。如果该文件存在，SUN 会在第一次管理时固定保存原始基线，仅在内容需要改写时才在覆盖前另存时间戳备份；如果原本缺失，缺失 marker 会明确记录 DNF4 或 DNF5 代际。DNF4 的 `dnf-automatic` 依赖包若在本次安装中创建了发行版默认配置，SUN 会把该依赖安装后的 vendor 文件固化为基线并移除“原始缺失”标记；因此 `--purge-config` 会恢复可用的 vendor 配置，而不会让保留且仍启用的发行版 timer 指向缺失文件。依赖事务若在创建 vendor 配置后失败，SUN 会留下与文件内容绑定的 SHA-256 证明；此时立即 purge 只在证明精确匹配当前文件时保留该配置并清理 SUN 元数据，证明损坏或不匹配则拒绝猜测并保留现场。升级带旧缺失标记的 DNF4 安装时，SUN 可从受校验的最早 SUN 时间戳备份迁移原始 vendor 配置，绝不会把当前受管配置误作基线。直接执行 purge 不会仅凭时间戳历史推断来源：DNF4 marker 与当前文件并存且没有固定基线或匹配当前内容的 proof 时，即使仍有时间戳备份也会失败关闭并保留现场。安装器只有在无法从受校验的最早时间戳或匹配 proof 建立可信基线时才会同样停止。如果 `dnf-automatic` 已显示为安装状态，但配置文件缺失且没有可信历史基线，安装器也会在启用 timer 前停止；需先 purge 本次未完成的 SUN 元数据，再重装该包或恢复可信 vendor 配置。DNF5 的配置路径由软件包声明为可缺失并有内置 vendor fallback；如果该文件原本不存在，SUN 保留受校验的缺失标记，purge 时恢复为不存在。普通卸载和随后重装不会改写固定基线；purge 最后会删除 SUN 的基线、标记及时间戳备份。

DNF4 新安装默认启用 `dnf-automatic.timer`。如果已有 DNF4 配置且系统已持久启用 `dnf-automatic-install.timer`，SUN 沿用该专用安装定时器，健康检查也会跟踪它。两种情况下都会停用其他冲突定时器，避免重复执行。安装失败并成功回滚时恢复原有单元状态。

彻底卸载会恢复原始配置，保留卸载时发行版定时器的状态。专用安装定时器在恢复 `apply_updates = no` 后仍会安装更新。如果旧版 SUN 已经切换了定时器，现有配置备份无法证明此前启用的是哪个单元。此类主机请在清理前确认原始策略和当前定时器，主定时器配合 `apply_updates = no` 不会自动安装更新。

```ini
upgrade_type = security
apply_updates = yes
reboot = never
```

## 交互菜单

安装后推荐通过短命令打开菜单；完整命令始终可作为回退入口：

```bash
sudo sun
sudo security-update-notify menu
```

可用 `--lang zh` 或 `--lang en` 为本次菜单显式选择界面语言，例如
`sudo security-update-notify menu --lang en`。按 `S` 查看本机状态。菜单提供预览本次检查、立即检查、系统诊断、修改通知设置、
测试通知、检查新版本、升级、卸载、切换界面语言和退出。界面语言切换只影响当前菜单及其分发的动作；
持久通知语言仍由 `NOTIFY_LANG` 配置决定。

菜单有意采用严格的交互边界：有效 UID 必须为 root，且标准输入、标准输出和标准错误都必须连接真实 TTY。
管道、重定向、cron、systemd unit 或无终端 SSH 调用会在读取任何选择前被拒绝。裸调用
`security-update-notify` 仍保持既有的“运行一次检查”语义，不会因是否连接 TTY 而改变；脚本、cron 和
systemd 应显式调用 `security-update-notify run`。安装的 systemd service 也使用这一显式 `run` 子命令。

菜单中的只读或日常动作成功后会回到提示符，空行可重新显示完整菜单；动作失败会立即以该动作的原退出码
退出。修改通知设置、升级或卸载一旦真正分发到相应子命令，菜单就会以该子命令的退出码退出，避免在配置
改变、二进制被替换或删除后继续从旧进程接受特权操作。升级或卸载在菜单自己的确认处取消时不会分发动作，
不会产生该动作的副作用，并会回到菜单。

会产生外部效果或改变主机的入口使用 fail-closed 确认：立即检查和发送测试通知默认为 `N`；升级必须输入
完整的 `YES`；卸载但保留配置必须输入完整的 `YES`。彻底清理会恢复 SUN 受管的 apt/dnf 自动更新配置，
并删除 SUN 配置、通知凭据、状态、升级备份和日志，必须输入完整的 `PURGE`。文件结束符（EOF，例如提示处按
`Ctrl-D`）视为取消并返回 `2`；`Ctrl-C` 按信号终止，shell 通常
观察到退出状态 `130`。若动作已经开始，它仍遵循对应子命令已有的锁、事务回滚和退出码语义。

安装器将短命令实现为 `/usr/local/sbin/sun -> security-update-notify` 的相对符号链接。路径不存在时创建，
已经是这一精确链接时复用；普通文件、目录或指向其他目标的链接都不会被覆盖，核心安装仍可完成但会显示
警告。卸载时只删除当时仍精确指向 `security-update-notify` 的相对链接；其他文件、目录或链接都会保留。
发生冲突时使用 `sudo security-update-notify menu`。

不支持直接降级到尚未提供交互菜单的旧版本。手工替换为这类旧版二进制时，现有 `sun` 链接可能继续存在，
但旧版不会根据调用名进入菜单；此时 `sudo sun` 会按旧版裸命令语义立即执行一次检查，可能发送通知并写入
状态。降级前应使用当前版本正常卸载；若已手工降级，请停止使用 `sun`，核对它仍是上述精确相对链接后再
删除，并改用该旧版本文档中的完整命令。

## 日常操作

查看 timer：

```bash
systemctl list-timers security-update-notify.timer
```

立即运行一次检查：

```bash
sudo systemctl start security-update-notify.service
```

安装后修改通知语言：

```bash
sudoedit /etc/security-update-notify/telegram.env
# 设置 NOTIFY_LANG=zh（中文）或 NOTIFY_LANG=en（English）
```

切换接收平台、飞书应用或接收人时，请运行 `sudo security-update-notify configure notifications`。Go 安装器会验证 App ID 与应用级 `open_id` 的绑定，并负责创建、迁移或清理 App Secret 凭据；不要只手工修改 `NOTIFY_CHANNELS` 绕过这些步骤。

运行内置诊断：

```bash
security-update-notify --version
security-update-notify check-upgrade
sudo security-update-notify doctor
```

配置文件默认仅 root 可读，因此普通用户执行 `check-upgrade` 时无法自动读取 `NOTIFY_LANG`；如需匹配安装语言，
请显式传入 `--lang zh` 或 `--lang en`。普通用户直接执行 `upgrade` 且未给 `--lang` 时，程序会保留“未指定”状态，
在 sudo 后由 root 子进程重新预读配置；显式语言则会原样传过 sudo。

查看日志：

```bash
sudo tail -n 100 /var/log/security-update-notify.log
```

## 卸载

移除程序与 systemd/logrotate 集成（包括 SUN timer 的 enablement 链接和 Persistent 时间戳），但保留
SUN 的业务配置和 `/var/lib/security-update-notify` 状态：

```bash
sudo security-update-notify uninstall
```

同时删除配置和状态：

```bash
sudo security-update-notify uninstall --purge-config
```

当 stdin 与 stderr 都连接真实 TTY 时，彻底清理会先显示删除范围，并要求输入完整的 `PURGE`；输入不匹配、
EOF 或读取失败都会取消并返回 `2`。已经通过外部控制完成确认的自动化可显式传入 `--yes`（或 `-y`）跳过；
非交互管道或重定向不会提示，也不会读取其 stdin，保持既有自动化兼容。

普通卸载和 `--purge-config` 都只删除精确属于 SUN timer 的 unit、enablement 链接和 Persistent 时间戳；
目标已被管理员替换的同名链接会保留。Persistent 时间戳只有在它是 root 所有、禁止 group/other write 且
仅有一个硬链接的普通文件时才会删除；异常类型或元数据会保留并返回错误。作为依赖安装的软件包会保留，
不会自动卸载。
`--purge-config` 还会删除 SUN 的配置、Telegram/飞书凭据、状态、升级备份（其中可能含 bot token 副本）
以及轮转日志，并在备份存在时恢复 apt/dnf 自动更新配置。卸载器不会改变发行版自身 automatic timer 的当前
状态或时间戳；它不会因为移除监控工具而主动关闭安全更新，也不会覆盖管理员之后对该 timer 的调整。

普通卸载与 `--purge-config` 都会先取得安装锁和运行锁，再扫描安装事务日志及固定的私密恢复路径。只要发现中断事务或私密恢复材料，卸载器就会在任何 `systemctl` 调用、unit 删除或配置清理之前失败关闭。可自动恢复的事务应先重新运行安装器完成回滚；包管理器阶段留下的“不适合自动恢复”事务必须按上文检查和人工修复，不能用卸载绕过。

卸载器会对正常返回的并发变化失败关闭：它使用目录句柄、无覆盖 rename 和内容/元数据复验，并保留 `.security-update-notify-restore.*`、`.security-update-notify-purge.*` 或 `.security-update-notify-conflict.*` 现场，避免覆盖或删除管理员同时创建的文件。但 `--purge-config` 不承诺跨 SIGKILL、内核崩溃或掉电中间点的事务原子性；执行时不要强制终止。若 purge 异常中断，请先检查这些保留文件和当前 apt/dnf 配置，不要在未确认现场前反复重试。

普通文件和目录删除还可能留下 `.security-update-notify-remove-pending.*`、旧格式
`.security-update-notify-remove.*`，或带身份声明的 `.security-update-notify-remove-owned.*`。只有实际打开的父目录
仍由 root 所有且禁止 group/other write 时，才视为可信私有父目录；重试只会自动删除稳定身份仍匹配的 owned
项。父目录不再满足这些条件、pending 或旧格式项都会原样保留并失败关闭。`/var/log` 是共享父目录，即使 owned
项的身份仍匹配，任何遗留隔离项也会保留并失败关闭，不能把可伪造
的名称当作跨进程所有权证明；没有遗留隔离项时，本次 purge 仍会正常删除 SUN 日志和轮转日志。不要按名称盲删
保留项。先核对报错中的原路径与隔离路径、inode、类型、所有权、内容及可用备份，再由管理员决定恢复原名或
删除；无法确认时保留现场并从可信备份恢复。

## 相关文档

- [安装与升级](installation.md)
- [安全与信任模型](security.md)
- [3.x Go 架构与恢复不变量](go-port.md)
