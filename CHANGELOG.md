# 变更记录

## 3.6.0

- 分级提醒按问题和接收方分别计时。普通重启需求每三天提醒，超期后每天提醒。已确认的紧急故障会临时加密复查，恢复后自动结束。日常检查时间不变。
  Tiered reminders track each issue and destination separately. Routine restarts repeat every three days and overdue restarts daily. Confirmed critical faults trigger temporary rechecks until resolved. The daily schedule is unchanged.
- 新安装可直接选择提醒策略，分级模式默认开启重要和紧急问题的恢复通知。升级保留原有配置，使用 `sun` 菜单第 4 项可单独调整。
  New installations offer a choice of reminder policies. Fresh tiered setups enable recovery notices for important and critical incidents. Upgrades preserve existing settings. Use option 4 in `sun` to change them.
- 升级前请备份配置、凭据和 `/var/lib/security-update-notify`。3.6.0 分级投递记录增加了旧版无法识别的字段。手工回退到 3.5.0 时，请恢复配套状态和旧版 systemd 单元，并移除复查单元与依赖链接。
  Back up the configuration, credentials and `/var/lib/security-update-notify` before upgrading. Version 3.5.0 cannot read the extended tiered delivery records. A manual downgrade requires restoring the matching state and previous systemd units and removing the recheck units and dependency link.

## 3.5.0

### 升级须知 / Upgrade notes

- 可从 3.3.3 直接升级。新安装默认使用分级提醒和简短消息，升级保留已有设置。恢复通知和定期摘要默认关闭。
  Upgrade directly from 3.3.3. Fresh installs use tiered reminders and concise messages. Upgrades preserve existing preferences. Recovery notices and periodic summaries are off by default.
- 升级前请备份配置和凭据。3.5.0 写回配置时会增加 `NOTIFY_RECOVERY` 和 `SUMMARY_DAYS`。即使两项均为 0，3.3.3 也无法读取。手动回退时请一并恢复旧版程序、对应配置和凭据。
  Back up configuration and credentials before upgrading. Version 3.5.0 writes `NOTIFY_RECOVERY` and `SUMMARY_DAYS`. Version 3.3.3 rejects these keys even when both are zero. For a manual downgrade, restore the previous program, configuration and credentials together.
- 本机菜单和日常命令使用已安装的程序。先升级本机程序再使用新命令。程序损坏或缺失时，可显式使用 `sun.sh --rescue` 下载并验证签名后执行救援。
  The menu and routine commands use the installed program. Upgrade it before using new commands. If it is missing or damaged, `sun.sh --rescue` downloads and verifies a signed recovery copy.

### 自动更新与检查 / Automatic updates and checks

- 日常检查和线上安装验证使用 `apt-get -s check` 检查依赖，避免与系统补丁安装争抢锁。APT 按架构识别锁定包，已安装的 hold 包可以满足依赖。
  Routine checks and live installation tests use `apt-get -s check` to avoid competing with package installation for locks. APT checks retain package architecture and recognize installed held dependencies.
- 已有 DNF4 配置且持久启用 `dnf-automatic-install.timer` 时，安装和升级会沿用该定时器，避免彻底卸载后失去自动安装能力。修复 DNF5 仅剩历史备份时重装后无法恢复原策略的问题。
  Hosts with an existing DNF4 configuration and a persistently enabled `dnf-automatic-install.timer` keep that timer across installation and upgrades, so updates can still be installed after purge. DNF5 reinstalls preserve the original policy when only historical backups remain.
- DNF4 将安全公告与实际更新候选匹配，区分已安装内核、锁定更新和不完整的查询。自检同时核实 SUN 定时器已启用且正在运行。检查不完整时不会发送正常通知。
  DNF4 matches advisories to upgrade candidates and distinguishes installed kernels, blocked updates and incomplete queries. Diagnostics verify that the SUN timer is enabled and active. Incomplete checks no longer send an all-clear.

### 状态与提醒 / Status and notifications

- 用 `status`、`status --json` 或菜单 S 查看最近检查、连续失败和分渠道投递记录。支持可读的检查预览，`test --channel telegram` 和 `test --channel feishu` 可单独测试一个目标。
  Use `status`, `status --json` or menu S to inspect recent checks, consecutive failures and per-channel delivery history. Check previews are easier to read. Use `test --channel telegram` or `test --channel feishu` to test one destination.
- 每个接收目标对同一 SUN 版本只提醒一次，长期告警去重期间也能收到新版本提示。恢复通知只发给收到过相应告警的接收人。定时检查按需获取公网 IP。
  Each destination gets one notice per SUN release even when recurring alerts are suppressed. Recovery messages go only to recipients of the original alert. Scheduled checks look up the public IP only when needed.
- 修正重启建议、长消息遗漏版本提示、损坏记录引起的重复摘要、检查时间与结果、单渠道测试错误分类和菜单帮助。测试消息明确标记为模拟并独立去重。
  Corrects reboot advice, missing version notices in long alerts, repeated summaries after history corruption, check timestamps and results, single-channel errors and menu help. Simulated test messages are labeled and deduplicated separately.

### 安装与恢复 / Installation and recovery

- 安装器持锁恢复中断事务后再读取配置，保留未明确修改的渠道、凭据和旧版 Telegram 提醒设置。检测到主配置被并发修改时中止，避免覆盖管理员编辑。
  The installer recovers interrupted transactions under lock before reading configuration. It preserves unchanged channels, credentials and legacy Telegram settings, and stops if an administrator edits the configuration concurrently.
- 配置通知时保留自动更新策略和定时器状态，回滚只涉及通知资源和明确修改的时间设置。即使 SUN 文件回滚失败，也会独立尝试恢复系统自动更新。修复 Fedora 目录别名回滚和无关备份被误删的问题。
  Notification edits preserve automatic update policy and timer state. Rollback covers only notification resources and explicit schedule changes. Restoration of system updates is attempted independently if SUN file recovery fails. Fixes rollback on Fedora directory aliases and protects unrelated backups.
- APT 和 DNF 保留原策略，内容相同时跳过重写和额外备份。DNF 配置保留访问限制，读写统一以 4 MiB 为限。卸载只恢复 SUN 专属备份，保留共享凭据目录权限。
  APT and DNF retain policy baselines and skip redundant writes and backups. DNF configuration retains access restrictions and uses a 4 MiB read/write limit. Purge restores only SUN backups. Shared credential directories retain their permissions.
- 引导脚本保留相对路径、核验版本索引并拒绝隐式降级。内置升级可显式传递 `--allow-best-effort`，仅在实际升级提交后请求发送带自检结果的通知。
  The bootstrap preserves relative paths, validates version manifests and prevents implicit downgrades. Built-in upgrades accept explicit `--allow-best-effort`. Only committed version increases request a notice with the actual self-check result.

### 构建与验证 / Build and verification

- 构建和 CI 统一使用 Go 1.26.12。无法读取差异时运行完整 CI。逐文件检查 Shell 语法，隔离多架构测试状态并校验版本和退出码。支持的历史归档按各自版本核对文件清单。
  Builds and CI use Go 1.26.12. CI runs the full suite when the diff is unavailable, checks each shell script separately and verifies version output and exit status with isolated state on each architecture. Supported historical archives use version-specific file lists.

## 3.3.3

- 修复 APT 周期更新总开关漏检：受管配置明确启用 `APT::Periodic::Enable`，安装提交前检查实际生效的
  总开关；后置管理员配置仍关闭它时回滚安装并保留管理员文件。周期值按 APT 的天数、`always` 和时间单位
  检查，不再把 `true`、`yes`、`on` 当作有效周期。升级和卸载继续识别旧版受管模板，保护原始配置基线。
  Detects a disabled APT periodic master switch, explicitly enables it in the managed policy, and checks
  the effective switch before installation commits. Later administrator overrides cause rollback and remain
  untouched. Interval checks accept APT day counts, `always`, and time units instead of boolean words.
  Older managed templates remain recognizable during upgrade and purge to preserve the original baseline.
  当全部安全源规则均指定固定 codename 时，还会对照本地安全源 InRelease 检测遗留的发行版不匹配；
  含变量、通配符、Allowed-Origins 或宽泛匹配规则时不推断完整来源匹配结果。
  When all security origin rules specify literal codenames, SUN also checks for release mismatches against
  local security InRelease metadata. Variable, wildcard, Allowed-Origins, and broad rules remain outside
  this limited check.
- DNF4 阻塞检测改用实际应用 versionlock 的安全更新候选查询，并比较 RPM 版本覆盖关系，修复锁定的安全
  更新漏报。DNF5 安全公告与更新候选不一致时保留未知状态，不再把空的回退结果当作已恢复并清除等待时长。
  DNF4 blocked-update detection uses versionlock-aware security candidates and RPM version coverage,
  fixing missed locked security updates. Inconsistent DNF5 advisories and candidates remain unknown;
  an empty fallback no longer counts as recovery or clears the pending-update age.
- 安装器在等待依赖确认、预检或隐藏凭据输入时可响应首次终止信号，恢复终端回显并沿正常事务路径回滚，
  不再等待用户额外输入或遗留后台输入读取者。
  Dependency, preflight, and hidden-credential prompts respond to the first termination signal, restore
  terminal echo, and return through normal transaction rollback without waiting for more input or leaving
  a background reader behind.
- 卸载递归清理先验证嵌套隔离项；父目录的删除授权不再覆盖子项的未决状态。中断后重试仍保留 pending、
  旧格式及身份冲突的子项和恢复证据。
  Recursive uninstall cleanup validates nested quarantines independently of their parent's authorization.
  Retrying an interrupted removal preserves pending, legacy, and identity-conflicting child entries and
  their recovery evidence.
- 引导器无条件在空环境中重新执行，不再信任可由调用者伪造的 PID 标记，阻断原始 `BASH_FUNC_*` 环境项
  传入后续 Bash 子进程；文件与管道入口均保留参数和交互输入。
  Bootstrap unconditionally re-executes in an empty environment instead of trusting a caller-controlled
  PID marker, preventing raw `BASH_FUNC_*` entries from reaching later Bash children while preserving
  arguments and interactive input for both file and pipe entrypoints.
- 发布 CI、镜像同步与公网验证统一使用客户端相同的单条 checksum 字节协议，拒绝单空格分隔、额外记录及
  无换行尾随数据，防止发布端接受客户端会拒绝的资产集合。
  Release CI, mirror synchronization, and public verification enforce the clients' exact single-record
  checksum protocol, rejecting single-space separators, extra records, and trailing unterminated data.
- 生命周期测试在一次性 Ubuntu 容器中停用镜像自带的 Docker 周期更新禁用配置，以实测正常自动更新策略；
  产品仍拒绝管理员后置禁用配置并回滚。更新上游已回收的 CentOS Stream 9/10 容器固定摘要。
  Lifecycle fixtures remove the Ubuntu container image's Docker-only periodic-update disablement so
  normal automatic-update policy can be exercised. The product still rejects later administrator
  disablement and rolls back. Refreshes retired CentOS Stream 9/10 image digests.

## 3.3.2

- 构建和 CI 工具链更新为 Go 1.26.10。服务沙箱保留检测其他用户进程所需的 `CAP_SYS_PTRACE`，
  修复已删除可执行文件或库的重启需求漏报，同时继续启用 `NoNewPrivileges` 并限制其他 capability。
  Updates the build and CI toolchain to Go 1.26.10. The service sandbox retains `CAP_SYS_PTRACE` so restart
  checks can inspect processes owned by other users and detect deleted executables or libraries, while
  retaining `NoNewPrivileges` and restricting other capabilities.
- APT 待更新与 hold 检测使用支持新增依赖的模拟，正确识别依赖新 ABI 包的内核元包更新，并减少错误的阻塞告警。
  已确认恢复的告警会标记本轮告警周期结束，使相同问题再次出现时重新通知；不同通知渠道分别保留成功投递记录，
  未知采集结果不会被当作恢复。
  APT pending-update and hold detection now simulates upgrades with new dependencies, correctly identifying
  kernel metapackage updates that require a new ABI package and reducing incorrect blocked-update alerts.
  Confirmed recovery marks the current alert episode as resolved so recurring problems notify again;
  successful delivery records remain separate for each channel, and unknown results do not count as recovery.
- 自升级父进程收到首次终止信号后会等待子安装器完成回滚，避免原先的短暂宽限期强行中断事务恢复；
  再次终止与总运行时限仍能强制结束进程。
  On the first termination signal, the self-upgrade supervisor waits for the child installer to finish
  rollback instead of interrupting recovery after a short grace period. A second termination signal and
  the overall execution timeout still permit forced termination.
- 删除隔离文件前验证其身份并持久化授权状态；删除前持久化失败或身份冲突时保留相关对象和恢复证据，
  后续运行能继续已授权的删除。
  不支持 rename 标志位时，配置恢复的回退路径使用不覆盖移动，保留并发创建的管理员文件与原始配置。
  Quarantined removals validate identity and persist authorization before deleting data; pre-deletion
  persistence failures and identity conflicts retain the affected objects and recovery evidence, and later
  runs can resume authorized deletion. On filesystems without rename
  flag support, configuration-restoration fallbacks use no-overwrite moves to preserve concurrent
  administrator files and the original configuration.
- InRelease 元数据读取上限由 256 KiB 提高至 4 MiB，以兼容正常 Ubuntu 索引并完整检查 Valid-Until。
  引导器和发布验证下载使用 curl 直接写入受大小限制的普通临时文件，
  使中断重试、HTTP 重试和分块超限响应遵守同一下载边界。
  Raises the InRelease metadata limit from 256 KiB to 4 MiB so normal Ubuntu indexes can be read with
  complete Valid-Until checks. Bootstrap and release-verification downloads let curl write
  directly to size-limited regular temporary files, preserving download bounds across interrupted
  transfers, HTTP retries, and oversized chunked responses.
- 无签名 CI 打包改为检出精确提交的无 tag 浅克隆，允许已打 tag 的提交重跑普通 CI，正式发布仍强制签名。
  Debian 11 与 Fedora 44 的生命周期测试分别使用官方归档 HTTPS 源和禁用 zchunk 的测试容器配置，
  修复失效软件源与元数据下载阻塞；不改变用户主机设置或放宽签名、TLS、校验和及过期检查。
  同时更新已被上游移除的 CentOS Stream 容器固定摘要。
  Unsigned CI packaging now uses a shallow, tag-free checkout of the exact commit, allowing ordinary CI
  reruns for already-tagged commits while official releases still require signatures. Debian 11 and
  Fedora 44 lifecycle fixtures use official archive HTTPS sources and disable zchunk respectively to
  avoid unavailable packages and stalled metadata transfers, without changing user hosts or relaxing
  signature, TLS, checksum, or expiry verification.
  Also refreshes the pinned CentOS Stream container digests retired by the upstream registry.

## 3.3.1

- DNF5 安全公告名称在进入任何标准化或通知文本前，现强制要求有效 UTF-8、最多 256 字节且不含控制字符、
  不可打印格式控制或 Unicode 行/段分隔符。畸形仓库输出因此会失败关闭，不再能把伪造的新行、双向文本或
  终端控制序列注入安全更新摘要。
  DNF5 security-advisory names are now required to be valid UTF-8, at most 256 bytes, and free of control
  characters, non-printing format controls, and Unicode line/paragraph separators before any normalization
  or notification rendering. Malformed repository output therefore fails closed instead of injecting forged
  lines, bidirectional text, or terminal controls into security-update summaries.
- 运行时读取配置时先验证父目录为当前特权用户所有、非符号链接且不可由组或其他用户写入，再通过已验证目录
  的固定文件描述符执行 `openat` 与 `O_NOFOLLOW`，阻断不受信目录写入者实施的目录替换、配置删除和旧文件
  回放竞态；父目录完全不存在时仍保持未安装语义。安装器写入 `/etc/logrotate.d` 前也执行同一 root 所有和
  权限信任检查，并在任何安装事务开始前拒绝不安全目录。
  Runtime configuration loading now first requires a non-symlink parent directory owned by the effective
  privileged user and not writable by group or other users, then uses `openat` plus `O_NOFOLLOW` relative to
  that validated directory descriptor. This blocks untrusted directory writers from directory replacement,
  deletion, and stale-file replay races while preserving the uninstalled meaning of a wholly absent parent.
  The installer applies the same root-owner and permission trust check before writing under
  `/etc/logrotate.d`, rejecting an unsafe directory before any installation transaction begins.
- 飞书外部错误脱敏现在对原始、path-escaped 和 query-escaped 凭据变体去重并按最长优先一次替换，避免 App ID
  是 App Secret 前缀时先替换短值而泄露 Secret 后缀。测试用明文 HTTP 例外同时收紧为数值型回环 IP；
  `localhost`、尾点名称和解析到回环的 DNS 名称均不再绕过 HTTPS 要求。
  Feishu external-error redaction now deduplicates raw, path-escaped, and query-escaped credential variants
  and replaces them once in longest-first order, preventing an App ID that prefixes an App Secret from
  exposing the secret suffix. The plaintext HTTP exception used by tests is also limited to numeric loopback
  IP addresses; `localhost`, trailing-dot names, and DNS names that resolve to loopback no longer bypass HTTPS.
- 所有普通 CI 与公开 canary 的 `actions/checkout` 均显式关闭凭据持久化，缩短 GitHub token 在工作区 Git 配置
  中的暴露窗口；发布与镜像工作流原有的固定 revision、只读权限及无凭据检出边界保持不变。
  Every ordinary CI and public-canary `actions/checkout` now explicitly disables credential persistence,
  reducing the GitHub token's exposure in workspace Git configuration while preserving the release and mirror
  workflows' existing pinned-revision, read-only-permission, and credential-free checkout boundaries.

## 3.3.0

- 修复在不实现 `renameat2` 标志位的文件系统上卸载失败并永久卡死的问题。卸载与 `--purge-config` 恢复过去
  无条件依赖 `RENAME_NOREPLACE` 与 `RENAME_EXCHANGE`；OpenZFS 2.2 之前、NFS 及部分 FUSE 后端会返回
  `EINVAL`，此时受管文件已被移入 `.security-update-notify-remove-pending.*` 隔离名，原路径消失，且下一次
  卸载会因检测到该隔离名而硬失败，必须人工清理。现在仅在内核或文件系统拒绝标志位本身（`ENOSYS`、
  `EINVAL`、`EOPNOTSUPP`）时按站点回退：隔离名晋升改用原子的普通 rename，无覆盖发布改用具备同等
  `EEXIST` 语义的 `linkat` 加 unlink，交换恢复改用保留名三步 rename。`EEXIST` 仍是真实结果，绝不触发回退；
  回退中断留下的每个中间态都仍带 restore 前缀，下一次运行照常失败关闭并指向保留文件。
  Fixes an uninstall that failed and then permanently wedged on filesystems that do not implement
  `renameat2` flags. Uninstall and `--purge-config` restore relied unconditionally on `RENAME_NOREPLACE` and
  `RENAME_EXCHANGE`; OpenZFS before 2.2, NFS, and several FUSE backends answer `EINVAL`, by which point the
  managed file had already been moved to a `.security-update-notify-remove-pending.*` quarantine name, its
  original path was gone, and the next uninstall hard-failed on that quarantine and required manual cleanup.
  A per-site fallback now engages only when the kernel or filesystem rejects the flag itself (`ENOSYS`,
  `EINVAL`, `EOPNOTSUPP`): quarantine promotion uses an atomic plain rename, no-overwrite publication uses
  `linkat` plus unlink for the identical `EEXIST` guarantee, and exchange restore uses a reserved-name
  three-step rename. `EEXIST` remains a real result and never selects a fallback, and every intermediate
  state an interrupted fallback can leave still carries a restore prefix, so the next run fails closed and
  names the retained file exactly as before.
- `--purge-config` 不再无条件删除 `/etc/apt/apt.conf.d/52unattended-upgrades-local`。该文件只有 1.1.x 写过，
  1.2 起改写 `52unattended-upgrades-security-update-notify`，因此在首次安装 2.x 或 3.x 的主机上，同名路径
  属于管理员本人。现在仅当其字节与 1.1.x 写入的策略完全一致时才删除；内容不符、非普通文件或不可读一律
  原样保留。
  `--purge-config` no longer removes `/etc/apt/apt.conf.d/52unattended-upgrades-local` unconditionally. Only
  1.1.x ever wrote that file — 1.2 onwards writes `52unattended-upgrades-security-update-notify` — so on a
  host first installed with 2.x or 3.x the same path belongs to the administrator. It is now removed only
  when its bytes exactly match the policy 1.1.x wrote; different contents, a non-regular file, or an
  unreadable entry are left untouched.
- 配置写出现在真正兑现其无损契约。线格式没有转义机制且读取器顺序剥离一层双引号再剥离一层单引号，
  因此首尾恰为一对单引号的值无法表示，此前会被静默改写（`HOST_LABEL` 的 `'x'` 读回为 `x`）。新增
  `Representable` 与 `Canonical`：显式提供的不可表示值在任何主机变更之前以退出码 2 拒绝，而既有配置文件
  中继承的同类值一次性收敛到读取器本就会得到的形式，因此升级不会在事务后期失败。收敛使用单次线性扫描，
  避免最大 4 MiB 的既有配置值通过大量嵌套引号触发二次方级 CPU 与分配开销。
  Configuration writing now genuinely honours its lossless contract. The wire format has no escape mechanism
  and the reader strips one double-quote layer then one single-quote layer, so a value wrapped in a matching
  pair of single quotes cannot be represented and was previously rewritten silently (`'x'` in `HOST_LABEL`
  read back as `x`). New `Representable` and `Canonical` helpers reject an explicitly supplied
  unrepresentable value with exit status 2 before any host mutation, while an equivalent value inherited from
  an existing configuration file converges once to the form the reader would have produced anyway, so an
  upgrade cannot fail late inside the transaction. Convergence is a single linear scan, preventing a maximum
  4 MiB inherited value with many nested quote layers from causing quadratic CPU and allocation cost.
- `--telegram-token-file` 现在与 `--feishu-app-secret-file` 采用同一凭据源文件契约：必须是 root 所有、非
  符号链接、不允许组或其他用户访问、且只有一个硬链接的普通文件。Bot Token 与 App Secret 同为 bearer
  凭据，此前只校验“可读的普通文件”。
  `--telegram-token-file` now enforces the same credential source-file contract as
  `--feishu-app-secret-file`: a root-owned regular file that is not a symlink, forbids group and other
  access, and has exactly one hard link. A Bot Token is a bearer credential exactly like the App Secret, and
  the path was previously validated only as a readable regular file.
- `uninstall --purge-config` 在检测到真实终端时要求输入 `PURGE` 确认，并新增 `--yes`/`-y` 跳过。确认仅在
  stdin 与 stderr 同为 TTY 时出现，因此现有非交互自动化无需新增参数即可继续工作，`curl | bash` 引导路径
  也不会把剩余脚本当作应答读走；交互菜单已自行要求过该 token，故显式传入 `--yes`。
  `uninstall --purge-config` now requires the exact token `PURGE` when a real terminal is present, with a
  new `--yes`/`-y` bypass. The prompt appears only when both stdin and stderr are TTYs, so existing
  non-interactive automation keeps working without a new argument and the `curl | bash` bootstrap path
  cannot consume the remaining script as its answer. The interactive menu already requires that token
  itself and therefore passes `--yes` explicitly.
- Telegram 请求构造失败的错误改为经过与其它失败相同的脱敏路径。该错误为 `*url.Error`，其 URL 路径中嵌有
  bot token；虽然经校验的 API base 与 token 正则使该分支不可达，它是该文件里唯一未脱敏的返回。
  A Telegram request-construction error now goes through the same redaction as every other surfaced
  failure. That error is a `*url.Error` whose URL path embeds the bot token; the branch is unreachable given
  the validated API base and the token pattern, but it was the only unredacted return in that file.
- 构建工具链从 go1.26.5 升级到 go1.26.6，修复标准库 `net/url`、`crypto/tls`、`encoding/asn1` 与 `net/http`
  的四项已知漏洞（GO-2026-6218、GO-2026-6090、GO-2026-5972、GO-2026-5026）。这些包承载 SUN 的全部出站
  HTTPS 与发布信任路径，`govulncheck` 现已清零。
  Upgrades the build toolchain from go1.26.5 to go1.26.6, clearing four known standard-library
  vulnerabilities in `net/url`, `crypto/tls`, `encoding/asn1`, and `net/http` (GO-2026-6218, GO-2026-6090,
  GO-2026-5972, GO-2026-5026). Those packages carry SUN's entire outbound HTTPS and release-trust path, and
  `govulncheck` is now clean.
- 文档补齐三处与实现不符或缺失的说明：SUN 自身的出站 HTTPS 不使用 `HTTP_PROXY`/`HTTPS_PROXY`（代理变量
  仅传递给包管理器等子进程），升级备份中含 `TELEGRAM_BOT_TOKEN` 副本且普通卸载会保留，以及
  `--verify-signature off` 之后仅剩同源 `.sha256` 的实际影响范围。
  Documentation now states three behaviours that were missing or misleading: SUN's own outbound HTTPS does
  not use `HTTP_PROXY`/`HTTPS_PROXY` (proxy variables are forwarded only to package-manager and similar
  child processes), upgrade backups contain a copy of `TELEGRAM_BOT_TOKEN` that an ordinary uninstall
  retains, and the real blast radius of `--verify-signature off`, which leaves only a same-origin `.sha256`.

## 3.2.1

- 修复卸载后遗留 SUN systemd timer 状态的问题：普通卸载和 `--purge-config` 现在都会在停止 timer 后，
  通过 no-follow、目录句柄与持久化同步删除精确的 SUN 持久/runtime enablement 链接及
  `/var/lib/systemd/timers/stamp-security-update-notify.timer`。系统总线不可用时仍会清理这些受管路径；目标被
  管理员替换的同名链接与其他 timer 的时间戳保持不变；同名 stamp 只有在它是当前特权进程所有、禁止
  group/other write 且仅有一个硬链接的普通文件时才会删除，异常类型或元数据会保留并失败关闭。单元、真实
  PTY 生命周期和公开 systemd canary 均新增卸载后无残留断言，中英文运维文档也列明 systemd 自动生成的路径
  与保留边界。
  Fixes SUN systemd timer state left behind after uninstall. Both ordinary uninstall and `--purge-config` now
  remove the exact persistent/runtime SUN enablement links and
  `/var/lib/systemd/timers/stamp-security-update-notify.timer` after stopping the timer, using no-follow directory
  handles and durable synchronization. Managed paths are still cleaned when the systemd bus is unavailable;
  administrator-replaced same-name links and timestamps for other timers are preserved. A same-name stamp is
  removed only when it is a regular file owned by the current privileged process, forbids group/other write, and
  has exactly one hard link; unexpected types or metadata are retained with a fail-closed error. Unit, real-PTY
  lifecycle, and public systemd canary coverage now assert a residue-free uninstall, and the bilingual operations
  guide documents the systemd-generated paths and preservation boundary.

## 3.2.0

- 新增仅供人工终端使用的显式 `security-update-notify menu` 与安装后短入口 `sudo sun`，同时保留裸
  `security-update-notify` 等同 `run` 的既有自动化契约，并将 systemd service 改为显式调用 `run`。菜单要求
  root 且三个标准流均为真实 TTY，提供预览、立即检查、诊断、通知配置/测试、版本检查、升级和卸载；普通动作
  成功后继续、失败透传原退出码，配置、升级和卸载一旦分发即退出。EOF 取消、信号终止和分层确认不会绕过
  现有锁与事务语义。
  Adds an explicit `security-update-notify menu` for human-operated terminals and the installed `sudo sun`
  shortcut while preserving the established automation contract in which a bare `security-update-notify`
  means `run`; the systemd service now invokes `run` explicitly. The menu requires root and real TTYs on all
  three standard streams and provides preview, run-now, doctor, notification configuration/testing, release
  checks, upgrade, and uninstall. Successful routine actions continue, failures preserve their original exit
  status, and configuration, upgrade, and uninstall exit once dispatched. EOF cancellation, signal termination,
  and layered confirmations retain the existing lock and transaction semantics.
- 安装器仅在 `/usr/local/sbin/sun` 不存在时创建指向 `security-update-notify` 的相对链接，并复用这一精确
  链接；其他文件、目录或链接会原样保留并产生可见警告，但不阻断核心安装。卸载时只删除当时仍指向该精确
  相对目标的链接。
  单元测试覆盖别名冲突、root/TTY 拒绝、固定动作分发和退出码传播；真实 controlling-PTY 生命周期场景覆盖
  裸命令兼容、TTY 拒绝、双语菜单、空行与 EOF、确认取消、通知配置、回滚和卸载。
  Creates the relative `/usr/local/sbin/sun -> security-update-notify` link only when the alias path is absent
  and reuses that exact link. Other files, directories, or links are preserved with a visible warning without
  blocking core installation, and uninstall removes only a relative link that still has this exact target.
  Unit tests cover alias conflicts, root/TTY refusal, fixed action dispatch, and exit propagation. Real
  controlling-PTY lifecycle scenarios cover bare-command compatibility, TTY refusal, both menu languages,
  blank input and EOF, confirmation cancellation, notification configuration, rollback, and uninstall.
- 加固卸载删除的崩溃恢复与持久性：经验证的目标先进入未授权删除的 pending 隔离名，完成 inode、类型、
  所有权和文件元数据复验后才提升为绑定稳定身份与删除模式的 owned 隔离名；只有实际目录句柄仍指向 root
  所有且禁止 group/other write 的父目录时，可信私有恢复才会清理身份仍匹配的 owned 项，无法证明归属的
  pending、旧格式隔离项或权限已放宽父目录中的遗留项会保留并要求人工核验。`/var/log` 共享父
  目录中的任何遗留隔离项都保留并失败关闭，避免把可伪造名称当作跨进程所有权证明；没有遗留项时本次正常
  日志删除不受影响。每层目录的隔离、递归删除和最终删除都同步实际父目录并合并同步/关闭错误，避免掉电后
  把未持久状态误报为已完成；五架构交叉编译与崩溃点测试覆盖这一恢复协议。
  Hardens crash recovery and durability for uninstall removals. A validated target first enters an unowned
  pending quarantine name and is promoted to an owned name bound to stable identity and removal mode only
  after inode, type, ownership, and file-metadata revalidation. Trusted private recovery cleans an identity-
  matching owned entry only when the opened parent descriptor still identifies a root-owned directory that
  forbids group/other write. Unprovable pending and legacy quarantines, and artifacts beneath a parent whose
  permissions were widened, are retained for manual inspection. Every retained quarantine in the shared
  `/var/log` parent remains in place and fails closed, so a
  forgeable name cannot become cross-process proof of ownership; normal log deletion in a run with no retained
  quarantine is unaffected. Quarantine, recursive removal, and final deletion sync the actual parent directory
  at every level and join sync/close errors, preventing a power loss from turning an unpersisted state into
  reported success. Five-architecture compilation and crash-point tests cover the recovery protocol.
- 收紧引导菜单和 root 本地验证门禁：`sun.sh` 将每行终端输入限制为 1 KiB，超限时排空整行后重新提示，
  并在 EOF 时可靠取消；卸载分别要求精确输入 `YES` 或 `PURGE`，可能发送通知的动作也要求显式确认。
  root 维护者复制工作树运行无特权 runtime-lock 测试时，会以 `pwd -P` 固定源码根目录并用 `realpath -e`
  逐个复验待复制文件，拒绝经符号链接祖先逃出源码根目录的条目；可执行回归测试覆盖超长输入和路径逃逸。
  Tightens the bootstrap menu and the root local-validation gate. `sun.sh` limits each terminal input line to
  1 KiB, drains an oversized line before prompting again, and cancels reliably on EOF. Uninstall requires an
  exact `YES` or `PURGE` as appropriate, while actions that may send notifications require explicit
  confirmation. When a root maintainer copies the worktree to run the runtime-lock test unprivileged, the gate
  anchors the source root with `pwd -P`, revalidates each candidate with `realpath -e`, and rejects entries that
  escape the source root through a symlinked ancestor. Executable regressions cover oversized input and path
  escape.
- 刷新已从上游 registry 移除的 CentOS Stream 9/10 固定容器摘要，继续使用不可变多架构 OCI index 运行
  best-effort RPM 生命周期门禁，避免 fresh CI runner 在进入产品测试前因旧摘要不可解析而失败。
  Refreshes the pinned CentOS Stream 9/10 container digests removed by the upstream registry while retaining
  immutable multi-architecture OCI indexes for the best-effort RPM lifecycle gate, preventing fresh CI runners
  from failing on an unresolvable stale digest before product tests begin.

## 3.1.6

- 为安装、配置和升级增加可持久恢复的事务日志：在停止现有 unit 或改写受管路径前保存完整回滚状态，普通错误、取消及首次终止信号会等待回滚完成；异常中断后，下一次安装只会恢复经完整校验且明确标记为安全的事务。若中断发生在包管理器状态尚未可信捕获的阶段，安装器会保留事务与私密凭据恢复材料，并让后续安装和卸载在产生 systemd 或文件副作用前失败关闭，要求管理员检查并完成人工恢复。
  Adds durable transaction recovery to installation, configuration, and upgrade. Complete rollback state is persisted before an existing unit is stopped or a managed path is changed, and ordinary errors, cancellation, or the first termination signal wait for rollback to finish. After an abrupt interruption, the next install restores only a fully validated transaction explicitly marked safe. If interruption occurs before package-manager state has been captured reliably, the installer retains the journal and private credential recovery material, and later install or uninstall attempts fail closed before systemd or filesystem side effects until an administrator inspects and completes recovery.
- 收紧特权运行和自升级的信任边界：root 生产进程忽略仅供隔离测试使用的 API、配置、凭据、状态、锁、日志及后端路径环境覆盖；安装器子进程只有通过重新绑定到规范锁 inode 并验证 flock 能力的继承描述符，才能复用父进程持有的运行锁。Go 自升级删除 SHA-256-only 逃生路径，始终要求可信系统路径中的 `gpg`、归档签名、内置公钥和固定指纹；引导安装与特权自升级均忽略调用者的 `TMPDIR`，只在逐级 no-follow 验证的 root 所有系统临时目录中创建私有工作区。
  Tightens privileged runtime and self-upgrade trust boundaries. Root production processes ignore API, configuration, credential, state, lock, log, and backend-path environment overrides reserved for isolated tests. Installer child processes may reuse the parent's runtime lock only through an inherited descriptor rebound to the canonical lock inode and validated for flock capability. Go self-upgrade removes the SHA-256-only escape path and always requires `gpg` from the trusted system path, the archive signature, the embedded public key, and the pinned fingerprint. Bootstrap installation and privileged self-upgrade also ignore the caller's `TMPDIR` and create private workspaces only beneath a root-owned system temporary hierarchy validated component by component without following symlinks.
- 加固发布准备与 CI 供应链：显式正式发布模式现在自动要求签名，不能因未指定签名参数而生成无签名正式产物；发布源漂移检查扩展到 `build/`、Dependabot 配置和 live-canary workflow，避免在打包期间漏过相关输入变化。生命周期 CI 使用的 Linux 容器镜像同时固定 tag 与 SHA-256 digest，减少上游可变标签导致的未审阅环境漂移。
  Hardens release preparation and the CI supply chain. Explicit official-release mode now requires signing automatically, preventing unsigned official artifacts when no signing mode was supplied. Release-source drift checks now include `build/`, Dependabot configuration, and the live-canary workflow so related input changes cannot be overlooked during packaging. Linux container images used by lifecycle CI are pinned by both tag and SHA-256 digest, reducing unreviewed environment drift from mutable upstream tags.
- 修复自动更新 watchdog 对 systemd timer 状态的判断：timer 已启用但未处于 active 状态时现在会明确告警，`ActiveState` 查询失败或返回空值时标记为无法可靠确认，而不再视为健康；active 且尚无成功运行或触发历史的 timer 仍按等待首次运行处理。
  Fixes automatic-update watchdog handling of systemd timer state. A timer that is enabled but not active now raises an explicit alert, while a failed or empty `ActiveState` query is treated as indeterminate rather than healthy. An active timer without successful-run or trigger history continues to be treated as waiting for its first run.

## 3.1.5

- 将补丁积压、整机重启和服务重启的持续时间改为 `Present`、`Absent`、`Unknown` 三态观测：只有明确不存在才清除 `first_seen`，命令失败或输出不完整会保留既有时间且本轮不触发陈旧告警。APT 待装统计现在只采信候选版本的 Debian/Ubuntu security 或 ESM 来源，不再把 `debian-security-support`、`libmodsecurity3` 等普通包名误判为安全更新；DNF 仓库故障仅匹配有上下文的 GPG/TLS 诊断，有效 DNF5 JSON 和 `gnutls`、`rustls`、`detached-signature` 等包名不再触发签名故障。
  Changes patch-backlog, host-reboot, and service-restart age tracking to explicit `Present`, `Absent`, and `Unknown` observations: only confirmed absence clears `first_seen`, while command failures or incomplete output preserve the prior timestamp and cannot trigger a stale alert in that run. APT pending counts now trust only Debian/Ubuntu security or ESM origins on the candidate version, avoiding false positives from ordinary package names such as `debian-security-support` and `libmodsecurity3`. DNF repository failures now require contextual GPG/TLS diagnostics, so valid DNF5 JSON and package names such as `gnutls`, `rustls`, or `detached-signature` cannot become signature failures.
- 将每个通知渠道的去重状态绑定到稳定接收目标，同时保持既有 11 字段告警哈希逐字节不变。Telegram 使用 bot 数字身份与 Chat ID，飞书使用 App ID 与 `open_id`，磁盘只保存域分离 SHA-256；安装器在新配置可见前为接收目标变更写入可回滚的无身份 pending 标记，失败发送不推进目标，成功发送以偏向重发的提交顺序落盘。旧状态缺少目标指纹时不会在升级后全量重发。HTTP 408 现在是临时故障：只读 Telegram/飞书请求可有界重试，会产生副作用的消息请求不立即重试；Telegram 429 遵循并封顶服务端 `parameters.retry_after`。`doctor` 也会明确显示 `OK`、`SKIP` 或 `UNKNOWN`，不再把未执行或无法确认的检查显示为成功。
  Binds each channel's deduplication state to its stable delivery target while keeping the existing 11-field alert hash byte-for-byte unchanged. Telegram uses the numeric bot identity plus Chat ID and Feishu uses App ID plus `open_id`; only a domain-separated SHA-256 is stored. Before a new configuration becomes visible, recipient changes made through the installer create a rollback-protected, identity-free pending marker; failed sends do not advance the target, and successful sends commit in a resend-biased order. Legacy state without a target fingerprint does not cause a fleet-wide resend after upgrade. HTTP 408 is now temporary: read-only Telegram/Feishu operations may retry within bounds, while side-effecting message requests do not retry immediately; Telegram 429 honors a capped server `parameters.retry_after`. `doctor` now reports `OK`, `SKIP`, or `UNKNOWN` explicitly instead of presenting skipped or indeterminate checks as successful.
- 在不改变包、导出 API 或事务顺序的前提下，按职责拆分安装器系统集成与 RootFS、交互安装 CLI、卸载/恢复四个超过 1,300 行的核心文件；新生产文件分别聚焦 systemd、APT/DNF policy、安装文件、参数/向导/预检/提示、路径校验、原子文件、xattr 和删除事务，原四个实现文件及其拆分文件均不超过 500 行。
  Splits the four core files over 1,300 lines for installer system integration and RootFS, the interactive install CLI, and uninstall/recovery into responsibility-focused same-package files without changing package boundaries, exported APIs, or transaction ordering. The resulting production files separately own systemd, APT/DNF policy, installed files, arguments/wizard/preflight/prompts, path validation, atomic files, xattrs, and removal transactions; each original implementation file and its extracted files is now below 500 lines.

## 3.1.4

- 修复 v3.1.3 公网 canary 暴露的 Ubuntu 安装兼容性回归：本次 canary 使用的 GitHub 托管 Ubuntu 22.04/24.04 runner 映像中，`/var/log` 由 root 所有但允许组写，v3.1.2 引入的通用特权目录检查因此在安装日志文件前错误拒绝系统。安装器和运行时现在只对固定 `/var/log` 共享父目录允许组写，仍拒绝非 root、符号链接、非目录和任何 other-write；日志叶文件继续以 no-follow 打开，并强制 root 所有、不可组/其他写且只有一个硬链接。其他特权目录仍拒绝全部组/其他写权限。
  Fixes an Ubuntu installation compatibility regression exposed by the v3.1.3 public canary: on the GitHub-hosted Ubuntu 22.04/24.04 runner images used by that canary, `/var/log` is root-owned but group-writable, so the generic privileged-directory check introduced in v3.1.2 incorrectly rejected it before creating the log. The installer and runtime now allow group write only for the fixed shared `/var/log` parent while still rejecting non-root ownership, symlinks, non-directories, and any other-write permission. The log leaf remains opened no-follow and must be root-owned, non-group/other-writable, and single-linked. Every other privileged directory retains the strict no-group/other-write policy.

## 3.1.3

- 修复 v3.1.2 发布后发现的镜像部署兼容性问题：生产 SSH 身份由 forced-command `rrsync` 限制，不能执行该版本新工作流尝试启动的远端 Bash 锁协议。部署恢复为仅使用 `rrsync` 的单文件延迟替换，由仓库级全局 concurrency 串行写入；稳定 `sun.sh` 公网回读成功后才最后更新 `latest.json`。文档不再承诺两个稳定文件构成远端事务，并明确后半段失败时须从 `main` 幂等重跑。
  Fixes a mirror-deployment compatibility issue discovered after v3.1.2: the production SSH identity is constrained by forced-command `rrsync` and cannot start the remote Bash lock protocol attempted by that release's new workflow. Deployment now uses only single-file delayed `rrsync` replacements serialized by repository-wide concurrency, updating `latest.json` last only after the stable `sun.sh` passes public read-back. The documentation no longer claims that the two stable files form a remote transaction and requires an idempotent rerun from `main` after a second-phase failure.

## 3.1.2

- 加固本地发布事务：打包前后对发布源内容及精确 HEAD/tag 身份生成并复验指纹，签名前和签名后均拒绝并发源码漂移；同一输出目录的最终提交通过目录 inode 独占锁串行化，避免并发打包的备份/回滚互相删除或拼接四件产物。普通错误会尝试回滚，恢复不完整时保留证据并让后续打包失败关闭；文档明确多文件集合不承诺崩溃原子性，只在命令成功返回且无恢复目录后可供未加锁读取者使用。
  Hardens local release transactions: release-source bytes and exact HEAD/tag identity are fingerprinted and revalidated around packaging and signing, rejecting concurrent source drift both before and after signing. Final commits to the same output directory are serialized with an exclusive lock on the directory inode, preventing concurrent packagers from deleting each other's backups or mixing the four assets. Ordinary failures attempt rollback; incomplete recovery retains evidence and blocks later packaging. The multi-file set does not promise crash atomicity and is usable by unlocked readers only after successful return with no recovery directory.
- 收紧下载、归档与验签边界：完整发布资产集先暂存再提交，失败恢复旧集合；checksum、公钥和签名验证绑定同一已打开 inode。gzip 多成员、tar 尾随数据、特殊条目、路径替换和资源超限均失败关闭；所有 GPG 路径要求唯一 `GOODSIG + VALIDSIG`、固定 primary fingerprint，并拒绝多签名、过期、撤销和错误签名结果。
  Tightens download, archive, and signature boundaries: complete release sets are staged before commit and failures restore the previous set, while checksum, public-key, and signature verification stay bound to the same opened inode. Concatenated gzip members, trailing tar data, special entries, path replacement, and resource-limit violations fail closed. Every GPG path now requires one `GOODSIG + VALIDSIG` bound to the pinned primary fingerprint and rejects multiple, expired, revoked, or otherwise bad signature outcomes.
- 加固安装、升级与卸载事务：特权路径使用目录句柄和 no-follow 操作，复验 inode、所有权、权限、硬链接、xattr 及并发替换；配置、凭据、APT/DNF 基线、systemd unit/timer 状态和失败回滚保持同一事务语义。`os-release` 允许权限受保护的硬链接以兼容不可变镜像，但仍拒绝非 root、可写、非普通或超限对象。部分 Oracle Linux 8 厂商镜像的 `/etc/dnf` 默认为 `root:root 0775`，管理员须确认路径后收紧到 `0755`；测试只模拟该精确前置条件，不放宽生产信任边界。
  Hardens install, upgrade, and uninstall transactions: privileged paths use directory handles and no-follow operations with inode, ownership, permission, hard-link, xattr, and concurrent-replacement checks. Configuration, credentials, APT/DNF baselines, systemd unit/timer state, and failure rollback now share one transactional contract. Protected hard-linked `os-release` files remain compatible with immutable images while non-root-owned, writable, non-regular, or oversized objects are rejected. Some Oracle Linux 8 vendor images default `/etc/dnf` to `root:root 0775`; administrators must verify the path and tighten it to `0755`, while tests model only that exact prerequisite without weakening the production trust boundary.
- 固定所有特权外部命令的搜索路径并净化继承环境，限制 stdout/stderr 和执行时间；context 取消及 `SIGHUP/SIGINT/SIGTERM` 会清理完整进程组，隐藏输入同时恢复终端回显。容器 mock 变量只有在 `/.dockerenv`、`SUN_CONTAINER_TEST=1`、只读 `/src` 和受信命令目录全部成立时才可继承。
  Fixes privileged command lookup to a trusted path with a sanitized inherited environment, bounded stdout/stderr, and explicit timeouts. Context cancellation and `SIGHUP/SIGINT/SIGTERM` clean complete process groups, while hidden input restores terminal echo. Container fixture variables are inherited only when `/.dockerenv`, `SUN_CONTAINER_TEST=1`, a read-only `/src`, and a trusted command directory all hold.
- 收紧运行时输入与展示：本地、远端和缓存版本必须是有界规范版本；命令输出、错误、主机信息及 CLI 参数在展示前清除终端控制和双向文本控制字符。失败的 APT journal 查询不再参与签名故障分类，Ubuntu 20.04 ESM 也只有在探测完整成功时才采信。
  Tightens runtime input and display handling: local, remote, and cached versions must be bounded canonical identities, while command output, errors, host data, and CLI arguments have terminal and bidirectional controls removed before display. Failed APT journal queries no longer influence signature-failure classification, and Ubuntu 20.04 ESM status is trusted only after a complete successful probe.
- 稳定镜像发布在同一远端锁内快照旧 `sun.sh` 与 `latest.json`；公网回读失败、控制通道 EOF、超时、信号或显式 `ABORT` 会恢复二者，只有最终 `RELEASE` 才提交并清除备份。CI 直接模拟提交、中止、EOF 和首次发布四种协议状态。
  Stable mirror publication now snapshots the previous `sun.sh` and `latest.json` under the same remote lock. Public read-back failure, control-channel EOF, timeout, signal, or explicit `ABORT` restores both files; only final `RELEASE` commits and removes the backups. CI directly simulates commit, abort, EOF, and first-publication protocol states.
- 收紧通知发送的重试语义以避免重复告警：Telegram `sendMessage` 及飞书消息 POST 只在服务端明确限流时立即重试；传输中断、5xx、响应截断或非法响应改为返回临时失败，留待下一轮调度处理。只读 Telegram `getMe` 仍会对网络错误、429 和 5xx 做有界重试。
  Narrows notification-send retries to avoid duplicate alerts: Telegram `sendMessage` and Feishu message POST retry immediately only when the server explicitly rate-limits the request; transport failures, 5xx responses, truncated responses, and invalid responses now return temporary failure for a later scheduled run. Read-only Telegram `getMe` still performs bounded retries for network errors, 429, and 5xx responses.
- 修复普通用户自升级的语言降级：未显式给出 `--lang` 时不再把无权读取 root-only 配置后得到的默认中文固化并传过 sudo，而由 root 子进程重新预读安装语言；显式语言仍原样保留。文档同时明确普通用户运行 `check-upgrade` 时需要显式 `--lang` 才能匹配 root-only 配置。
  Fixes language fallback during unprivileged self-upgrade: when `--lang` is omitted, the default Chinese produced after an unreadable root-only config is no longer frozen and passed through sudo; the root child pre-reads the installed language again, while an explicit language remains unchanged. Documentation also states that an unprivileged `check-upgrade` needs an explicit `--lang` to match the root-only configuration.
- 收紧首次安装和公网 canary 的特权边界：`sun.sh` 强制 Bash `-p`，在读取脚本前禁止 `BASH_ENV` 和导出函数注入，再清除别名及非白名单环境，Python 辅助器使用隔离模式，并拒绝不唯一的有效归档签名；canary 不再卸载宿主机预先存在的 SUN，且在执行已验签发布载荷前移除 GitHub 令牌。
  Tightens privileged first-install and public-canary boundaries: `sun.sh` requires Bash `-p` so `BASH_ENV` and exported functions cannot inject code before the script is read, then removes aliases and non-allowlisted environment variables, runs Python helpers in isolated mode, and rejects a non-unique valid archive signature; the canary no longer uninstalls a pre-existing host installation and drops its GitHub token before executing verified release payloads.
- 加固无部署权限的 Release 验证：公开资产经 HTTPS 流式双重限流下载，不再由无大小上限的 `gh release download` 先落盘；验签后的多架构版本探针在空环境、固定 PATH、超时及 4 KiB 输出上限内执行，并要求输出逐字节等于唯一预期行。持有 `release-mirror` Environment 的全新 runner 会从头复验资产但不执行发布载荷。
  Hardens unprivileged Release verification: public assets use streaming HTTPS downloads with two independent byte limits instead of being written first by an unbounded `gh release download`; authenticated multi-architecture version probes run with an empty environment, fixed PATH, timeout, and 4 KiB output cap, and their output must byte-match exactly one expected line. A fresh runner holding the `release-mirror` Environment revalidates the assets from scratch without executing release payloads.

## 3.1.1

- 精简中英文 README，使其只承担项目介绍、快速安装、支持矩阵、常用操作、核心配置和安全保证；高保障安装、自动化部署、运维恢复、安全模型、开发和发布细节拆分到双语专题文档。签名发布归档同步纳入完整 `docs/` 文档集，保证归档内 README 的相对链接可用，高保障安装命令仍由真实 GPG 正负向测试直接验证。
  Streamlines both READMEs around the project overview, quick install, compatibility matrix, common operations, core configuration, and security guarantees. High-assurance installation, automation, operations/recovery, the security model, development, and release details move into focused bilingual guides. The signed release archive now includes the complete `docs/` set so README-relative links work after extraction, while real-GPG positive and negative tests continue to execute the documented high-assurance install command directly.
- 将受保护分支 CI 分为文档快速门禁与完整实现门禁，并通过稳定的 `ci-gate` 聚合结果：纯 `.env.example`、CHANGELOG、README 和 `docs/` 改动不再重复运行全部 Linux 生命周期矩阵，源码、构建脚本、workflow 与发布输入仍执行完整门禁；兼容容器若在预期的晚期失败注入前退出，现在会输出被隐藏的真实安装诊断。
  Splits protected-branch CI into a documentation fast path and the full implementation gate, with a stable `ci-gate` result: changes limited to `.env.example`, CHANGELOG, README, and `docs/` no longer rerun the entire Linux lifecycle matrix, while source, build-script, workflow, and release-input changes retain the full gates. Compatibility containers now print the previously hidden installer diagnostics when they exit before the expected late-failure injection.
- 同步 3.1.x 文档与当前实现：补齐分级 Linux/DNF5 与并发恢复不变量，明确未列 `ID_LIKE` 衍生版的强制 doctor 回滚门禁、Ubuntu 20.04 `esm-infra` 自动识别及不应整体关闭 EOL 检查，并使本地构建命令与 CI 的 ShellCheck info、静态分析和 75% atomic coverage 门槛一致。
  Synchronizes the 3.1.x documentation with the implementation: tiered Linux/DNF5 and concurrent-restore invariants, the mandatory rollback-producing doctor gate for unlisted `ID_LIKE` derivatives, automatic Ubuntu 20.04 `esm-infra` recognition without disabling all EOL checks, and local build commands aligned with CI's ShellCheck info severity, static analysis, and 75% atomic-coverage gate.
- 修正公网发布 canary 对 APT purge 基线的判断：安装前 `20auto-upgrades` 不存在时，若保留的 `unattended-upgrades` 依赖创建了受信任的 vendor 默认配置，canary 现在要求 purge 精确恢复该稳定备份；只有缺失标记时仍要求文件被删除，其他备份、标记或 proof 组合失败关闭。
  Fixes the public-release canary's APT purge baseline: when `20auto-upgrades` was initially absent but the retained `unattended-upgrades` dependency created a trusted vendor default, the canary now requires purge to restore that stable backup exactly. An absence marker still requires removal, while every other backup, marker, or proof combination fails closed.
- 公网 canary 的只读 `apt-get check` 现在会最多等待 300 秒 dpkg 锁，并受 330 秒外层超时限制，避免将托管 runner 上刚启动的 `unattended-upgr` 竞争误报为包状态损坏；dpkg audit 仍保持原有 60 秒上限，实际依赖错误、锁超时和 audit 异常仍失败关闭。
  The public canary's read-only `apt-get check` now waits up to 300 seconds for the dpkg lock under a 330-second outer timeout, avoiding a false package-state regression when `unattended-upgr` has just started on a hosted runner. The dpkg audit retains its 60-second bound, and real dependency failures, lock timeouts, and audit findings still fail closed.

## 3.1.0

- 扩大并分级 Linux 支持矩阵：正式支持 Debian 12/13、Ubuntu 22.04/24.04/26.04、RHEL-compatible 8/9/10（Rocky/AlmaLinux 实测）及 Fedora 43/44；Debian 11、Ubuntu 20.04、CentOS Stream 9/10、Oracle Linux 8/9/10、CloudLinux 8/9/10 和 Amazon Linux 2023 进入显式 opt-in 的尽力支持。未知 `ID_LIKE` 衍生版只会在任何安装副作用前明确探测出 apt 或 DNF4/DNF5 且完整安装后 doctor 通过时接受，模糊或冲突 ancestry 失败关闭。
  Expands and tiers Linux compatibility: Debian 12/13, Ubuntu 22.04/24.04/26.04, RHEL-compatible 8/9/10 (lifecycle-tested on Rocky/AlmaLinux), and Fedora 43/44 are officially supported. Debian 11, Ubuntu 20.04, CentOS Stream 9/10, Oracle Linux 8/9/10, CloudLinux 8/9/10, and Amazon Linux 2023 require explicit best-effort opt-in. An unlisted `ID_LIKE` derivative is accepted only when apt or the installed DNF4/DNF5 generation is established before any installation side effect and the mandatory post-install doctor succeeds; ambiguous or conflicting ancestry fails closed.
- 新增完整 DNF5 后端：使用原生 automatic timer、JSON 安全公告、事务候选交集、`check-upgrade` 退出码 100、restart probes，以及不改写持久配置的 versionlock/exclude 绕过查询；DNF4 同时覆盖 EL10 极简系统、四种互斥 automatic timer 和 Amazon Linux 包名差异。软件源、EOL、被锁定安全包、待安装补丁及 doctor/watchdog 逻辑按发行版 profile 统一处理。
  Adds a complete DNF5 backend with the native automatic timer, JSON security advisories, transaction-candidate intersection, `check-upgrade` exit code 100, restart probes, and per-query versionlock/exclude bypass without persistent DNF changes. DNF4 now also covers EL10 minimal systems, all four mutually exclusive automatic timers, and Amazon Linux package naming. Repository health, EOL, blocked security packages, pending updates, doctor, and watchdog behavior are driven by the shared distribution profile.
- 加固 APT/DNF 配置所有权和回滚：在包管理器写入前记录原始缺失状态，用内容绑定的 SHA-256 proof 区分依赖包创建的 vendor 默认配置，迁移旧 schema/备份命名，并在来源、内容或 timer 状态无法证明时保留现场而非猜测。`/usr/lib/os-release` 只在规范路径确实不存在时回退，权限、I/O 或解析异常不再被另一份文件掩盖。
  Hardens APT/DNF configuration ownership and rollback: original absence is recorded before package-manager writes, content-bound SHA-256 proofs distinguish vendor defaults created by retained dependencies, old schema/backup names are migrated, and unverifiable provenance, content, or timer state preserves evidence instead of guessing. `/usr/lib/os-release` is now a fallback only when the canonical path is truly absent, so permission, I/O, or parse failures cannot be hidden by a second file.
- 重写 purge 恢复的文件系统边界：目录句柄配合 `openat`/`O_NOFOLLOW` 固定路径，快照内容、inode、mode、uid/gid、mtime 和 xattr，并通过 `RENAME_NOREPLACE`/`RENAME_EXCHANGE`、复验和 `.restore`/`.purge`/`.conflict` 证据避免覆盖或删除管理员并发创建的文件。正常返回的冲突会失败关闭；SIGKILL、内核崩溃或掉电中间点仍不承诺事务原子性，文档要求异常中断后先检查保留证据再重试。
  Reworks purge restoration at the filesystem boundary: directory handles plus `openat`/`O_NOFOLLOW` bind paths, snapshots retain content, inode, mode, uid/gid, mtime, and xattrs, and `RENAME_NOREPLACE`/`RENAME_EXCHANGE`, revalidation, and `.restore`/`.purge`/`.conflict` evidence prevent overwriting or deleting administrator-created concurrent files. Normally returned conflicts fail closed; transactional atomicity across SIGKILL, kernel crashes, or power loss remains explicitly out of scope, and the documentation requires inspecting retained evidence before retrying an interrupted purge.
- 扩大持续验证：五个正式 APT 版本各跑 schema-3、失败回滚/purge 和 PTY 通知生命周期；八个正式 RPM 镜像及八个尽力支持镜像使用实际打包产物验证依赖、安装、升级和卸载；Fedora 43/44 使用本地构造安全公告验证 DNF5 versionlock；amd64、arm64、386、ppc64le、s390x 均实际执行恢复 syscall。ShellCheck 提升到 info 级别，并修复会让 DNF5 门禁假绿或因 `pipefail`/SIGPIPE 偶发退出 141 的断言。
  Expands continuous verification: every official APT version runs schema-3 migration, failed-upgrade rollback/purge, and PTY notification lifecycles; eight official RPM images and eight best-effort images exercise dependencies, installation, upgrade, and uninstall with the packaged runtime; Fedora 43/44 use a locally built security advisory to verify DNF5 versionlock behavior; and restore syscalls execute on amd64, arm64, 386, ppc64le, and s390x. ShellCheck now runs at info severity, and the DNF5 assertions that could pass falsely or intermittently exit 141 under `pipefail`/SIGPIPE are fixed.

## 3.0.2

- 新增高保障首次安装信任链：正式打包使用同一离线固定指纹密钥同时签署发布归档和 `sun.sh`，并在脚本签名的 hashed 子包中用关键 notation 绑定根版本；镜像只在归档、源码、脚本签名、版本、公钥全部一致且公网回读复验成功后发布版本化 `sun.sh`、`sun.sh.asc` 和公钥。文档提供显式版本、root 自有临时目录、固定指纹与版本绑定校验后才执行脚本的流程；原 `curl | bash` 入口保持兼容并明确其第一阶段依赖 HTTPS。
  Adds a high-assurance first-install trust chain: official packaging signs both the release archive and `sun.sh` with the same offline pinned-fingerprint key and binds the root version in a critical notation inside the bootstrap signature's hashed subpackets. The mirror publishes versioned `sun.sh`, `sun.sh.asc`, and the public key only after archive/source/signature/version/key consistency checks and public read-back verification. Documentation now provides an explicit-version, root-owned temporary-directory flow that executes the bootstrap only after fingerprint and version-binding verification; the existing `curl | bash` entry remains compatible with its first-stage HTTPS trust boundary stated explicitly.
- 加固供应链和持续验证：GitHub Actions 全部固定到完整 commit SHA，并由 Dependabot 每周汇总更新；仓库启用不可变 Release，发布与镜像门禁要求新版本恰好包含四个签名资产。无部署权限的 release CI 只作为事件信号与纵深检查；默认分支镜像门禁按其固定 `head_sha` 检出并确认 tag 未移动，再独立校验签名、归档、五架构 ELF/静态链接与实际版本。离线固定指纹不再由 tag 自己决定，旧可变 Release 只允许从 `main` 手动修复，SSH 密钥只保留在仅允许 `main` 部署的 Environment；按 tag 的镜像并发和无丢弃 canary 避免无关 CI 完成替换待处理发布。race/atomic 总覆盖率门槛提高到 75%，并新增每周及镜像完成后在 GitHub 托管 Ubuntu 22.04/24.04 真机运行的公网下载、验签、安装、跳过假通知凭据联网探测的 doctor、dry-run、timer、卸载和 APT 状态恢复 canary；root-only 临时配置隔离托管 runner 预先存在的补丁维护状态，安装前后的有界 APT/dpkg 基线则防止产品引入新的包状态损坏。
  Hardens the supply chain and continuous verification: every GitHub Action is pinned to a full commit SHA with weekly grouped Dependabot updates; repository Release immutability is enabled, and release/mirror gates require exactly four signed assets for new versions. Unprivileged release CI is only an event signal and defense-in-depth check; the default-branch mirror gate checks out its fixed `head_sha`, confirms the tag has not moved, and independently verifies signatures, the archive, all five ELF/static-link identities, and actual versions. The offline pinned fingerprint is no longer selected by the tag, mutable legacy releases are manual repairs from `main` only, and SSH credentials exist only in an Environment restricted to `main`; per-tag mirror concurrency and non-dropping canaries prevent unrelated CI completions from replacing a pending release. The race/atomic total-coverage gate rises to 75%, with a real GitHub-hosted Ubuntu 22.04/24.04 canary running weekly and after mirror completion to exercise public downloads, signatures, installation, doctor without probing its fake notification credentials, dry-run, timer state, uninstall, and APT-state restoration. A root-only temporary configuration isolates pre-existing hosted-runner patch-maintenance state, while bounded pre/post APT and dpkg baselines ensure that the product does not introduce new package-state damage.

## 3.0.1

- 修复 APT 已卸载但残留 `config-files` 状态被误判为已安装的问题：安装器现在严格要求 `Status: install ok installed` 并补装缺失依赖，doctor 检查全部关键包且不会在依赖缺失时同时报告机制健康。APT 原始配置不存在时使用在包管理器写入前持久化的事务缺失标记，彻底清理可恢复“原本不存在”；标记与时间戳备份统一以 APT 静默忽略的 `.bak` 结尾，并迁移会让每次 apt 调用产生文件扩展名提示的旧命名；迁移后若安装在后续步骤失败，新旧动态元数据也会随事务完整回滚。DNF 使用固定原始基线，跨普通卸载、重装和 purge 仍恢复首次接管前的 `automatic.conf`。
  Fixes APT packages in `deinstall ok config-files` state being treated as installed: the installer now requires exact installed status and reinstalls missing dependencies, while doctor checks every required package and cannot also report a healthy mechanism when one is absent. A transaction-protected absence marker is persisted before package-manager writes so purge can restore an originally missing APT config even across abrupt interruption. The marker and timestamped backups now end in APT's silently ignored `.bak` suffix, and legacy names that emitted an invalid-extension notice during every apt invocation are migrated; if a later install step fails, both fixed and dynamically discovered metadata names are restored by the transaction. DNF keeps one fixed original baseline across normal uninstall, reinstall, and purge.
- 加固交互状态机：非法语言、平台、菜单、y/N、时间、去重模式、间隔和空必填项会本地化提示并循环重问，EOF 明确显示取消，隐藏输入不泄漏底层英文错误；依赖确认后立即显示安装阶段，临时 Telegram/飞书故障跳过时明确说明当前输入尚未验证。
  Hardens the interactive state machine: invalid language, platform, menu, yes/no, time, dedup mode, interval, and empty required input are localized and retried; EOF is an explicit cancellation and hidden input no longer leaks lower-level English errors. Dependency installation gets an immediate progress message, and skipped temporary Telegram/Feishu failures now say that current input remains unverified.
- 明确通知测试边界：`--skip-notify-test` 会抑制首次或变更飞书接收人的默认发送；该飞书强验证未跳过时仍属于事务并在失败时回滚。显式 `--send-test` 的额外全平台测试改为安装后咨询项，失败会告警但不再撤销已完成升级或关闭 timer。
  Clarifies notification-test boundaries: `--skip-notify-test` suppresses the default send for a new or changed Feishu recipient, while an unskipped strong Feishu verification remains transactional and rolls back on failure. An explicit `--send-test` all-platform check is now post-install advisory work: failure warns without undoing a completed upgrade or disabling its timer.
- 修复 Rocky/RHEL 极简系统的引导依赖冲突：`sun.sh` 只安装缺失命令对应的软件包，不再因只缺 `gpg` 而请求完整 `curl/coreutils` 与 `curl-minimal/coreutils-single` 冲突，并移除未纳入依赖检查的隐式 `awk` 要求；`install --lang` 与前置 `--lang` 都控制引导语言，非法选择重试，TTY 结束明确取消。文档标明 URL 启动必须预装 `curl`，推荐管道启用 `pipefail`。
  Fixes bootstrap conflicts on minimal Rocky/RHEL systems: `sun.sh` installs only packages mapped to missing commands, so a missing `gpg` no longer requests full `curl/coreutils` against `curl-minimal/coreutils-single`, and it no longer has an implicit unchecked dependency on `awk`. Both `install --lang` and a leading `--lang` control bootstrap output, invalid choices retry, and TTY EOF cancels explicitly. Documentation now identifies `curl` as a URL-entry prerequisite and enables `pipefail` in recommended pipelines.
- 所有日常外部命令均有界：`needrestart/needs-restarting`、systemd 查询和身份/时间探针分别使用明确超时，oneshot service 增加 15 分钟总上限，内置自升级的已验签安装器增加 1 小时上限；Telegram/飞书重试等待会响应 context 取消，不会越过交互预检 deadline。外部命令运行在独立进程组中，超时、`Ctrl+C`、`SIGHUP` 和 `SIGTERM` 会清理整个活动进程组，父进程异常退出另有直接子进程死亡保护，不会把当前包管理器或探针留在后台。systemd 属性查询对任意非零退出均失败，底层执行器把 context 超时作为显式错误返回。幂等 purge 只忽略目标 unit 的精确英文 missing-unit 诊断，权限、D-Bus 和其他错误仍保留。
  Bounds every routine external command: restart probes, systemd queries, and identity/time probes use explicit limits, the oneshot service has a 15-minute ceiling, and the verified installer launched by self-upgrade has a one-hour ceiling. Telegram and Feishu retry delays honor context cancellation instead of overrunning interactive-preflight deadlines. External commands run in dedicated process groups: timeouts, `Ctrl+C`, `SIGHUP`, and `SIGTERM` clean up the complete active group, while a parent-death guard protects the direct child on abnormal exit, so the current package manager or probe is not left running in the background. Any nonzero systemd property query fails, context timeouts are explicit executor errors, and idempotent purge suppresses only exact target-unit missing diagnostics while preserving permission, D-Bus, and unrelated failures.
- 收紧发布与 CI：正式 `--release` 或对应 annotated tag 在创建产物前拒绝 `--sign off`；生命周期脚本只选择根 `VERSION` 对应归档。固定 Go 1.26.5 修复标准库漏洞并加入固定 `govulncheck v1.6.0` 门禁，同时新增 bootstrap TTY/依赖、CLI 状态机、包状态、基线恢复、systemd 非零/超时及跨卸载重装回归。
  Tightens release and CI gates: an explicit official release or matching annotated tag rejects `--sign off` before creating artifacts, and lifecycle scripts select only the archive bound to root `VERSION`. Go 1.26.5 removes the affected standard-library toolchain and CI pins `govulncheck v1.6.0`, with new bootstrap TTY/package, CLI state-machine, package-status, baseline-restoration, systemd failure/timeout, and cross-uninstall/reinstall regressions.
- 收紧数值和归档边界：文件系统可用空间使用 128 位中间乘积并在超出通知数据类型时饱和，恶意 tar 权限值在窄化前显式拒绝，运行锁所有者也不再把 EUID 无条件转为 `uint32`。
  Tightens numeric and archive boundaries: filesystem free space uses a 128-bit intermediate product and saturates when the notification data type would overflow, hostile tar modes are rejected before narrowing, and runtime-lock ownership no longer converts the EUID to `uint32` without a range-preserving comparison.

## 3.0.0

- 完成全 Go 产品面迁移：安装/升级、消息通知设置、运行检查、诊断、显式通知测试、卸载、自升级和发布打包均由 Go 实现；`sun.sh` 是唯一维护的 Shell 产品实现，仅负责首次安装前的依赖补齐、下载、SHA-256、固定指纹 GPG 验签、安全解包和架构选择。旧安装、菜单、运行时、测试、卸载与打包实现均已删除。
  Completes the all-Go product migration: install/upgrade, notification settings, runtime checks, diagnostics, explicit notification tests, uninstall, self-upgrade, and release packaging are implemented in Go. `sun.sh` is the only maintained shell product implementation and is limited to first-install bootstrapping and verification. Legacy shell installer, menu, runtime, test, uninstall, and packaging implementations are removed.
- Go 安装器保留 schema 4 的 22 键配置与 `0/1/2/75` 退出码，增加独立安装锁、运行锁屏障、依赖安装确认、原子受管写入、root-only 备份、失败全量回滚、timer 精确状态恢复、飞书 Directory 选人及 systemd credential 生命周期；`security-update-notify configure notifications`、`test` 与 `uninstall` 成为正式子命令。
  The Go installer preserves schema 4's 22-key config and `0/1/2/75` exit codes while providing a dedicated install lock, runtime-lock barrier, dependency confirmation, atomic managed writes, root-only backups, full rollback, exact timer-state restoration, Feishu Directory onboarding, and the systemd-credential lifecycle. `security-update-notify configure notifications`, `test`, and `uninstall` are now first-class subcommands.
- 根 `VERSION` 成为唯一版本源，并绑定唯一 CHANGELOG 标题、tag、包内版本和二进制版本。Go 发布工具 `go run ./cmd/sun-release package` 生成可复现、明确白名单、SHA-256 与 GPG 签名的资产集；正式包固定且只包含 linux/amd64、arm64、386、ppc64le、s390x 五个 Go 二进制，不允许缩小集合，也不再为 armv7、riscv64 等未列架构回退到 Bash 运行时。
  Root `VERSION` is now the single source of truth and is bound to the unique changelog heading, tag, packaged version, and binary versions. The Go release tool, `go run ./cmd/sun-release package`, creates the reproducible allowlisted SHA-256/GPG-signed asset set. Official archives contain exactly linux/amd64, arm64, 386, ppc64le, and s390x Go binaries; the set cannot be reduced, and there is no Bash-runtime fallback for unlisted architectures such as armv7 or riscv64.
- 受支持架构上的 2.x 安装可通过验签自升级原地迁移：Go 打包器为 3.0 归档确定性生成只做架构选择与 `exec` 的 `install.sh` 启动器，以及供旧 Bash 客户端版本绑定的一行不可执行标记；旧进程由此进入已验证 Go 安装事务，保留配置、timer 时间、凭据和去重状态。迁移文件不安装到系统，也不恢复第二套 Shell 安装/运行时实现；未列架构在替换前明确失败。
  Existing 2.x installations on supported architectures migrate in place through verified self-upgrade. The Go packager deterministically generates a minimal `install.sh` architecture/exec launcher and a one-line non-executable version marker for old Bash clients; both lead into the authenticated Go transaction and are never installed. No second shell installer/runtime returns, and unlisted architectures fail before replacement.

- 三轮审计加固通知与凭据边界：Telegram/飞书 API 禁止重定向，限制凭据与响应大小，拒绝符号链接及多行凭据文件，并为 GPG 与 `systemd-creds` 操作增加显式目录和超时。
  Three audit passes harden notification and credential boundaries: Telegram/Feishu API redirects are refused, credential and response sizes are bounded, symlinked or multiline credential files are rejected, and GPG/`systemd-creds` operations use explicit homes and timeouts.
- 自升级归档统一限制路径、条目类型、条目数和声明解压大小；下载、latest 元数据、包内版本及子进程环境覆盖均改为严格绑定。去重状态先提交时间戳再提交 hash，第二步失败时不会静默抑制下一次真实告警。
  Self-upgrade archives now have consistent path, type, entry-count, and declared-size limits; downloads, latest metadata, packaged versions, and child-process environment overrides are strictly bound. Dedup state commits the timestamp before the hash so a failed second commit cannot silently suppress the next real alert.
- 发布和镜像门禁要求 tag、源码版本、五架构 Go 二进制及唯一三文件资产集一致，限制资产大小并绑定 checksum 文件名；Go 诊断接受 schema 4，`--purge-config` 删除 SUN 专用时间戳备份，CI 新增恶意归档与相关回归覆盖，并修复 Docker heredoc 烟测缺少 stdin 导致的空跑假阳性。
  Release and mirror gates now bind the tag, source version, all five Go binaries, and one exact three-file asset set, with asset-size and checksum-filename limits. Go diagnostics accept schema 4, `--purge-config` removes SUN-specific timestamped backups, CI covers hostile archives and related regressions, and the Docker heredoc smoke test no longer passes without running because stdin was detached.

## 2.3.0

- 新增七类补丁维护检测：待安装安全补丁连续滞留（默认 3 天）、APT hold / DNF versionlock 或 exclude 阻断、自动更新策略漂移、包管理器损坏状态、软件源元数据缺失/过期/陈旧及签名/TLS/刷新失败、整机或服务重启需求长期未处理（默认 7 天），以及每周 SUN 新版本提示。
  Adds seven patch-maintenance checks: persistent pending security patches (3 days by default), APT hold / DNF versionlock or exclude blocks, auto-update policy drift, broken package-manager state, missing/expired/stale repository metadata and signature/TLS/refresh failures, overdue host/service restart requirements (7 days by default), and a weekly SUN release notice.
- SUN 版本检查只通知、绝不自动升级；成功结果缓存 7 天，`--doctor` 强制只读刷新，`--test-ok`、`--test-reboot` 和 `--dry-run` 不写状态也不访问版本服务。
  SUN release checks are notify-only and never auto-upgrade. Successful results are cached for seven days; `--doctor` forces a read-only refresh, while `--test-ok`, `--test-reboot`, and `--dry-run` neither mutate state nor contact the release service.
- 配置升级到 schema 4，新增 `PENDING_ALERT_DAYS`、`RESTART_ALERT_DAYS`、`CHECK_SELF_UPDATE` 与 `SELF_UPDATE_CHECK_DAYS`；旧 schema 3 配置缺键时采用安全默认值。`CHECK_UPDATE_HEALTH=0` 关闭策略、完整性和软件源检查，但不影响补丁滞留、重启时长、EOL 或版本提示。
  Config schema 4 adds `PENDING_ALERT_DAYS`, `RESTART_ALERT_DAYS`, `CHECK_SELF_UPDATE`, and `SELF_UPDATE_CHECK_DAYS`; missing keys in schema 3 configs receive safe defaults. `CHECK_UPDATE_HEALTH=0` disables policy, integrity, and repository checks without disabling backlog age, restart age, EOL, or release notices.
- Go 主运行时与 Bash 兼容运行时保持相同原因码、11 字段去重帧、双语正文和飞书卡片语义；仅有 SUN 新版本时使用蓝色卡片。DNF 高危子计数同时包含 `critical` 与 `important`。
  The Go and Bash runtimes share reason codes, the existing 11-field dedup frame, bilingual messages, and Feishu-card semantics; a release-only notice uses a blue card. DNF's high-severity subtotal now includes both `critical` and `important`.

## 2.2.4

- 稳定安装入口迁移到 `https://dl.ll.cd/security-update-notify/sun.sh`，不再依赖 `sun.xxv.cc`；按项目划分的路径为同一下载域名上的后续项目保留独立命名空间。
  Moves the stable installer to `https://dl.ll.cd/security-update-notify/sun.sh`, removing the `sun.xxv.cc` dependency while preserving project-scoped namespaces for future downloads on the same domain.
- `sun.sh` 现在进入签名发布包。镜像工作流仅从校验 SHA-256、GPG 签名和固定指纹后的归档提取脚本，先回读校验版本化副本，再更新稳定脚本，最后更新 `latest.json`；旧版本补同步不能覆盖稳定入口。
  `sun.sh` is now part of the signed release archive. The mirror workflow extracts it only after SHA-256, GPG-signature, and pinned-fingerprint verification, reads back the versioned copy before updating the stable script and finally `latest.json`; repairs of old releases cannot replace the stable entry point.
- 所有 tag 的镜像任务共用仓库级并发锁，并在公网版本文件回读成功后重新确认 GitHub Latest，消除旧任务晚写覆盖新稳定入口的竞态。
  Mirror jobs for all tags share a repository-wide concurrency lock and reconfirm GitHub Latest after public version-file verification, eliminating the race where an older job could overwrite a newer stable entry point.
- 新增由 GitHub Release `published` 事件触发的签名发布镜像：工作流重新校验 SHA-256、GPG 签名和固定指纹后，通过受限 SSH 账号同步到 `https://dl.ll.cd/security-update-notify`；公开回读验签成功后才最后更新 `latest.json`。
  Adds a signed release mirror triggered by GitHub Release `published`: the workflow rechecks SHA-256, the GPG signature, and the pinned fingerprint before syncing through a restricted SSH account to `https://dl.ll.cd/security-update-notify`; `latest.json` is updated last only after public read-back verification succeeds.
- 一键安装器、Go 主运行时和 Bash 兼容运行时统一采用发布镜像优先、GitHub 回退。只有镜像传输不完整时才回退；一旦取得完整资产集合，任何校验失败都会中止，不会用回退掩盖镜像篡改。
  The bootstrap, Go runtime, and Bash compatibility runtime now prefer the release mirror and fall back to GitHub. Fallback occurs only for an incomplete transfer; once a complete asset set is selected, any verification failure aborts instead of hiding mirror tampering behind a fallback.

## 2.2.3

修复安装或升级时 Telegram 预检把临时网络故障误报为 Token 无效，并错误引导用户重录凭据的问题。
Fixes installer and upgrade Telegram preflight incorrectly reporting temporary network failures as invalid tokens and prompting users to replace valid credentials.

- 对连接重置、超时、HTTP 429 和 5xx 最多重试三次；耗尽后明确标记为临时网络故障，不清空 Token 或 Chat ID。
  Connection resets, timeouts, HTTP 429, and 5xx responses are retried up to three times; exhaustion is reported as a temporary network failure without clearing the token or chat ID.
- 交互模式可选择重试连接、跳过本次预检或中止；非交互模式以临时失败码 `75` 退出，使升级事务可靠回滚。Telegram 明确拒绝的 Token 或 Chat ID 仍进入凭据纠正流程。
  Interactive mode can retry, skip this preflight, or abort; non-interactive mode exits with temporary-failure code `75` so the upgrade transaction rolls back reliably. Tokens or chat IDs explicitly rejected by Telegram still enter the credential-correction flow.
- 新增“消息通知设置”交互入口：已有安装可查看当前通知方式、更改 Telegram/飞书接收平台，并分别修改 Telegram 凭据、飞书应用、App Secret 或接收人。移除平台会事务化删除其凭据，新增或修改时只重复验证受影响的平台。
  Adds interactive message-notification settings for existing installs: view the current method, change Telegram/Feishu receiving platforms, and separately update Telegram credentials, the Feishu app, App Secret, or recipient. Removing a platform transactionally deletes its credentials, while additions and edits revalidate only affected platforms.
- 无修改退出设置时不再创建备份、停止 timer 或发送预检消息；`--configure-notifications` 与非交互模式组合会在事务开始前明确拒绝，不会被显式平台参数静默绕过。
  Leaving notification settings unchanged no longer creates a backup, stops the timer, or sends preflight messages. Combining `--configure-notifications` with non-interactive mode is rejected before the transaction and cannot be silently bypassed by explicit platform arguments.
- 同平台凭据轮换会正确标记受影响平台；删除平台不会因跳过已移除平台的预检而返回失败。回归覆盖生产安装事务、临时故障退出码 `75` 回滚、成功凭据删除，以及 Telegram HTTP 429 和 socket 超时。
  Same-platform credential rotation now marks the affected platform correctly, and removing a platform no longer fails while skipping its preflight. Regression coverage includes the production install transaction, rollback on temporary-failure exit `75`, successful credential deletion, Telegram HTTP 429, and socket timeouts.

## 2.2.2

修复飞书 Directory v1 自动选人的分页结束判断，避免权限和凭据均正常时因末页沿用旧 `page_token` 而误报扫描失败。
Fixes Feishu Directory v1 recipient-selection pagination so a final page that retains the previous `page_token` no longer causes a false scan failure when credentials and permissions are valid.

- 分页契约：以 `page_response.has_more=false` 作为权威结束条件，即使响应仍包含旧 token 也正常完成扫描。
  Pagination contract: treat `page_response.has_more=false` as the authoritative end condition, even when the response retains the previous token.
- 故障安全：`has_more=true` 却缺少 token 时明确失败；确实仍有下一页且 token 重复时继续中止，避免死循环或静默遗漏用户。
  Failure safety: fail explicitly when `has_more=true` has no token, and still abort when a genuinely continuing page repeats a token, preventing loops or silently omitted users.
- 回归测试：覆盖末页旧 token、缺失下一页 token 和真实重复 token，同时保留通讯录权限、限流与部分响应测试。
  Regression coverage: add stale-final-token, missing-next-token, and true repeated-token cases while retaining permission, rate-limit, and partial-response tests.

## 2.2.1

飞书首次交互安装或更换接收人时，默认发送一条仅飞书的验证消息，确认所选用户位于机器人可用范围内；双通道安装不会因此重复测试 Telegram。
On the first interactive Feishu install or after changing the recipient, a Feishu-only verification message is sent by default to confirm that the selected user is within the bot availability; dual-channel installs do not duplicate the Telegram test.

- 安装闭环：验证提示默认为 `[Y/n]`，可输入 `n` 跳过；非交互安装保持不自动发送，显式 `--send-test` 仍测试所有已配置渠道。
  Installation closure: the verification prompt defaults to `[Y/n]` and can be skipped with `n`; non-interactive installs still send nothing automatically, while explicit `--send-test` continues to test every configured channel.
- 故障安全：装后测试及 `test.sh` 的显式发送最多等待现有检查释放运行锁 60 秒，超时以退出码 `75` 明确失败，不能把“未发送”误判为成功；升级在任何依赖包写入前禁用并停止旧 timer、跨过运行锁屏障，验证通过后才重新启用。独立安装事务锁会串行化并发安装且不向子进程泄露锁描述符；备份目录通过原子 `mkdir` 保证唯一，保留裁剪始终保护当前事务目录。失败回滚在恢复文件前再次静止 timer/service 并跨过运行锁，再恢复安装前 timer 的 persistent/runtime 启用链接与 active 状态。
  Failure safety: post-install tests and explicit sends from `test.sh` wait up to 60 seconds for an existing run to release the lock and fail explicitly with exit `75` on timeout, so “not sent” cannot be mistaken for success. Before any dependency-package write, upgrades disable and stop the old timer and cross the runtime-lock barrier; it is re-enabled only after verification succeeds. A separate installer transaction lock serializes concurrent installs without leaking its descriptor to child processes; atomic `mkdir` guarantees unique backup directories, and retention always protects the active transaction. Before restoring files, rollback again quiesces the timer/service and crosses the runtime lock, then restores the pre-install persistent/runtime enablement links and active state.
- 最小凭据面：临时验证配置只包含飞书渠道和接收标识，不包含 Telegram 凭据或飞书 App Secret。
  Minimal credential surface: the temporary verification config contains only the Feishu channel and recipient identity, never Telegram credentials or the Feishu App Secret.
- 测试：新增首次安装、双通道跳过、纯 Telegram、已有飞书配置、接收人变更、非交互、显式全渠道测试、Go/Bash 锁竞争、无锁 dry-run、被忽略构建源拦截，以及 fresh/upgrade timer 状态与时间回拨备份回滚覆盖。
  Tests: add coverage for first install, dual-channel opt-out, Telegram-only, existing Feishu configuration, recipient changes, non-interactive mode, explicit all-channel tests, Go/Bash lock contention, lock-free dry runs, ignored build-source rejection, and fresh/upgrade timer-state plus clock-rollback backup restoration.

## 2.2.0

飞书通知升级为原生 Card JSON 2.0；Telegram 文本、去重哈希和按渠道独立恢复语义保持兼容。
Upgrades Feishu notifications to native Card JSON 2.0 while preserving Telegram text, dedup hashes, and channel-local recovery semantics.

- 飞书卡片：正常告警、`--test-ok`、`--test-reboot` 与升级成功通知均使用 `msg_type=interactive` 的内嵌 JSON 2.0 卡片；不依赖租户 `template_id` 或 CardKit 实例。
  Feishu cards: regular alerts, `--test-ok`, `--test-reboot`, and successful-upgrade notices now use embedded JSON 2.0 cards with `msg_type=interactive`; no tenant `template_id` or CardKit instance is required.
- 状态表达：失败或 EOL 使用红色，需要重启或服务维护使用橙色，测试成功/健康使用绿色，SUN 升级使用蓝色；卡片展示主机、IP、系统、内核、检查时间、重启/服务状态、更新摘要、建议命令和项目文档链接。
  Status presentation: red for failures or EOL, orange for reboot/service maintenance, green for successful tests or healthy state, and blue for SUN upgrades; cards include host, IP, OS, kernel, check time, reboot/service state, update summary, recommended commands, and project documentation.
- 渠道兼容：Telegram 正文继续逐字节保持原格式；现有去重哈希、每渠道独立状态及双发部分失败后的单渠道重试不变。旧配置缺少 `NOTIFY_CHANNELS` 时仍默认 Telegram。
  Channel compatibility: Telegram keeps its byte-identical text body; existing dedup hashes, per-channel state, and single-channel retry after a partial dual-send failure are unchanged. Legacy configs without `NOTIFY_CHANNELS` still default to Telegram.
- 安全边界：卡片只包含静态展示组件和 `open_url` 文档按钮，不新增事件订阅、回调服务或权限；请求体限制在飞书 30 KB 上限内，超长动态内容安全截断。App Secret 处理方式不变。
  Security boundary: cards contain only static display components and an `open_url` documentation button, with no event subscription, callback service, or new permission; request bodies remain within Feishu's 30 KB limit and oversized dynamic content is safely truncated. App Secret handling is unchanged.
- 双运行时与测试：Go 主运行时和 Bash 备用运行时同步实现；新增 JSON/转义/尺寸/颜色、真实请求体、429 重试、升级卡片、双渠道部分失败及卡片降级测试；打包守卫同时拒绝未提交改动与未跟踪发布源文件。飞书客户端 7.20 及以上完整显示 JSON 2.0；旧客户端只显示标题和升级提示。
  Dual runtimes and tests: both the Go runtime and Bash fallback implement the same card behavior, with coverage for JSON/escaping/size/colors, real request bodies, 429 retries, upgrade cards, partial dual-delivery failure, and fallback behavior; the package guard rejects both uncommitted changes and untracked release-source files. Feishu 7.20+ fully renders JSON 2.0; older clients show only the title and upgrade prompt.

## 2.1.0

新增 Telegram / 飞书可选通知渠道，并完整覆盖 Go 主运行时、Bash 备用运行时、安装升级、自检和升级通知。
Adds selectable Telegram / Feishu notification channels across the Go runtime, Bash fallback, installation/upgrades, diagnostics, and upgrade notifications.

- 通知渠道：新增 `NOTIFY_CHANNELS=telegram|feishu|telegram,feishu`；旧配置缺少该项时仍默认为 Telegram，无需手工迁移。飞书固定使用应用级 `open_id` 单发普通文本。
  Notification channels: add `NOTIFY_CHANNELS=telegram|feishu|telegram,feishu`; legacy configs without it remain Telegram-only with no manual migration. Feishu sends plain text to an app-scoped `open_id` only.
- 安装选人：交互安装在输入飞书 App ID / Secret 后，通过 Directory v1 分页扫描应用可见的在职员工，显示中文名、手机号尾号和 `open_id` 供编号选择；只持久化选中的 `open_id`。保留手动回退，非交互安装仍要求显式 `--feishu-receive-id`。
  Recipient onboarding: after the Feishu App ID / Secret, interactive installation paginates active employees visible via Directory v1 and shows localized Chinese name, mobile tail, and `open_id` for numbered selection; only the chosen `open_id` is persisted. Manual fallback remains available, while non-interactive installation still requires `--feishu-receive-id` explicitly.
- 作用域与故障安全：更换 App ID 时不再静默复用旧应用的 `open_id`；Directory 部分成功响应会中止选人，飞书限流按官方响应重试；凭据加密/写入失败会可靠触发完整回滚。
  Scope and failure safety: changing the App ID no longer silently reuses the previous app-scoped `open_id`; partial Directory responses abort selection, Feishu rate limits follow the API retry signals, and credential encryption/write failures reliably trigger a full rollback.
- 独立去重：Telegram 继续使用历史 `last-alert.*` 状态文件，飞书使用独立状态；双发部分失败后只重试失败渠道，不会重复已成功渠道。
  Independent deduplication: Telegram keeps its historical `last-alert.*` files while Feishu uses separate state; after a partial dual-delivery failure, only the failed channel is retried.
- 凭据安全：飞书 App Secret 不进入普通配置、命令行、环境变量或升级备份；新 systemd 优先使用加密 credential，旧版本回退到独立 root-only `0600` 文件。停用飞书、卸载清理与失败回滚均覆盖两种凭据。
  Credential safety: the Feishu App Secret never enters normal config, command lines, environment variables, or upgrade backups; newer systemd uses an encrypted credential, with a separate root-only `0600` file fallback. Disabling Feishu, uninstall cleanup, and rollback cover both forms.
- 预检与诊断：Telegram 继续验证 token 与实际接收目标；飞书自动选人同时验证 App ID / Secret 和 Directory 权限，显式接收人路径只验证凭据，均不发送消息。`--doctor`、`test.sh`、升级成功通知和 Bash 回退均按配置渠道运行；升级通知明确采用 best-effort 语义。
  Preflight and diagnostics: Telegram still validates the token and actual target; Feishu auto-selection validates both App ID / Secret and Directory access, while the explicit-recipient path validates credentials only, without sending. `--doctor`, `test.sh`, upgrade notifications, and the Bash fallback all honor configured channels; upgrade notices explicitly use best-effort semantics.
- 测试/文档：新增飞书 API、渠道解析、双发部分失败、旧配置升级、Secret 不泄露和凭据回滚测试；更新中英文安装与安全说明。
  Tests/docs: add coverage for the Feishu API, channel parsing, dual-delivery partial failure, legacy upgrades, Secret non-disclosure, and credential rollback; update Chinese and English installation/security guidance.

## 2.0.3

安全与稳健性加固发布（三轮逐行审计的后续修复；未发现 critical/RCE）。运行时决策与去重哈希对正常输入保持不变。
Security and robustness hardening release (follow-up to a three-round line-by-line audit; no critical/RCE found). Runtime decisions and the dedup hash are unchanged for normal inputs.

- 安全：网络错误时不再把 Telegram bot token 写入 stderr/journal。token 位于请求 URL 路径中，Go 的 `*url.Error` 会保留路径，此前一次网络错误即泄露 `TELEGRAM_BOT_TOKEN`；现只保留操作名与底层原因。
  Security: the Telegram bot token no longer leaks to stderr/journal on a network error. The token sits in the request URL path, which Go's `*url.Error` preserves, so any transport error previously exposed `TELEGRAM_BOT_TOKEN`; only the operation and underlying cause are surfaced now.
- 安全：验签公钥文件含多把公钥时拒绝。指纹 pin 仅校验第一把、而 `gpg --verify` 信任整个 keyring，此前"真key+攻击者key"的文件可绕过 pin（仅 `sun verify-release` 路径；自升级用内置单公钥）。
  Security: reject a public-key file that holds more than one key. The fingerprint pin only checked the first key while `gpg --verify` trusts the whole keyring, so a real-key+attacker-key file defeated the pin (only the `sun verify-release` path; self-upgrade uses the single embedded key).
- 安装器：装后自检 `--doctor` 改为咨询式——磁盘将满、发行版已 EOL 等主机环境问题不再回滚一个本身正确的安装；且不再把共享的 `/usr/local/sbin` 收紧到 0750。
  Installer: the post-install `--doctor` self-check is advisory — low disk or an EOL release no longer rolls back an otherwise-correct install; and the shared `/usr/local/sbin` is no longer retightened to 0750.
- 稳健性：下载体、Telegram 响应体、子进程输出增加大小上限；获取单实例锁失败时以非零退出，不再无锁裸跑（对齐 Bash `flock -n 9 || exit 0`）。
  Robustness: bound the download body, Telegram response body and child-process output; a failed single-instance lock now exits non-zero instead of running lock-less (matching the bash `flock -n 9 || exit 0`).
- 一致性：config/os-release 引号顺序双层剥离、磁盘可用量改用 `f_frsize`（与 `df` 一致）、公网 IP 读到 EOF、语义化版本预发布数字比较防溢出——均与 Bash 运行时逐字节对齐。
  Consistency: sequential double-then-single quote stripping in config/os-release, disk-available via `f_frsize` (matching `df`), read the public IP to EOF, and an overflow-safe prerelease numeric compare — all aligned byte-for-byte with the bash runtime.
- 打包/CI：脏树守卫纳入 `cmd/ internal/ go.mod`；tar 目录权限归一以保证可复现；CI 与兼容测试的负向断言改为真正 fail（此前裸 `! grep` 与 `cond && echo` 被 `set -e` 豁免、会放过回归）。`uninstall.sh` 容错 `systemctl daemon-reload`，使 `--purge-config` 仍会删除 token。
  Packaging/CI: the dirty-tree guard now covers `cmd/ internal/ go.mod`; tar directory modes are normalized for reproducibility; negative assertions in CI and the compat test now hard-fail (a bare `! grep` and `cond && echo` are exempt from `set -e` and silently passed regressions). `uninstall.sh` tolerates a failing `systemctl daemon-reload` so `--purge-config` still removes the token.
- 文档：更正 README 的出站说明（除 Telegram 外，默认还会向公网 IP 探测服务发起请求、自升级时访问 GitHub），并说明 Bash 回退运行时仍依赖 `python3`。
  Docs: correct the README egress note (besides Telegram, by default it also queries a public-IP echo service and contacts GitHub on self-upgrade) and clarify that the bash fallback runtime still needs `python3`.

## 2.0.2

文档与测试加固发布；运行时行为与 2.0.1 完全一致（无功能改动）。
Documentation and test-hardening release; runtime behavior is identical to 2.0.1 (no functional change).

- 修正 README：明确 2.0 起运行时为静态 Go 二进制、按架构分发（未构建架构回退 Bash），并更正"公网 IP 使用 Python 标准库/依赖 python3、curl"的过时说明（运行时不再依赖 python3/curl，仅安装器预检仍用 python3）。
  Corrected the README: state that since 2.0 the runtime is a static Go binary shipped per architecture (with a Bash fallback), and fix the stale claim that public-IP detection uses Python / that the runtime depends on `python3`/`curl` (the runtime no longer does; only the installer's preflight still uses `python3`).
- 新增 CI 守卫（不改运行时）：QEMU 下真实执行全部非 amd64 架构（arm64/386/ppc64le/s390x）并校验 golden hash 一致；发布签名 fail-closed（错误密钥/指纹/sha256 一律拒绝）；8 个之外的边缘消息渲染 bash↔Go 逐字节差分；install.sh 升级失败回滚。
  Added CI guards (no runtime change): actually execute every non-amd64 arch (arm64/386/ppc64le/s390x) under QEMU and check the golden hash matches; release-signature fail-closed (wrong key/fingerprint/sha256 all rejected); byte-for-byte bash↔Go differential for message-rendering edge cases beyond the core 8; install.sh upgrade-failure rollback.

## 2.0.1

2.0.0 Go 运行时的两处行为回归修复（在真实主机升级测试中发现）。
Two behavior regressions in the 2.0.0 Go runtime, found during real-host upgrade testing.

- 恢复运行日志：Go 运行时重新向 `/var/log/security-update-notify.log` 写入运行事件（`check ok`/`silent ok`/`alert`/`dedup suppressed`/`telegram sent`/`telegram failed`），格式、时间戳与 `0640` 权限与 1.9.x 一致，logrotate 照常工作。2.0.0 遗漏了这一日志。
  Restored operational logging: the Go runtime again writes run events to `/var/log/security-update-notify.log` (`check ok`/`silent ok`/`alert`/`dedup suppressed`/`telegram sent`/`telegram failed`) with the same format, timestamp and `0640` permissions as 1.9.x, so logrotate keeps working. 2.0.0 had dropped this.
- 不支持的后端（既非 `apt` 也非 `dnf`，例如无法识别的发行版使 `auto` 解析为 unknown）现在与 1.9.x 一样以退出码 2 拒绝，而不是静默继续。
  An unsupported backend (neither `apt` nor `dnf`, e.g. an unrecognized distro resolving `auto` to unknown) is now rejected with exit code 2 as in 1.9.x, instead of silently proceeding.
- 新增可选环境变量覆盖运行时路径，便于隔离测试：`SECURITY_UPDATE_NOTIFY_STATE_DIR` / `_LOG_FILE` / `_LOCK_FILE`（默认与原路径一致）。
  Added optional env overrides for runtime paths to ease isolated testing: `SECURITY_UPDATE_NOTIFY_STATE_DIR` / `_LOG_FILE` / `_LOCK_FILE` (defaults unchanged).

## 2.0.0

运行时从 Bash + 内嵌 python3 重写为单个静态 Go 二进制；行为逐字节保持一致，已装机器可无缝原地升级。
Runtime rewritten from Bash + embedded python3 into a single static Go binary; behavior is byte-identical,
so installed hosts upgrade in place seamlessly.

- 运行时（`/usr/local/sbin/security-update-notify`）改为 Go 静态二进制：`run`（裸调用）、`--test-ok`、`--test-reboot`、`--no-dedupe`、`--doctor`、`--check-upgrade`、`--upgrade`（自升级）、`--notify-upgrade-event`、`--version`、`--lang` 全部移植。
  The runtime is now a static Go binary: `run` (bare), `--test-ok`, `--test-reboot`, `--no-dedupe`, `--doctor`, `--check-upgrade`, `--upgrade` (self-upgrade), `--notify-upgrade-event`, `--version`, `--lang` are all ported.
- **去除 `python3` 与 `curl` 运行时依赖**：所有 HTTP/JSON（GitHub API、Telegram getMe/sendMessage、公网 IP）、sha256、tar 安全解包、语义化版本比较、文件锁、磁盘检查改用 Go 标准库（`net/http`、`crypto/sha256`、`archive/tar`、`syscall`）。签名校验仍委托 `gpg`；`needrestart`/`needs-restarting`/`apt`/`dnf`/`systemctl` 等系统命令仍按需调用。
  **Dropped the `python3` and `curl` runtime dependencies**: all HTTP/JSON (GitHub API, Telegram getMe/sendMessage, public IP), sha256, safe tar extraction, semantic-version comparison, file locking and disk checks now use the Go standard library. Signature verification still delegates to `gpg`; system commands (`needrestart`/`needs-restarting`/`apt`/`dnf`/`systemctl`) are still invoked as needed.
- **行为逐字节保持一致**：告警去重哈希、中英文通知正文、`telegram.env` 配置格式、退出码均与 1.9.x 完全一致，从 1.9.x 原地升级不会因实现变化而重复告警。CI 用从真 Bash 运行时捕获的 golden 向量对去重哈希与通知正文做逐字节回归校验，并在容器内验证 bash→Go 升级保留配置/状态且不重复告警。
  **Byte-identical behavior**: the dedup hash, bilingual (zh/en) notification text, `telegram.env` format and exit codes are unchanged from 1.9.x, so an in-place upgrade does not re-alert. CI diffs the dedup hash and rendered text against golden vectors captured from the real Bash runtime, and verifies in a container that a bash→Go upgrade preserves config/state without re-alerting.
- **分发（桥）**：同一份可复现、GPG 签名的 tarball 现同时包含各架构的 Go 二进制（amd64/arm64/386/ppc64le/s390x）与原 Bash 运行时。`install.sh` 优先安装本架构的 Go 二进制，未构建的架构自动回退到 Bash 运行时——任何架构都不会失去升级能力。已装的 1.9.x 机器自升级时会拉取本包并平滑换成 Go 二进制。
  **Distribution (bridge)**: the same reproducible, GPG-signed tarball now ships per-arch Go binaries (amd64/arm64/386/ppc64le/s390x) alongside the original Bash runtime. `install.sh` prefers this arch's Go binary and falls back to the Bash runtime for unbuilt arches — no architecture loses the ability to upgrade. Installed 1.9.x hosts self-upgrade into this package and switch to the Go binary in place.
- 自升级信任链不变：下载 GitHub 发布包 → 校验 sha256 → 用内置并 pin 指纹的公钥强制校验 GPG 签名（解包前，fail-closed）→ 安全解包（拒绝路径穿越/特殊条目、剥离 setuid）→ 版本绑定 → 由存活的父进程运行已校验包内的 `install.sh` 完成替换。
  The self-upgrade trust chain is unchanged: download the GitHub release → verify sha256 → mandatory GPG verification against the embedded, fingerprint-pinned key (before extraction, fail-closed) → safe extraction (reject traversal/special entries, strip setuid) → version binding → a surviving parent process runs the verified package's `install.sh` to complete the swap.

## 1.9.4

版本比较与状态写入健壮性修复。
Version-comparison and state-write robustness fixes.

- 自升级版本比较改用语义化比较（`python3`）替换 `sort -V`：`sort -V` 会把预发布号（如 `1.0.0-rc1`）排在正式版 `1.0.0` 之上，导致从 rc 升级到正式版被误判为“降级”而拒绝自升级；解析失败一律按“非更新”处理（fail-closed），数字段仅接受纯 ASCII 数字，畸形 tag 不会被解析成伪数值。多段版本（`1.7.0.1 > 1.7.0`）与预发布优先级仍按预期处理。
  Self-upgrade version comparison now uses a semantic-version compare (`python3`) instead of `sort -V`: `sort -V` ranks a pre-release such as `1.0.0-rc1` above the release `1.0.0`, so an rc→final upgrade was mis-judged as a downgrade and refused; a parse failure is treated as "not newer" (fail-closed), and numeric segments accept only pure ASCII digits so a malformed tag cannot parse to a bogus number. Multi-segment versions (`1.7.0.1 > 1.7.0`) and pre-release precedence are preserved.
- 告警去重状态文件改为原子写入（`mktemp` + rename）：`>` 会先截断再写，崩溃或磁盘满时可能留下被截断/清空的状态文件；改为临时文件加原子重命名，且时间戳先于 hash 落盘，中途崩溃只会让下次更倾向“发送”，不会静默抑制真实告警。
  The alert-dedup state files are now written atomically (`mktemp` + rename): `>` truncates before writing, so a crash or full disk could leave a truncated/empty state file; writes now go through a temp file plus atomic rename, with the timestamp committed before the hash, so a mid-write crash only biases the next run toward sending, never toward silently suppressing a real alert.
- 新增 CI 回归守卫，锁定上述修复：版本比较表用例（含禁止 `sort -V` 重现的源码断言）、状态原子写不变量、以及配置解析的 fail-open 不变量。
  Added CI regression guards locking in the above: version-comparison table cases (with a source assertion forbidding a `sort -V` regression), state-write atomicity invariants, and the config-parser fail-open invariant.

## 1.9.3

第四轮安全审计加固。
Fourth-pass security-audit hardening.

- 自升级签名不可被剥离降级：`gpg` 可用时签名恒为必需，即使攻击者让 `.asc` 下载失败也一律拒绝，绝不静默退回 sha256-only；`SECURITY_UPDATE_NOTIFY_UPGRADE_ALLOW_UNSIGNED=1` 的 sha256-only 分支仅在本机确实没有 `gpg` 且显式 opt-in 时保留，网络攻击者无法触发。
  Self-upgrade signature can no longer be stripped to force a downgrade: when `gpg` is available a signature is mandatory and a missing `.asc` is refused rather than silently falling back to sha256-only; the `SECURITY_UPDATE_NOTIFY_UPGRADE_ALLOW_UNSIGNED=1` sha256-only branch remains only for hosts that genuinely lack `gpg` and explicitly opt in, and cannot be triggered by a network attacker.
- 版本绑定：自升级解包后核对发布包内声明的 `VERSION` 必须等于请求的 `latest`（在顶层目录名 pin 之外再加一道），防止签名集合内的回滚/版本错配。
  Version binding: after extraction the self-upgrade checks that the package's declared `VERSION` equals the requested `latest` (in addition to the pinned top-dir name), preventing rollback/version mismatch within the signed set.
- 解包加固：自升级与 `sun.sh` 的 tar 解包新增 `--no-same-permissions`，不从归档恢复 setuid/setgid 等特殊权限位（纵深防御）。
  Extraction hardening: self-upgrade and `sun.sh` tar extraction now pass `--no-same-permissions`, not restoring setuid/setgid bits from the archive (defense in depth).
- 一致性与健壮性：取最新版本号的 API 请求也强制 HTTPS-only 重定向；`--base-url` 校验改为完整锚定并拒绝 `..`；`--doctor` 的 dnf 分支不再误报“yum 存在”；磁盘检查改用 `df -P -k` 消除块大小歧义；日志文件缺失时以 `0640` 创建；EOL 表补充 RHEL 系 10。
  Consistency/robustness: the latest-version API request also enforces HTTPS-only redirects; `--base-url` validation is fully anchored and rejects `..`; the `--doctor` dnf branch no longer falsely reports "yum present"; the disk check uses `df -P -k` to remove block-size ambiguity; the log file is created `0640` when absent; the EOL table gains RHEL-family 10.

## 1.9.2

- 三轮复审安全加固：发布包下载与自升级下载现在限制 curl 只允许 HTTPS 及 HTTPS 重定向；引导脚本、自升级与打包过程的 tar 调用会清理 `TAR_OPTIONS`/压缩工具环境变量，避免本地环境影响归档校验、解包或构建。
  Three-pass audit hardening: release downloads and self-upgrade downloads now restrict curl to HTTPS and HTTPS redirects only; bootstrap, self-upgrade, and packaging tar calls clear `TAR_OPTIONS`/compression-tool environment variables so local environment cannot affect archive verification, extraction, or builds.
- 配置校验加固：安装器会校验并规范化 `CHECK_UPDATE_HEALTH`、`CHECK_EOL` 与 `STALE_UPDATE_DAYS`；运行时遇到无效 watchdog 配置时默认保持安全检查开启。
  Config validation hardening: the installer validates and normalizes `CHECK_UPDATE_HEALTH`, `CHECK_EOL`, and `STALE_UPDATE_DAYS`; runtime defaults invalid watchdog config back to enabled checks.
- 回滚修复：依赖包安装后若创建了受管默认配置（例如 `/etc/dnf/automatic.conf`），安装器会在写入前补充备份，避免后续失败回滚时误删依赖包默认文件。
  Rollback fix: if dependency installation creates a managed default config (for example `/etc/dnf/automatic.conf`), the installer captures it before writing SUN config, avoiding accidental deletion during later rollback.

## 1.9.1

- 安全加固：`sun.sh` 默认改为必须校验 GPG 签名，`auto` 仅作为兼容别名且不再在缺少 gpg/签名时退回 sha256-only；引导脚本与自升级都使用内置公钥和 pin 指纹，并在解包前完成签名校验。
  Security hardening: `sun.sh` now requires GPG signature verification by default; `auto` is only a compatibility alias and no longer falls back to sha256-only when gpg/signature is missing. Both the bootstrap and self-upgrade paths use an embedded public key plus pinned fingerprint and verify before extraction.
- 修复安全更新看门狗：CentOS Linux / CentOS Stream 与 Amazon Linux 2023 的 EOL 日期表已修正；自动更新定时器触发过但没有成功运行记录时，不再被误判为健康。
  Security-update watchdog fixes: correct EOL dates for CentOS Linux / CentOS Stream and Amazon Linux 2023; a timer that has triggered without any recorded successful automatic-update run is no longer treated as healthy.

## 1.9.0

安全更新看门狗：在“内核/服务重启”之外，新增三项面向安全更新本身的检测，默认开启，均可在配置中关闭。

Security-update watchdog: three new checks focused on security updates themselves, in addition to kernel/service-restart detection. On by default, all configurable.

- 新增 `CHECK_UPDATE_HEALTH`（默认 `1`）：检测自动更新机制是否健康——定时器（`apt-daily-upgrade` / `dnf-automatic`）被禁用、上次运行失败（`Result != success`）、超过 `STALE_UPDATE_DAYS`（默认 `7`）天没有成功更新、`/` 或 `/boot` 剩余空间不足 200MB；任一命中即触发提醒。
  Added `CHECK_UPDATE_HEALTH` (default `1`): detects whether the auto-update mechanism is healthy — timer disabled, last run failed, no success for more than `STALE_UPDATE_DAYS` (default `7`) days, or `/`/`/boot` under 200 MB free; any hit triggers an alert.
- 新增待安装安全更新统计：随提醒与 `--doctor` 一并展示待装的安全更新数量（dnf 另计高危/重要），为信息项，不单独触发提醒。
  Added a pending-security-update count shown in alerts and `--doctor` (dnf also counts critical/important); informational only, never triggers an alert by itself.
- 新增 `CHECK_EOL`（默认 `1`）：发行版安全支持终止（EOL）提醒——已过 EOL 触发提醒，临近（90 天内）仅作信息展示；内置 Debian/Ubuntu/RHEL 系/Amazon Linux 的近似 EOL 日期表。
  Added `CHECK_EOL` (default `1`): distro end-of-life warning — past EOL triggers an alert, approaching (within 90 days) is informational; ships an approximate EOL table for Debian/Ubuntu/RHEL-family/Amazon Linux.
- 去重哈希纳入机制健康与 EOL 的稳定信号，避免同一状态被反复提醒；`--doctor` 自检新增以上三项的当前状态。
  The dedup hash now includes the stable health/EOL signals so the same state is not re-alerted; `--doctor` reports the current state of all three.

## 1.8.1

- 重复提醒模式 `always` 改名为更直白的 `once`（“只提醒一次”）；旧值 `always` 仍兼容接受，升级时安装器会自动迁移为 `once`。
  Renamed the `always` reminder mode to the clearer `once` ("remind only once"); the old value `always` is still accepted and the installer migrates it to `once` on upgrade.
- 默认重复提醒模式由 `interval` 改为 `daily`（每天最多提醒一次）；交互安装的默认选项与推荐项也随之改为 `daily`。
  The default reminder mode changed from `interval` to `daily` (at most once per day); the interactive default/recommended option is now `daily` too.

## 1.8.0

来自一次全面审计的修复与加固（经对抗式复核确认）。

Fixes and hardening from a comprehensive, adversarially-verified audit.

- 告警降噪（apt 端补齐与 dnf 一致的策略）：不再因 `needrestart` `KSTA=0`（内核状态未知）或 `NEEDRESTART-SESS`（用户会话，含管理员自己的 SSH 登录）误报；关注信号只取需要重启的服务（`SVC`）与真实内核更换。去重哈希改用稳定信号（排除动态公网 IP 与瞬时输出），避免同一状态被反复提醒。
  Alert-noise reduction (apt now matches the dnf policy): no longer triggered by `needrestart` `KSTA=0` (unknown kernel state) or `NEEDRESTART-SESS` (user sessions, incl. the admin's own SSH login); attention only from services needing restart (`SVC`) and a real kernel change. The dedup hash uses a stable signal (excluding the dynamic public IP and transient output) so the same state is not re-alerted.
- 版本比较改用 `sort -V`（移除旧的 awk 截断）：正确处理 4 段版本（`1.x.y.z`）与预发布后缀，修复补丁版“永不自动升级”；解析 `tag_name` 只精确去除前导 `v`。
  Version comparison uses `sort -V` (drops the old awk truncation): handles 4-part versions and pre-release suffixes, fixing patch releases that never auto-upgraded; `tag_name` strips only a leading `v`.
- 运行时锁定 `LC_ALL=C`，使重启检测的文案匹配与排序在任意系统语言下确定。
  Pin `LC_ALL=C` at runtime so restart-detection message matching and sorting are deterministic under any system language.
- `--upgrade` / `--check-upgrade` 在加载配置前也跟随已安装的 `NOTIFY_LANG`；`sudo` 重新执行时传递 `--lang`。
  `--upgrade` / `--check-upgrade` follow the installed `NOTIFY_LANG` even before config load; `--lang` is passed across the `sudo` re-exec.
- Telegram 发送：超长消息截断到 4096 上限；对 4xx（429 除外）不再重试。
  Telegram send: truncate over-long messages to the 4096 cap; do not retry on 4xx (except 429).
- 发行版识别用 `ID_LIKE` 兜底衍生版（Oracle Linux/CloudLinux 等）；探测 `needs-restarting -s` 支持，老版本回退“仅按整机重启”并给出可见提示。
  Distro detection falls back to `ID_LIKE` for derivatives (Oracle Linux/CloudLinux); probe `needs-restarting -s` support and degrade to reboot-only with a visible note on older dnf-utils.
- 安装器：全新安装失败也会回滚（先快照 + ERR trap），回滚会删除本次新建的文件；写任何系统文件前先校验配置；升级始终写入当前 `CONFIG_VERSION`；备份目录设为 `0700` 且只保留最近 3 份（含 token 副本）；`--telegram-token` 提示改用 `--telegram-token-file`。
  Installer: fresh-install failures now roll back too (snapshot + ERR trap), and rollback removes files this run created; config is validated before any system file is written; upgrades always write the current `CONFIG_VERSION`; backup dirs are `0700` and pruned to the most recent 3 (they hold token copies); `--telegram-token` warns to prefer `--telegram-token-file`.
- 引导脚本 `sun.sh`：`--verify-signature auto` 在有 gpg 时按 `required` 严格验签（fail-closed，与 `--upgrade` 一致），仅在无 gpg 时退回 sha256；`--base-url` 必须为 https；`upgrade` 模式走统一的 `/dev/tty` 路径。
  `sun.sh`: `--verify-signature auto` verifies strictly like `required` when gpg is present (fail-closed, matching `--upgrade`), falling back to sha256 only without gpg; `--base-url` must be https; `upgrade` mode uses the unified `/dev/tty` path.
- systemd 单元新增 `UMask=0077`、`SystemCallFilter=@system-service`。
  systemd unit gains `UMask=0077` and `SystemCallFilter=@system-service`.
- 打包/CI：`package.sh` 增加 `RELEASE=1` 信号，且只要存在 `vVERSION` tag 即强制签名；CI 的发布校验改为 checkout 对应 tag、校验 40 位指纹、遍历所有 tarball 资产。
  Packaging/CI: `package.sh` adds a `RELEASE=1` signal and requires signing whenever a `vVERSION` tag exists; the release-verify job checks out the released tag, validates the 40-hex fingerprint, and verifies every tarball asset.
- 内部重构：安装/菜单/测试/卸载脚本共用 `files/lib.sh`（`m`/`say` 双语输出、os-release 读取、后端检测），消除重复；运行时二进制与 `sun.sh` 引导脚本仍刻意自包含。
  Internal refactor: the install/menu/test/uninstall scripts share `files/lib.sh` (bilingual `m`/`say`, os-release reader, backend detection), removing duplication; the runtime binary and the `sun.sh` bootstrap remain intentionally self-contained.
- 文档：一键安装/升级命令的域名改为专用子域名 `https://sun.xxv.cc`（脚本挂在根路径），替换原 `https://xxv.cc/sun.sh`。
  Docs: the install/upgrade one-liners now use the dedicated subdomain `https://sun.xxv.cc` (script served at the root path), replacing `https://xxv.cc/sun.sh`.

- 引导脚本 `sun.sh` 纳入语言体系：交互运行时**第一步即提示选择语言**（中文 / English），其自身输出随之单语显示；也支持 `--lang zh|en` 与 `UI_LANG`/`SUN_LANG`。所选语言会传给目标脚本（菜单/安装器因此不再二次提示）；非交互（`--non-interactive`）或无可用终端时不提示，交由目标脚本按默认处理。
  The `sun.sh` bootstrap joins the language system: when run interactively it **prompts for the language as the first step** (zh / en) and renders its own output in that language; it also honors `--lang zh|en` and `UI_LANG`/`SUN_LANG`. The chosen language is passed to the target script (so the menu/installer do not prompt again); it does not prompt when `--non-interactive` is requested or no terminal is available.
- README（中/英）更新：补充首步语言选择与 `--lang`、已签名的 `security-update-notify --upgrade`，并修正 dnf 检测说明为 `needs-restarting -s`。
  README (zh/en): document the first-step language selection and `--lang`, the signed `security-update-notify --upgrade`, and correct the dnf detection note to `needs-restarting -s`.

## 1.7.0

- 交互体验：安装器、菜单、检查/诊断、卸载等终端交互不再中英文混排。进入时第一步选择语言（中文 / English），之后全部按所选语言单语显示；新增 `--lang zh|en` 参数与 `UI_LANG`/`SUN_LANG` 环境变量。
  Interactive UX: the installer, menu, check/doctor and uninstall no longer mix Chinese and English. A language is chosen as the first step (zh / en) and all subsequent terminal output is shown in that single language; adds a `--lang zh|en` option and `UI_LANG`/`SUN_LANG` env vars.
- 所选界面语言同时作为 Telegram 通知语言（`NOTIFY_LANG`）的默认值，去掉安装中重复的“通知语言”提问；仍可用 `--notify-lang` 单独覆盖。
  The chosen UI language also becomes the default Telegram notification language (`NOTIFY_LANG`), removing the duplicate prompt; `--notify-lang` still overrides it.
- 发布安全：正式 tag 构建强制签名（`package.sh` 在 `vX.Y.Z` tag 指向当前提交时要求 GPG 签名，无私钥则失败）；release 发布后 CI 用仓库内公钥校验产物的签名与指纹（只验证、不在 CI 内签名，发布私钥保持离线）。
  Release security: tagged builds require a signature (`package.sh` enforces GPG signing when `vX.Y.Z` points at HEAD), and after a release is published CI verifies the assets' signature and fingerprint with the repo public key (verify-only; the private key stays offline).
- README 新增动态 release 版本徽章（自动跟随最新 release）。
  README gains a dynamic release-version badge that tracks the latest release.

## 1.6.0

- 安全（自升级信任链）：`--upgrade` 不再 `curl https://xxv.cc/sun.sh | bash` 执行未校验的远程脚本。改为直接下载 GitHub 发布包，校验 sha256，并用本程序内置（pin）的指纹强制校验 GPG 签名，**默认 fail-closed**（缺少 gpg/签名即拒绝升级；可用 `SECURITY_UPDATE_NOTIFY_UPGRADE_ALLOW_UNSIGNED=1` 显式放行仅 sha256 的升级）。非 root 时改为 `sudo` 重新执行本地受信二进制，而非管道远程脚本。
  Security (self-upgrade trust chain): `--upgrade` no longer pipes an unverified remote script into root bash. It downloads the GitHub release directly, verifies sha256, and requires a GPG signature against a pinned fingerprint — fail-closed by default.
- dnf 后端降噪：不再因裸 `needs-restarting` 列出“仍在使用旧库的普通进程”就触发提醒（这类列表在长期运行的系统上几乎总是非空）；改为以 `needs-restarting -s`（需要重启的 systemd 服务）作为关注信号。整机重启判断优先匹配 `needs-restarting -r` 的输出文案，避免把命令报错（任意非零退出码）误判为“需要重启”。
  dnf backend noise reduction: stop alerting merely because bare `needs-restarting` lists processes using outdated libraries; use `needs-restarting -s` (services) as the attention signal, and detect reboot from the `-r` message rather than from any non-zero exit code.
- `uninstall.sh --purge-config` 现在会一并删除 `/var/backups/security-update-notify`（其中含 `telegram.env` 的 bot token 副本）与轮转日志。
  `uninstall.sh --purge-config` now also removes `/var/backups/security-update-notify` (which held bot-token copies) and rotated logs.

## 1.5.3

- Patch release: fix CI smoke-test shell quoting after the dynamic version check change.

## 1.5.2

- Patch release: make CI container smoke test validate the current script version dynamically instead of hardcoding `1.5.0`.

## 1.5.1

- Patch release: include CI fixes after v1.5.0 for ShellCheck compatibility and packaging without a CI signing secret key.
- Fix alert hash formatting argument count.

## 1.5.0

- 新增明确升级入口：`security-update-notify --check-upgrade`、`security-update-notify --upgrade`、`sun.sh upgrade`。
- 升级前自动备份关键文件到 `/var/backups/security-update-notify/<timestamp>`；安装/升级失败时尝试自动回滚。
- 安装/升级后默认运行自检：版本、systemd unit 校验、doctor（跳过 Telegram 联通性）。
- 新增 `NOTIFY_UPGRADE` / `--notify-upgrade`：升级成功后可发送 Telegram 通知。
- 新增 `CONFIG_VERSION=2`，为后续配置迁移预留稳定字段。
- 发布包支持可选 GPG detached signature；`sun.sh` 新增 `--verify-signature auto|required|off`。
- CI 增加升级默认值与通知回归覆盖。

## 1.4.0

- Telegram OK/告警提醒新增公网 IP 字段，默认运行时自动获取，便于多 VPS 场景下快速识别服务器。
- 新增 `PUBLIC_IP` 与 `INCLUDE_PUBLIC_IP` 配置项；可手动固定 IP，或关闭通知中的公网 IP 显示。
- 安装器支持 `--public-ip`、`--include-public-ip` 与 `--notify-ok` 参数，并会把对应配置写入 `telegram.env`。
- 安装器升级体验改进：重新运行安装器时会读取已有 `telegram.env` 和 timer 时间，未显式覆盖的选项自动沿用旧配置。

## 1.3.2

- 运行时及安装器中所有 Telegram API 调用新增 bot token 格式校验（`^\d+:[A-Za-z0-9_-]+$`），作为 URL 注入纵深防御。
- 运行时脚本明确注释说明 `set -uo pipefail` 故意省略 `-e` 的设计意图。
- systemd service 新增 `ProtectHostname`、`RestrictNamespaces`、`RestrictRealtime` 硬化指令。
- CI 新增 ShellCheck 静态分析步骤。
- `.env.example` 新增关于未引号值中 `#` 字符需要用引号包裹的说明。

## 1.3.1

- 修复 Telegram OK/告警提醒总是中英双语同屏的问题；`NOTIFY_LANG=zh|en` 现在只控制实际发送中文或英文。
- 更新安装器、`.env.example` 和 README 中关于 `NOTIFY_LANG` 的说明，避免将它描述为双语显示顺序。
- 加固安装器写入 `telegram.env` 的引用格式，避免 `HOST_LABEL` 中的空格或 `#` 被写成运行时不可还原的值。
- DNF 自动更新配置备份改用 security-update-notify 专用命名；卸载清理仍兼容旧版备份命名。
- 去重哈希纳入 `NOTIFY_LANG`，切换通知语言或升级到新版后不会被旧语言告警状态错误抑制。
- 引导安装脚本解包前额外拒绝符号链接、硬链接等非普通文件条目。

## 1.3.0

- 所有终端交互、帮助、菜单、错误、诊断输出和安装预检 Telegram 测试消息改为中英双语同屏。
- Telegram OK/告警提醒改为中英双语同屏；`NOTIFY_LANG=zh|en` 现在控制中文或英文优先显示顺序。
- README、`.env.example`、systemd 描述和 needrestart 配置注释同步更新为中英双语说明。
- 发布打包改为白名单复制明确文件，避免未跟踪本地文件或维护笔记误入 release。
- 收紧 DNF automatic INI 写入的键匹配，并修正 DNF 模拟重启测试摘要格式。

## 1.2.2

审计加固与发布流程改进。

- 引导脚本在无 TTY 环境下改为明确报错，不再尝试直接重定向不可用的 `/dev/tty`。
- 打包脚本拒绝在 release 文件存在未提交修改时打包，并优先使用匹配 tag 的 commit 时间生成可复现 tarball。
- 安装器移除 Telegram `getMe` 的字符串二次匹配，统一使用 JSON `ok` 字段判断。
- 诊断和运行时脚本不再 source `/etc/os-release`，改为解析需要的 allowlist 字段。
- apt 自动更新配置每次覆盖前都会创建带时间戳的备份，同时保留首次安装备份供 purge 恢复。
- dnf 配置恢复逻辑不再解析 `ls` 输出，改用 `find` 按修改时间选择最新备份。

## 1.2.1

修复一键安装与安装后测试流程。

- 修复 `curl ... | sudo bash` 在校验 release 包后可能卡住的问题：引导脚本不再在执行目标脚本前整体切换 stdin，而是在最终 exec 菜单/安装脚本时才接入 `/dev/tty`。
- 修复运行时 Telegram API 响应判断中的 shell 引号问题，避免安装后发送测试消息时报 Python `SyntaxError`。
- 诊断脚本同步使用 JSON 解析判断 Telegram `ok` 字段，避免字符串匹配与 shell 引号交互导致误判。
- 加固引导脚本：校验版本字符串、规范解析 `.sha256`、检查 tar 包路径并使用 `--no-same-owner` 解包。

## 1.2.0

安全性与用户体验改进。

- 新增 `.env.example` 与 `--env-file`，并保留 `--telegram-token-file`，便于自动化安装时避免 token 出现在 shell history 或进程列表；`.env` 支持未引号值的行尾注释与大小写布尔值。
- Telegram 通知新增中英文双语配置：`NOTIFY_LANG=zh|en`，安装时可选择，默认中文。
- Telegram 提醒摘要改为更易读的人工摘要，减少直接暴露 `needrestart` 原始输出；README 示例已同步新版格式。
- 增强 systemd service 基础硬化，并避免在服务运行时把 Telegram token 暴露到 curl 命令参数中；Telegram 调用会在 Python 进程启动后移除临时环境变量。
- `test.sh` 默认遮蔽 Telegram Chat ID，使用 `--verbose` 才显示完整值。
- 发布包改为使用可复现 gzip 元数据。
- apt 后端不再覆盖发行版默认 `Origins-Pattern`，只设置本工具需要的 unattended-upgrades 本地策略；首次安装会备份 `20auto-upgrades`，purge 时恢复。
- 移除运行时对 `curl` 的依赖，Telegram 调用统一使用 Python 标准库。
- 运行时与诊断脚本不再 `source` 配置文件，改为 allowlist 解析，降低 root 执行配置文件的风险。
- purge 卸载会尝试恢复 SUN 创建的 apt/dnf 配置备份。
- 打包前会清理旧版本 dist 产物，避免 CI/发布混入旧包。

## 1.1.1

安全与发布质量修复。

- 修复 Telegram 配置值写入方式，避免 root 脚本 `source` 配置文件时出现 shell 注入风险。
- 修复 DNF 后端重启检测逻辑，避免 `needs-restarting -r` 的非零退出码中断通知流程。
- 确保全新安装时，会先安装 Telegram 预检所需的最小依赖，再验证 token 和 chat ID。
- 改进卸载流程，清理 service、timer 与 logrotate 集成。
- 改进安装器与引导安装脚本的缺参提示。
- 改进配置缺失时的测试失败提示。
- 使用通用 service 描述，避免绑定个人环境。
- 增加发布打包与 sha256 校验流程。

## 1.1.0

多发行版支持与发布准备更新。

- 运行时工具改名为 `security-update-notify`。
- 新增 Debian/Ubuntu 的 `apt` 后端。
- 新增 RHEL/Rocky/AlmaLinux/Fedora/CentOS Stream/Amazon Linux 2023 的 `dnf` 后端支持层级。
- 新增交互式菜单：安装/升级、卸载、诊断。
- 新增 Telegram 预检。
- 新增 `--allow-best-effort`、`--version`、`--doctor`。
- 新增日志文件与 logrotate 配置。
- 新增网站托管的一键引导安装脚本。
- 新增生成 `.tar.gz` 和 `.sha256` 的打包脚本。

## 1.0.0

初始 Debian/Ubuntu 版本。

- 配置 unattended security updates，不自动重启。
- 增加 reboot-required 与 `needrestart` 检测。
- 增加 Telegram 通知，并对相同告警做去重。
- 增加 systemd timer 定时运行。
