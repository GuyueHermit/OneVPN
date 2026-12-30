# OneVPN v2.7.0 验收记录

[升级和回退](release.md) · [复测环境](../../TESTING.md) · [客户端](interop.md) · [门户](portal.md) · [选线和恢复](selection.md) · [服务长稳](soak.md)

本次从 [v2.6.7](https://github.com/GuyueHermit/OneVPN/tree/9577742312f5f60db1a6e1b738c7f38d8d02a863) 建立 `codex/onevpn-v2.7.0` 分支。发布源码以 [v2.7.0 标签](https://github.com/GuyueHermit/OneVPN/tree/v2.7.0) 为准。系统安装、断网、重启和卸载都在一次性 QEMU 客机内完成。桌面端的失败响应和中断只由本地回环测试服务模拟。只用测试域名、临时身份和本地签发机构，不访问生产 VPS。

## 如何读这份记录

- 各项结果按表内的验证范围填写。原版现象包括直接复现和代码对照。缺少新接口引起的测试错误单独记录，不能据此推断旧用户都遇到了故障。
- 普通检查从仓库根目录执行 `python3 -B tests/verify.py fast`。下表的 `browser`、`engine`、`upstream` 为同一命令的其他组。`engine` 在仅有回环的网络空间中运行。浏览器与内核依赖见[安装步骤](../../TESTING.md#浏览器与实际内核)。
- **下表中客机命令只能在专用实验机执行。** 例如 `changes drift edited` 对应 `python3 -B tests/verify.py vm --disposable-qemu --case changes -- drift edited`。第一项选脚本，后面的内容是该脚本的参数。没有参数时省去最后的 `--`。换测试组前恢复对应的快照。日志只保留去除身份的结果，不发布临时配置、诊断原文或虚拟机镜像。
- 测试名及源文件均可在 [tests](../../tests/) 或[程序目录](../../)核对。设备测试用不同的本地客户端、隧道和应用连接做正反向对照。没有把“端口已打开”视作代理成功。

## 修复与优化

| 编号与结论 | 原版现象及改动位置 | 环境、复测与结果 |
| --- | --- | --- |
| B01 已通过 | UFW 规则备注变化时，旧版的 4 类身份操作全部拒绝。改备注或停用 UFW 后，换证都返回 1，HTTPS 仍是旧证书。`exposure.py`、`deployment.py` 分开核实原有差异、实际写入和回滚目标 | Debian 12，`changes drift edited`、`changes drift disabled`、`changes missing`。两种状态下实际读到新叶证书。撤销后的链接返回 404、原节点不能建立新连接，其他身份有效。补规则后强制健康检查失败，恢复原缺口、结束事务并保留告警，再修复通过 |
| B02 已通过 | 旧版订阅策略事务中断，跳跃服务先因恢复记录跳过，重启后事务已结束但转发表消失，检查返回 1。`exposure.reconcile_hop` 和 `deployment.py` 对照最终记录核实实际规则 | Debian 12，`changes stage` 后重启再 `changes verify`。3 种事务 × 2 种服务顺序均通过。每次逐一实连主端口和 8 个跳跃端口，另持续请求跨过两次 30 秒周期。`changes collision` 保留外部同名表及事务，解决冲突后可重试。停用跳跃的回归见 `test_management270.py` |
| B03 已通过 | 原重试总等待 2.7 秒，短于 30 秒冷却。`portal.py`、`downloads.py` 增加首段重试、共用等待预算和剩余冷却时间 | `browser` 中 `portal_transfer.py` 3/3。每种浏览器均使用实际下载处理器跑过完整的 30 秒冷却。另测 429、503、5 秒繁忙、日期、过期、非法值、中断、取消、换版、损坏与用户重试。`test_downloads.py` 用可控时钟核对倒计时 |
| B04 已通过 | 旧版重复设置 IPv4 出口两次均切换目录，核心和网页进程都更换。`onevpn.unchanged` 比对目标、凭据、进程与服务 | Debian 12，`changes egress`，IPv4、IPv6、双栈各连续重复两次，目录、凭据、两个 PID 和活动连接不变。停止核心后拒绝误报。`network policy` 另测重复设置订阅 |
| B05 已通过 | 旧版通过 TLS-ALPN-01 初装后，80、443 均空闲，显式网页 443 预览仍返回 1。`onevpn.py` 调整规划顺序及迁移提示 | Debian 12 + Pebble，`patch tls`。占用时拒绝且保留其他监听，释放后提示 HTTP-01 和 TCP 80。签发失败回滚，重新签发后网页到 443，身份保持。`patch http` 及 `test_management270.py` 补测端口和验证方式 |
| B06 已通过 | 同端口换身份且只重启网页，旧版 `check`、`renew` 均返回 0，实际仍只能使用旧身份。`services.runtime_state` 核对程序、systemd 定义、加载的凭据与 PID | `changes loaded`、`doctor runtime`、`test_management270.py`。新旧 HY2 身份实连结果随核心重载反转。旧证书、相同字节但不同可执行文件、服务覆盖、缺权限、PID 切换和服务停止分别核对。未确认状态不报通过 |
| B07 已通过 | 旧版 QUIC 摘要漏掉 Naive。`performance.transports` 根据协议和实际监听分别报告 | Debian 12，`ports stats` 覆盖 REALITY + Naive、纯 TCP、完整、推荐跳跃 4 组。Naive 两种传输均有监听，网页 HTTP/3 单列，未从套接字推断客户端正在用什么 |
| B08 已通过 | 旧统计范围跟随调参列表。`performance.udp_observations` 按主监听、协议族和核心进程打开的套接字核实归属 | `ports stats` 逐项核对 `ss` 的收发、缓冲上限和丢弃。含 HY2、TUIC、SS、Naive、WireGuard、OpenVPN，不重复统计跳跃端口。`test_observation270.py` 测未知、缺权限、外部端口、计数回退。`udp` 测中断和恢复 |
| B09 已通过 | 仅比较部分端口会漏掉地址变更。`onevpn.migration_notice` 分别提示主账号、设备和原生客户端 | `ports migrate` 在未用过 OpenVPN、已停用、使用中 3 种状态下各做 5 次迁移，涵盖域名、IP、网页端口和同时变更。预览无写入，主账号和设备实际 TLS 请求通过。仅改网页端口保留证书。主机名改变时，移除停用的 OpenVPN 旧证书，在用的重新签发，其余身份和节点端口保留。`test_management270.py` 另核对规则刷新 |
| B10 已通过 | 最近成功记录可能早已失效。`renewal.py` 独立评估计划、检查新鲜度、开机补跑、失败与证书余量 | `test_observation270.py`、`recovery --status`、`doctor`。验证 6 小时 30 分、12 小时 30 分边界和回拨、损坏、失败、恢复、外部证书，不混淆 48/24 小时证书告警。[定时器实测](soak.md) |
| B11 已通过 | 旧版先撤销部分服务或规则，失败后缺少进度。`removal.py` 先预检、持久记录并保留重试入口 | Debian 12 和 Ubuntu 22.04，`removal stage-boot`，重启后 `removal check-boot`。7 个清理阶段强制结束进程，重新安装复用原身份并实连。`removal terminal` 在 CLI 删除后中断，用单文件安装器收尾。受管文件改动、外部文件、SSH、手工规则和内核参数均核对 |
| B12 已通过 | 平台名被内层包名覆盖。`portal.py` 拆开两个变量 | `test_portal.py` 断言 5 类平台标题，`portal_browser.py` 在 3 种浏览器核验无脚本入口、包名、切换、窄屏和键盘 |
| O01 已通过 | 旧订阅全局 IPv6 跟随 VPS 出口。`profiles.py`、`onevpn.py` 增加独立设置，新装 `auto`，升级 `legacy` | `address_engine.py` 在 Mihomo、Concord 各验 27 组。双栈客户端能经 IPv4 VPS 代理并直连仅 AAAA 的本地服务。`transports native` 用原生客户端核对三种出口。[配置、引擎与真机边界](interop.md) |
| O02 已通过 | 私密网页内嵌图片、样式和脚本。`portal.py`、`profiles.py`、`services.py`、`deployment.py` 按内容路径安装、切换、保留旧资源 | `portal_cache.py` 3/3，`migration` 与 `capacity` 通过。完整模式 32 个设备，同输入 `web.json` 从 1,164,548 降到 471,693 字节。额外长证书触发拒绝并保留旧部署。[原始对照与口径](portal.md) |
| O03 已通过 | 旧缓存可无限累积，只看文件状态还可能漏掉同一时刻的等长损坏。`downloads.py`、`onevpn.py` 引入配额、预留、使用记录、读取保护和分块复核 | `portal --pressure`、`portal`、`test_quota270.py`、`test_downloads.py`。实际触及 1 GiB、六路慢读、第七路 5 秒重试、旧包超额迁移及重启后清理通过。ARM64 损坏复现与复测见下 |
| O04 本地联调通过 | 检查分散，客户端与服务器证据易混淆。`doctor.py`、`onevpn.py` 新增只读分层报告、JSON 和可选探测 | `doctor`、`doctor runtime`、`doctor network` 和 `test_doctor270.py` 核对四种退出码、超时、双栈 TLS、DNS、定时器、权限、脱敏及未知项。OneClash 1.3.6、1.5.0 两端配置生成器接两种内核共 8 条路径通过。匿名报告在已安装实例验证。未做手机界面与公网入站验证。[联调说明](interop.md) |
| O05 部分验证 | 旧版只有小规模回归。`experiment.py`、`experiment_lab.py`、`experiment_report.py` 按独立种子、周期、实际路径和尝试记录 | 采用缩减后的真实周期实验，保留默认设置。未把先导、对照和复测算进全部 172,800 个正式用例。见[样本和缺口](selection.md)、[服务长稳](soak.md) |
| O06 已通过 | 旧工作流未直接运行浏览器及真实内核。`tests/verify.py`、`tools/distribution.py`、[GitHub 工作流](../../.github/workflows/verify.yml) 分层验证 | [单一订阅版的快检、浏览器、真实内核](https://github.com/GuyueHermit/OneVPN/actions/runs/52679504144) 全部成功。离线、浏览器、真实内核、客机和上游抽查分别记录。需要 root 的客机检查不在 PR 中运行 |

## 实际运行环境

主机为 Windows x64，浏览器使用 Playwright 1.66.1。来宾机使用 QEMU 11.2，amd64 使用 WHPX 硬件加速，arm64 使用 TCG 指令仿真。网络实验使用回环或只通往本地回显服务的网络空间。服务端为 sing-box 1.14.10、Caddy 2.11.9、lego 5.10.3。客户端为 Mihomo 1.19.36、FlClash 0.9.7 的 Concord。下载源和固定摘要见 [release.py](../../release.py)、[dependencies.py](../../tests/dependencies.py) 及 [rules.sha256](../../tests/rules.sha256)。

| 系统 | Linux 内核和 Python | 安装与升级 | 离线通过 / 失败 / 跳过 | 实际内核通过 / 失败 / 跳过 |
| --- | --- | --- | ---: | ---: |
| Debian 12 amd64 | 6.1.0-59-cloud-amd64，3.11.2 | 干净安装、v2.6.7 升级、重复安装、两版退回与再升级 | 382 / 0 / 0 | 9 / 0 / 0 |
| Ubuntu 22.04.5 amd64 | 5.15.0-208-generic，3.10.12 | 干净安装、v2.5.6 升级、重复安装、两版退回与再升级 | 382 / 0 / 0 | 9 / 0 / 0 |
| Ubuntu 24.04.5 amd64 | 6.8.0-155-generic，3.12.3 | 干净安装、v2.6.7 升级、交互升级、完整模式和原生客户端 | 382 / 0 / 0 | 9 / 0 / 0 |
| Ubuntu 26.04.1 amd64 | 7.0.0-48-generic，3.14.4 | 干净安装、候选版之间的升级与重复安装、缓存压力 | 382 / 0 / 0 | 9 / 0 / 0 |
| Debian 13 arm64 | 6.12.122+deb13-cloud-arm64，3.13.5 | 干净安装、候选版之间的升级与重复安装、两个真实 ARM64 内核分别实连主账号和设备的 5 条传输 | 382 / 0 / 0 | 9 / 0 / 0 |

- 原版在四个 amd64 系统各跑完 291 项，零失败、零跳过。Windows 首次原版检查的两项 OpenSSL 测试缺少正确的配置路径，调整测试进程环境后通过 289 项、跳过 2 项。原版两类浏览器脚本各跑三种浏览器。
- Windows 新版通过 376 项，跳过 6 项 POSIX 专用测试。分别依赖进程闹钟、文件打开期间替换、已删除文件仍有读者、两处 SIGKILL 和 systemd 动态用户。Linux 已执行这 6 项。Windows 的版本检查在 Git Bash 内映射 Python 路径。
- 新版所有 Linux 系统的脚本语法、安装器版本、单文件重建和离线发现测试均通过。在 Debian 12 另以不可写源码、普通账号、仅回环网络和 `strace` 复核。未见测试访问现用凭据、服务端安装目录或真实的管理程序，向回环外的连接数为 0。
- 新版浏览器 9 项，失败、跳过、未执行均为 0。另用两种内核分别核对广告关闭、广告例外和进程规则，6 项通过。模拟 Shadowrocket 请求头的实连见[客户端联调](interop.md)。`device_health.py` 在两种客户端 IPv6 状态下检查 3 台设备，240 次健康探测成功，24 次主动断开全部检出。真实联网环境、iOS 应用和移动设备上的 VPN 授权流程未测。
- 客机用例按场景独立执行。下面的数字是脚本内断言覆盖的操作或场景数，和离线测试发现的用例数不同，不作相加。

## 升级、撤销与恢复的复测顺序

1. 在使用自备测试证书、仅 IPv4 出口的旧版快照上，保留 1 台独立设备，使用新版源码运行 `migration`。先读取原始订阅并实连，再预览，模拟发布文件切换后的异常。确认配置快照、运行环境、旧资源路径、订阅和身份恢复，之后才执行升级、重复安装、`auto` 和 `legacy` 往返。v2.5.6、v2.6.7 均通过。每条升级路径另核对主账号和设备的命令行链接及 120 个 HTTPS 响应，主动退版再升回新版后各复核 120 个响应。
2. 另将 Debian 12 的 v2.6.7 装成推荐模式，托管 UFW，HY2 跳跃 23000–23007，增加两台设备。保留已下载的 15 项节点。首次升级核心、网页均换 PID。升级后沿用旧出口语义，域名、端口、跳跃、凭据、规则及 15 个旧节点实连均保持。重复安装两个 PID 均未变。`changes drift` 使用带备注的 SSH 放行项和两台设备，分别验证更改备注和停用 UFW。
3. `deployment` 不带额外参数。12 种异常依次覆盖下载、摘要、配置、磁盘、systemd、版本不兼容、Caddy、sing-box、订阅、强制结束进程、调参期间强制结束及恢复再失败。追加三次覆盖更新、换链接、全轮换、再次中断和 CLI 管理检查。仅恢复最近成功的身份。`deployment stage-boot` → 客机重启 → `deployment verify-boot` 验证开机恢复。
4. `changes stage policy hop-first` → 客机重启 → `changes verify`。对 `policy`、`link`、`challenge` 分别测试 `hop-first` 和 `recover-first`。每种都在进程被强制终止且 `pending.json` 存在时重启，核对启动 ID、服务顺序、nftables、重复恢复和实际代理请求。原版 `policy hop-first` 复现跳跃服务跳过、事务消失但转发表缺失，单独启动跳跃服务后检查才恢复。新版不需要这一步。
5. `network policy` 核对仅改策略与固定 HY2 端口不关闭已有连接，`network rollback` 核对 UFW 和 nftables，`network devices` 验证设备隔离。另跑 `naive` 和 `naive rotate` 核对同端口 TCP 与 UDP 传输、分设备身份和旧凭据撤销。只换链接时，旧下载节点仍能使用，已失效的链接则不能再取配置。
6. 用本地 Pebble 2.10.3 和临时 CA 跑 `patch failure`、`patch kill`、`patch edited`、`patch http`、`patch tls`，用独立起点跑 `patch cycle`。用 `recovery --interrupt`、`recovery --status` 等覆盖旧证书过期、续期和故障后记录。外部证书不依靠模拟签发，直接以新密钥和证书验证 HTTPS 叶证书变化。
7. `upgrade` 运行精简、推荐、完整和四种自选模式的预览、回车保留、非交互覆盖，共 7 组。`egress` 核对缺失或相反的路由，`udp`、`udp stage-boot` 和重启后的 `udp verify-boot` 核对系统参数保护。没有对宿主机或生产环境调参，也未替换真实服务器内核。
8. `capacity` 在无托管 UFW、无跳跃的起点测试 32 台设备和主账号，精简、推荐、完整模式分别核对 1,980 个订阅及导入页响应。[容量和请求记录](portal.md#实际服务和限制)。超限测试使用长证书，拒绝后再次核对配置和服务。`removal` 先测不可用的 UFW 和人为改动，再在清理 UFW、跳跃、服务、参数、缓存、单元、文件后分别中断。保留外部对象和私有数据，重新安装后用原身份实连。
9. 主动退版独立测试。示例为 `downgrade v2.6.7 /root/base/OneVPN.sh` 和 `downgrade v2.5.6 /root/v256/OneVPN.sh`。脚本内置旧版摘要。先建立客户端双栈策略、Naive、自定义配额和可校验缓存。旧版保留新字段及文件但不再执行相应策略，v2.5.6 丢失 Naive 身份。旧版在本次 Debian 12 精简镜像上查询不到动态用户，两个旧版的缓存 HEAD 均为 502，Ubuntu 22.04 上均为 200。重新升级后同一缓存均返回 200。**旧版已知失败及身份丢失均未计成无损回退。**

最终的服务端代码见 [315014e](https://github.com/GuyueHermit/OneVPN/commit/315014e1570b5bab3b0aa14dbdc5f07d941d4dfd)。单文件安装器 SHA-256 为 `775b7ed5c1b38934e49dfdd4d4821a1058595e7117fd5443a0f8d83a78678d8a`。上表覆盖整个开发期。收敛为单一订阅后，在 Debian 12、Ubuntu 22.04 和 24.04 复测新装与升级，在 Ubuntu 26.04 和 Debian 13 arm64 已装实例上覆盖升级。五个系统均复测离线检查和实际内核。四台实例共 9 个身份，另核对 540 个 HTTPS 响应。Safari 取得导入页，Shadowrocket 和 Mihomo 得到字节一致的 YAML，9 个旧地址对三种请求头的 GET 和 HEAD 都返回 404。

[早期候选版](https://github.com/GuyueHermit/OneVPN/commit/315f6bc29828694b8e6adc1d8723f19bbe7eb465)和最终服务端各执行了 6 次中断后整机重启。每次在两次幂等恢复检查后，分别验证主账号和独立设备各 5 条隧道，另测 1 个固定端口及 8 个跳跃端口。两轮均为 114/114。两轮各有一次重启初期 SSH 握手失败，重连后先核对启动标识已变化，接着验证原有中断状态。没有从快照重新开始该用例。

## 试验中发现的异常

| 发现 | 处理与复查 |
| --- | --- |
| 最初的管理回归在旧源码中有 2 个断言失败、7 个接口或运行错误 | 对应早期 9 项测试。随后在旧实例上实测同出口、已加载凭据、UFW、续期、跳跃服务顺序和证书端口迁移。保留新版的异常与成功路径测试 |
| 缓存可能清掉同名日期备份，旧缓存已超额时仅命中不会触发回收 | 只清理能确认格式和归属的残留，在服务启动时核对配额。4 个 amd64 系统均通过 1,073,741,824 字节预算、历史超额、原子替换、六路合计 192 MiB 慢读、繁忙降级和重启检查 |
| ARM64 的 `test_no_unverified_fallback` 暴露旧的文件状态复用问题 | 100 次等长改写中 29 次文件状态相同，29 次均误读。加入整包验证时计算的分块摘要后，200 次改写均拒绝，其中 43 次状态相同。另用固定文件状态验证跨块、后缀、错误 If-Range、整包和 HEAD。发现损坏后只有整包复核通过才可恢复 |
| 仅启用回环但没有默认路由，4 组完整传输里的 WireGuard 失败 | 仅加虚拟接口或本地地址仍失败，默认路由指向隔离回环或隔离测试网卡时分别成功。修正客机环境后两内核共 12 组通过。另有系统 WireGuard 和原生 OpenVPN 的独立验证 |
| ARM64 仿真下 Mihomo 首个业务请求偶发 502，独立重复 8 次复现 3 次 | 延迟本地规则源 750 毫秒，发现早期连回环地址也会出现 502。内核处理完初次 503 响应后才开始转发。测试改用单独的回环 IP 检查就绪，不提前解析被测域名，不重试分流断言。原场景连续 10 次通过。应用刚启动时仍可能要等待内核就绪 |
| Ubuntu 22.04 上 Concord 曾在规则下载后把国内站点送入代理。重复 20 次复现 1 次。另有 80 次中 2 次未读到完整的拦截日志 | 在回环控制接口观察到规则文件已落盘，已装载条目仍为 0，稍后增至 108,671。现在等各组规则加载，再发一次被测请求。拦截请求从本次日志起点等到对应规则和 `REJECT` 出现。未重试业务请求。Debian 12、Ubuntu 22.04 和 24.04 合计再测 Concord 60 次、Mihomo 40 次，100/100 通过 |
| 实验写入中断，下一轮的开始记录使归档统计报错 | `test_resume_after_interrupted_write_keeps_both_attempts_and_the_torn_line` 先截断 JSON 再续跑，保留损坏残片和已开始的尝试。另在 Debian 12 实际发送 SIGINT，中断一次后沿用同一输出，复跑 69.278 秒完成。两次尝试只产生一条可用样本，见[运行方法](selection.md#复查与续跑) |
| 对照 Windows 与 Ubuntu 的实验报告时，14 个均值的末位舍入相差 0.001，清单核对器还发现路径排序不同 | 在 Python 3.10 上复现了调换样本顺序会改变结果的问题。对浮点样本改用 `math.fsum`，对 ZIP 和清单按统一的相对路径排序。修复前后 Windows 的 130 个数据和图表文件均保持原始内容，修复后的两端重建结果逐字节相同。详见[离线复算](selection.md#离线复算) |

## 分发和上游

- [启动器测试](../../tests/launcher.py) 用本地替身核对 5 条路径。发布附件成功、标签回退、同目录离线包、两个来源不可达、摘要不匹配。错误包不会执行。`tools/distribution.py` 从同一提交的 Git 原始字节生成 ZIP。核查方法见[发布文件复验](../../TESTING.md#每次改动)。
- [12 月 29 日的记录](https://github.com/GuyueHermit/OneVPN/blob/626b4f8300695e7a2b57675719b7e98dac5312d9/docs/v2.7.0/upstream.json) 与 [12 月 30 日的复查](upstream.json) 均在 2026 年进行，涉及 7 个仓库。两次的包元数据均为 55/55，在线规则文件分别为 5/5 和 4/4。后一轮只校验通用订阅使用的 4 个 MRS 文件。安装包总量从 4,806,934,369 变为 4,807,305,613 字节，差异仅涉及 OneClash 的 6 个包。
- OneClash 升至 v1.5.0 后，一份同名本地 Windows x64 构建与上游记录不符，校验器拒绝使用。随后直接取得[官方发布](https://github.com/GuyueHermit/OneClash/releases/tag/v1.5.0)的两份 Windows 和四份 Android 文件，共 376,099,451 字节。6 份正文的格式、长度和 SHA-256 均吻合。另复用已核验的 2 个 FlClash Linux 包。两次各验证 8 个正文，其余 47 个只查元数据。`portal` 中 55 项 HTTP 传输检查使用本地合成包。
- 上游版本会变化。上述检查只针对记录内当时的版本，不能代替各厂商发布签名或后续版本的兼容性验证。
