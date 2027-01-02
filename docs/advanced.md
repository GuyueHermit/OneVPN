# OneVPN 进阶设置与技术说明

[返回新手安装指南](../README.md) · [性能与测速](../PERFORMANCE.md) · [测试与故障恢复](../TESTING.md)

这里介绍如何调整默认设置、维护服务器及核对实现细节。安装命令在服务器上执行，客户端设置在需要使用代理的设备上完成。示例中的域名、端口和路径请换成自己的值。

| 我要做什么 | 从哪里开始 |
| --- | --- |
| 升级、恢复或退回旧版 | [v2.8.4 升级和回退](v2.8.4.md) · [恢复中断的更新](../TESTING.md#恢复中断的更新) |
| 检查连接、管理安装包缓存 | [只读诊断](#只读诊断) · [安装包缓存](#安装包缓存) |
| 选择节点、端口和防火墙规则 | [安装模式](#安装模式) · [协议和端口](#协议和端口) · [入站规则与端口跳跃](#需要开放的端口) |
| 使用或停用 NaiveProxy、回退版本 | [NaiveProxy](#naiveproxy) |
| 选择哪些节点参与测速、哪些网站直连 | [自动测速设置](#自动测速设置) · [自动优选与续期](#自动优选与续期) · [国内外分流](#国内外分流与规则更新) |
| 导入订阅或单独管理一台设备 | [客户端和订阅](#客户端和订阅) · [独立设备订阅](#独立设备订阅) |
| 核对安装包、使用自己的证书或指定参数 | [安装包与高级用法](#可选的高级用法) · [证书常见问题](#证书常见问题) |
| 调整网络、评估性能 | [客户端 IPv6](#客户端-ipv6) · [代理出口](#代理出口) · [TCP 拥塞控制](#tcp-拥塞控制) · [查看性能与排查卡顿](#查看性能与排查卡顿) |
| 找回链接、撤销凭据或检查服务 | [运维与安全](#运维与安全) · [排错](#排错) |

## 安装环境和更新

支持使用 systemd 的 x86_64 或 arm64 Linux 服务器，需要 root 或 sudo 权限。推荐 Ubuntu 22.04 及以上版本或 Debian 12。内核升级有更严格的条件，见下文。

入口脚本优先从 [v2.8.4 发布页](https://github.com/GuyueHermit/OneVPN/releases/tag/v2.8.4) 下载单文件安装程序。下载失败时会尝试对应标签中的同名文件。两种来源都必须通过同一个固定的 SHA-256 校验。安装时自动生成独立的随机密码和密钥。

**Ubuntu 云主机。** 使用发行版自带的 Python 和软件包。依赖齐全时跳过 APT，新机器首次登录赶上后台更新时会短暂等待锁。若锁仍被占用，等后台任务结束后重新运行同一条命令，无需删除锁文件。遇到开机等待网络，可用 `sudo onevpn performance` 查看最近一次网络启动任务。不会改写 Netplan 或禁用系统地址族。详见[测试范围](../TESTING.md)。

**默认保留当前内核。** 自检后优先使用系统已有的 BBR。仅在通过预检的交互新装中显示选择菜单，回车或输入 `2` 保留当前内核。输入 `1` 后还需分别确认另装内核及重启。请先阅读[内核和回退说明](#tcp-拥塞控制)，确保可访问服务商控制台。

**升级**时在原服务器再运行一次[首页的安装命令](../README.md)。按回车会保留现有节点、凭据、出口和可用端口，包括旧版默认安装的 Snell v6 和 Shadowsocks 2022。只有打算改用新版推荐的 5 个协议时，才选 `2` 或在安装 v2.8.4 后执行 `sudo onevpn install --mode recommended`。升级时，剩余超过 72 小时的受管证书直接复用，不提交新的 ACME 申请；实际续期仍由每 6 小时检查和 `sudo onevpn renew` 负责。

安装前可运行 `sudo bash OneVPN.sh --plan`。root 预览会先以只读方式核对归属、受管文件和门户资源，再列出端口交接、候选节点、可复用的程序和需要准备的归档；预检不写文件，也不触发修复。普通账户只显示受限的按全新安装预览，不执行上述需要 root 的检查，也不会读取不可读的数据目录。安装器还要核对进程、实际加载的配置和 systemd 服务定义。仅设置受支持的资源上限可继续。遇到改变执行命令、身份或凭据的附加定义，先核对管理员配置。同一端口需要在网页和代理之间交接时，程序会安排先释放再绑定，现有连接可能短暂中断。

**纯 IP 的 REALITY 握手。** 从 v2.5.4 起，客户端配置使用服务器 IP，握手时省略域名（SNI），服务端按无域名握手匹配。从更早版本升级、看到握手名称变更提示时，请刷新每台设备的订阅，单独导入过 REALITY 节点的设备需要重新导入该节点。域名安装的握手方式不变。若订阅端口改变，请使用新地址。

## 安装模式

| 输入 | 模式 | 启用的节点 |
| --- | --- | --- |
| `1` | 精简（2 个） | VLESS REALITY Vision、Hysteria 2 |
| `2` | 推荐（新装默认，5 个协议） | VLESS REALITY Vision、AnyTLS、Hysteria 2、VLESS XHTTP、NaiveProxy（HTTPS 和 QUIC） |
| `3` | 自定义 | 按提示输入编号，用空格或逗号隔开。例如 `1,2` 只启用 Hysteria 2 和 VLESS REALITY Vision |
| `4` | 保留当前协议（升级默认） | 沿用上次选择的节点，包括旧版精简模式的协议组合 |

精简模式提供一个 TCP 节点和一个 UDP 节点。Trojan TLS、TUIC v5、Snell v6 和 Shadowsocks 2022 都可以在自定义模式中选择。例如，`--only reality,hy2,snell,ss` 可安装旧版精简模式的 4 个节点。要启用全部 14 个协议、15 个节点，使用 `--mode full` 或 `--only all`。加上 `--no-naive` 则只启用其余 13 个协议。Snell v6 和 Shadowsocks 2022 导入后可以独立于公网证书工作，HTTPS 订阅仍需要有效证书。

**直接切换到精简模式**，执行 `sudo onevpn install --mode lite`，然后刷新设备上的订阅。

切换模式会重建节点、原生配置和订阅，重启服务并检查停用的端口。安装器会列出不再使用的端口，方便核对云安全组和主机防火墙。请确认没有其他服务需要相应规则后再移除，注意 TCP 和 UDP 分别核对。已有身份保存在仅 root 可读的状态文件中，重新启用时可以复用。首次安装只生成所选协议的密钥。需要撤销旧凭据时使用 `sudo onevpn rotate-all`，并重新导入新链接。

## 添加 XHTTP

推荐模式包含 XHTTP。普通升级仍保留已选协议。参考[升级步骤](v2.8.4.md#升级)添加节点，放行安装结果列出的 TCP 端口，再刷新原订阅。XHTTP 与 VLESS WS、REALITY 各用独立的身份和端口。Hysteria 2 保留已有密码与跳跃范围。

## 从 Trojan 切换到 AnyTLS

新装 v2.7.1 默认启用 AnyTLS。普通升级保留原节点，手选 Trojan 的设备仍能用原订阅。要切到新推荐组合，先用 `sudo onevpn install --mode recommended --plan` 核对将停用的协议。确认无误后去掉 `--plan` 执行。

多台设备共用服务器时，可以分两步迁移。以下示例适用于已升级到 v2.7.1、仍用 v2.7.0 推荐组合的主机。自定义协议请先核对清单，`--only` 会停用未列出的节点。以下命令为已启用 UFW 的主机更新放行规则，未用 UFW 时去掉 `--ufw` 并在现用防火墙中核对端口。

1. 先保留 Trojan，添加 AnyTLS。核对预览，再执行安装。

   ```bash
   sudo onevpn install --only reality,trojan,anytls,hy2,naive --ufw --plan
   sudo onevpn install --only reality,trojan,anytls,hy2,naive --ufw
   ```

2. 按**实际安装结果**放行 AnyTLS 的 TCP 端口。需要预先固定端口时，在两条命令中指定相同的 `--port anytls=端口号`。每台设备刷新原来的 `clash.yaml`，应用新配置，选择 AnyTLS 并确认连通。
3. 切到新推荐组合，核对旧端口已停用。OneVPN 只回收它能确认归属的规则，云安全组和自行添加的规则需单独核对。

   ```bash
   sudo onevpn install --mode recommended --ufw --plan
   sudo onevpn install --mode recommended --ufw
   sudo onevpn check
   ```

最后再刷新一次订阅，移除已停用的节点。如果无法连上 AnyTLS，先保留两种协议，检查云安全组和客户端版本。只需恢复旧推荐组合时，用 `--only reality,trojan,hy2,naive` 代替 `--mode recommended`，同样先预览，按实际结果核对端口，随后刷新订阅。

## NaiveProxy

新装推荐和完整模式默认开启。精简模式保留原来两个节点。升级默认按原配置运行，Beta 版本已开启的 Naive 继续使用原有身份和可用端口。自定义模式可选择第 13 项 `naive`，请同时保留至少一个常规协议。自定义列表按本次选择生效。

| 想完成的操作 | 已安装 v2.8.4 后执行 |
| --- | --- |
| 预览添加 Naive 的端口和容量 | `sudo onevpn install --plan --naive` |
| 保留现有协议并添加 Naive | `sudo onevpn install --naive` |
| 指定同时可用的 TCP 和 UDP 端口 | `sudo onevpn install --naive --port naive=20443` |
| 只选 REALITY 和 Naive | `sudo onevpn install --only reality,naive` |
| 仅轮换主账号和所有设备的 Naive 密码，保留链接 | `sudo onevpn rotate-node naive` |
| 移除 Naive 监听、密码和两个节点，地址不变 | `sudo onevpn install --no-naive` |

第一次从其他版本升级到 v2.8.4 时，请先下载并[校验本版安装包](#可选的高级用法)，把上表的 `sudo onevpn install` 换成 `sudo bash OneVPN.sh`。请核对计划，按需加 `--ufw`，在云安全组同时放行实际分配的 TCP 和 UDP 端口号。HTTPS 走 TCP，QUIC 走 UDP，两者复用该账号的认证信息。每台独立设备有自己的用户名和密码。两种节点都通过 [UDP over TCP v2](https://wiki.metacubex.one/config/proxies/naive/) 转发 UDP 流量。

安装后运行 `sudo onevpn url`，独立设备用 `sudo onevpn device url 设备名`。每个身份只有一条以 `clash.yaml` 结尾的订阅。启用 Naive 时，推荐模式的 6 个节点全部写入这份配置。使用过 Beta 专用地址的设备需要重新导入。

[FlClash 0.9.7](https://github.com/concord-net/FlClash/releases/tag/v0.9.7) 使用的 [Concord](https://github.com/concord-net/concord/blob/main/docs/compatibility.md) 读取 `quic`，而 [Mihomo 1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) 读取 `protocol`。同一节点同时声明两者，避免因客户端自定义 User-Agent 而用错传输。Concord 可能提示忽略 `protocol`，实际使用的传输由 `quic` 决定。若提示未知节点类型或整份订阅导入失败，请先更新内核。

**用私有 CA 时，能更新订阅也可能连不上 Naive。** OneClash 1.7.0 Android x86_64 的 [Naive 库](https://github.com/MetaCubeX/naiveproxy-go/blob/b6ff08cb6b1f/client.go#L50-L53)默认使用 Chrome 根证书库。实测系统信任实验室证书后，HTTPS 订阅能更新，Naive 仍需要单独信任这条证书链。建议使用客户端支持的公共 CA 证书，或在自己管理的客户端中配置已核验的 CA。保留证书校验。详情见 [Android 对照实验](v2.7.1/android.md)。

**只想停用 Naive？** 可先用 `sudo onevpn install --plan --no-naive` 预览。如只检测过 Naive，先把检测范围改回 `sudo onevpn subscription --health-check default`。停用后核对防火墙并刷新各设备，使用旧 Beta 地址的设备请重新导入各自的 `clash.yaml`。退到 v2.5.6 会移除 Naive 凭据，旧版本还会忽略新的客户端策略和缓存配额。请先阅读[回退检查](v2.7.1/release.md#确实需要装回旧版时)。

## 国内外分流与规则更新

在兼容客户端选「规则」模式启用分流和广告过滤。升级到 v2.7.1 后，请刷新已有订阅。

**UDP 如何处理？** 混合订阅里如果有仅支持 TCP 的 HTTPS CONNECT，要求代理的规则后面会紧跟匹配条件相同的拒绝规则。内核无法把该 UDP 包送往所选代理时会明确拒绝。局域网和普通国内直连、用户主动选择 `DIRECT` 仍然有效。只看代理组里有没有 `DIRECT` 无法判断实际出站。[内核与设备复测](v2.7.1/interop.md)

| 访问目标 | Mihomo 需要解析域名时 | 连接方式 |
| --- | --- | --- |
| 常用内网地址及 `localhost`、`.lan`、`.local`、`.home.arpa` | 系统 DNS | 直连 |
| 微信、支付宝等内置常用国内服务 | 国内加密 DNS | 直连 |
| Steam 游戏下载、补丁和客户端更新的已知下载域名 | 国内加密 DNS | 直连 |
| Steam 登录、商店、社区、好友和其他已识别的服务域名 | 通过 OneVPN 使用境外加密 DNS | OneVPN 所选策略 |
| 命中广告名单且未匹配前面例外的域名 | 沿用原 DNS 策略 | 拒绝连接 |
| 其余 `.cn` 或 GeoSite 中国域名库命中 | 直连阿里云、腾讯 DNSPod 的加密 DNS | 直连 |
| Mihomo 识别出的常用境外网站及其图片、视频域名 | 无需先查 IP 来决定分流，实际连接按需解析 | OneVPN 所选策略 |
| 直接访问 IP | 无需 DNS | GeoIP 中国大陆 IPv4、IPv6 直连，其他公网 IP 走 OneVPN |
| 其余域名 | 通过 OneVPN 使用 Cloudflare、Google 的加密 DNS | 解析结果命中中国大陆 IP 时直连，否则走 OneVPN |

### 广告过滤

`sudo onevpn subscription` 显示当前策略。下列命令按需选用，主订阅和所有独立设备同步生效，客户端需刷新订阅。加上 `--plan` 可先预览。

```bash
sudo onevpn subscription --allow-domain example.com     # 添加例外，含子域名
sudo onevpn subscription --remove-domain example.com    # 仅移除这项
sudo onevpn subscription --clear-allowlist              # 清空全部例外
sudo onevpn subscription --ads off                      # 暂停过滤，保留例外列表
sudo onevpn subscription --ads on                       # 恢复过滤
```

例外支持最多 64 个纯域名，可重复指定 `--allow-domain`。请只填写需要放行的具体域名。已有局域网、内置国内服务和 Steam 规则优先，其余命中例外列表的连接交给 OneVPN 组，包括可能原本走国内直连的域名。关闭过滤后同时移除订阅中的广告规则源、拦截规则和例外规则。客户端本地覆写或其他插件仍可能过滤流量。

主账号和独立设备的通用订阅默认都包含广告过滤规则。单独导入的原生 WireGuard 和 OpenVPN 文件不包含分流规则。

客户端先处理局域网、常用国内服务和 Steam 例外，然后按 [MetaCubeX 广告域名表](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/geo/geosite) 拒绝匹配的连接，最后处理通用国内外分流。过滤只对客户端接管的流量生效。它不解密 HTTPS，也无法区分同一域名下的正常内容和广告。

订阅中所有远程规则都指向当前订阅服务器。Mihomo 直连该服务器获取广告域名、中国大陆域名、[常用境外域名](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/geo/geosite) 和中国大陆 IP 规则，分别缓存为 `onevpn-ads`、`onevpn-geosite-cn`、`onevpn-proxy-web`、`onevpn-geoip-cn` 四份 [MRS 规则集](https://wiki.metacubex.one/config/rule-providers/)，每 24 小时检查更新。首次下载失败时，已有的内置规则继续生效，尚未下载的名单暂不参与匹配。请检查订阅服务器是否可达、服务器能否访问上游，再刷新规则集。更新失败会保留旧缓存。

同一身份的客户端拿到完全相同的 `clash.yaml`。服务器只按请求头协商规则数据。识别到 `Shadowrocket` 时提供 [RULE-SET 文本](https://github.com/LOWERTOP/Shadowrocket/wiki#规则集url)，其他请求返回标准 MRS。规则地址不含订阅令牌。下载进程只从 [MetaCubeX 的四个固定来源](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/geo) 获取规则，不跟随跳转，不向上游发送客户端请求头或订阅路径。关闭广告过滤后，订阅只引用另外三份。

服务器端按需下载，在工作进程内缓存一小时。上游故障时，同一进程可继续使用不超过 24 小时的缓存。进程空闲退出或重启后，需要重新访问上游。规则集与安装包分别限制并发，规则数据不占用安装包磁盘配额。

规则模式先处理上表中的直连例外、广告过滤和国内域名，再匹配 `gfw.mrs` 和订阅内置的常用域名，最后检查中国大陆 IP。这样 YouTube、Fast.com、Pinterest 及部分图片和视频服务在没有远程缓存时也能按域名选路。[Mihomo 的目标 IP 规则](https://wiki.metacubex.one/config/rules/#no-resolve)可能触发 DNS 查询，未分类域名仍然通过这一层保留国内 IP 直连。全局模式跳过规则。HTTP/3 等 UDP 连接可能还需要在本机内核解析目标地址。

分流仅覆盖交给 Mihomo 处理的流量和 [DNS 查询](https://wiki.metacubex.one/config/dns/)。客户端的 DNS 覆写、浏览器自带安全 DNS 或绕过系统代理的应用会影响结果。节点本身的域名先由国内 DNS 解析，确保代理可以启动。全局模式会跳过分流规则，在 `OneVPN` 中手动选择 `DIRECT` 也会让默认代理流量直连。

### Steam 下载直连

局域网传输优先直连，随后按 [Mihomo 规则顺序](https://wiki.metacubex.one/config/rules/) 先检查下载，再检查其他 Steam 服务，最后才匹配国内通用规则。连接记录中可以看到这两条[内置规则集](https://wiki.metacubex.one/config/rule-providers/)。

- **`onevpn-steam-download → DIRECT`** 匹配游戏、更新和使用 SteamPipe 的创意工坊文件，例如 `*.steamcontent.com`、`dl.steam.clngaa.com`、`st.dl.eccdnx.com`。直连使用设备本地网络，具体下载节点由 Steam 分配。
- **`onevpn-steam → OneVPN`** 匹配登录、商店、社区、好友聊天、云存档和页面资源。即使解析到中国大陆公网 IP，`store.steampowered.com`、`steamcommunity.com` 等也会使用所选代理。默认跟随稳定优先。

Steam 清单随 OneVPN 版本更新，参考 [Steam 域名清单](https://github.com/v2fly/domain-list-community/blob/master/data/steam) 和[下载服务器记录](https://zincles.cc/2025/01/07/2025-01-07-steam-sing-box-rules/)。GeoSite 和 GeoIP 仍独立按天更新。

如果桌面端连接记录里没有 Steam 流量，可启用客户端的 TUN 模式，完全退出并重新打开 Steam。本项目不强制开启 TUN。Mihomo 能识别 Steam 进程时，会把未命中下载和局域网规则的客户端连接交给 OneVPN。新 CDN、只显示 IP 的连接或混用同一域名的流量可能无法精确区分，例如和社区图片共用域名的旧版工坊文件会走代理。独立游戏进程仍按常规规则分流。

## 需要开放的端口

**按安装结果放行。** 新装优先使用 TCP 443 提供 HTTPS。若 TCP 443 被占用或留给证书验证，会自动选择随机 TCP 端口，订阅链接会带上端口号。UDP 443 已被使用不影响网页。所有新代理节点（包括 Hysteria 2）从 10000–29999 打乱顺序分配。检查 TCP、UDP、IPv4、IPv6、本机保留和临时端口范围。Shadowsocks 同时检查 TCP 与 UDP。用 `--port reality=8443` 等参数可以固定端口。已指定的端口冲突时会停止。

自动分配的顺序取自当前系统本次启动的随机标识。相同启动、相同配置和相同占用下，root 预览与安装选择相同。安装成功会持久保存结果，重启不换端口。

**切换模式后恢复节点。** 本次指定的 `--port` 优先。重新启用的节点优先恢复上次用过的端口，端口已被占用才重新分配。v2.2.1 开始单独保存启用历史。升级旧配置时，根据启用列表、非模板端口和遗留凭据识别曾经用过的节点。如果只剩模板值且缺少使用记录，按首次启用处理。云安全组只允许某个固定端口时，请显式传入 `--port`，避免冲突时自动换号。

端口对网络可见，随机分配不能替代认证。妥善保管订阅链接。

云安全组需要在云平台放行**安装器实际列出的端口**，可用 `sudo onevpn ports` 再次查看，无需开放整段候选端口。保留原来的 SSH 管理端口。域名请直接指向这台机器，关闭 CDN 代理。如有 AAAA 记录，IPv6 也要可达。

自动签发和续期须满足 [Let's Encrypt 的地址验证要求](https://letsencrypt.org/docs/challenge-types/)。首次安装优先使用 TCP 80 做 HTTP-01 验证。80 被占用且 TCP 443 空闲时，自动为 TLS-ALPN-01 验证预留 443，HTTPS 订阅改到其他端口。两者均不可用时安装器会停止并提示，可使用[已有证书](#已有网站或已有证书)。脚本不会停止已有服务或更改云安全组。

| 模式 | 常驻 TCP 数（含订阅） | 常驻 UDP 数（不含跳跃） |
| --- | ---: | ---: |
| 推荐 | 4 | 2 |
| 精简 | 2 | 1 |
| 完整 | 10 | 6 |

使用自动证书时，表格以外还要放行验证端口。常规情况下 TCP 80 仅在签发和续期验证期间临时监听。使用自备证书时无需为 OneVPN 放行证书验证端口。

### UFW 放行与撤销

交互安装会检查 UFW。若未开启，安装器列出实际 SSH 监听端口、OneVPN 端口和可能受影响的其他监听服务。回车保留现状。无交互终端、使用 `--accept-tos` 或 `--no-ufw` 时跳过询问，现有受管规则继续按端口变化维护。已安装的主机可随时单独检查和开启。

```bash
sudo onevpn firewall status
sudo onevpn firewall plan
sudo onevpn firewall enable
```

- 适合用 OpenSSH 管理的专用服务器。先确认云控制台可用，检查 SSH 和其他业务是否需要额外来源限制。存在自定义防火墙规则、独立防火墙服务、旧的受限放行或无法核实 SSH 时，自动启用会停止。请手动维护这类主机的策略。
- 选择开启或指定 `--enable-ufw` 后，OneVPN 安装和自检先完成。缺少 UFW 或核对规则所需的 nft 工具时会通过 APT 安装，保留已安装的软件包。再次预检后先放行实际 SSH 和 OneVPN 端口，再启用 UFW。要求 IPv4 和 IPv6 的默认入站及转发策略均为拒绝，出站允许。其他监听服务不会自动放行。这样做不会更改云安全组。
- **保留原窗口**，用同一账号新建 SSH 连接，核实订阅和其他必要服务后，5 分钟内执行 `sudo onevpn firewall confirm`。开启 SSH 复用时可用 `ssh -o ControlMaster=no -o ControlPath=none …` 另建连接。原连接或复用会话无法确认。若 SSH 主机密钥不符，请先核实主机身份。
- 立即撤销请执行 `sudo onevpn firewall rollback`。超时、首次启用中断或确认前重启时，独立的 systemd 定时器会停用本次开启的 UFW，移除仍可核实归属的本次新增规则。每约 10 秒检查一次。若 systemd 或磁盘故障导致回退失败，需通过云控制台检查 `systemctl status onevpn-firewall-guard.service` 和 `ufw status verbose`。等待确认期间请勿更改防火墙，暂停软件更新、卸载和安装新内核。
- 确认后，SSH 放行和防火墙在卸载 OneVPN 后仍保留。SSH 端口变更时，务必先为新端口配置安全的访问范围，验证能登录后手动收回旧端口授权。

`--ufw` 仅用于已启用 UFW 的服务器，先用 `sudo onevpn install --plan --ufw` 核对。预览只读核对持久规则与当前 IPv4、IPv6 放行。出站、转发和来源端口不算入站目标。已保存却未生效的规则会单独提示，先核对差异，避免重置整套防火墙。确认管理 UFW 后，先放行本次[证书验证](https://letsencrypt.org/docs/challenge-types/)需要的 TCP 80 或 443，其余规则随部署生效。签发或部署中断时，恢复程序会撤销本次新增且仍能确认归属的放行。成功后保留验证端口供续期。

发现受管规则缺失时，交互安装可确认恢复，无人值守安装请先核对预览，再用 `sudo onevpn install --ufw` 补齐。修改过的受管规则或冲突的拒绝规则会阻止需要改写这些规则的操作。已有外部规则不会被接管，请用 `sudo ufw status numbered` 自行确认来源、顺序与适用范围。

如果只续期、更换链接、撤销凭据或修改订阅，安装器会先确认监听与开放范围没有扩大。无关的 UFW 异常会单独报告，凭据撤销可继续执行。撤销成功后仍要处理防火墙告警，尤其是 UFW 被停用的情况。回滚以操作开始时的实际规则为准，原先就缺失的规则可能仍需补齐。

OneVPN 会标记自己新建的规则。升级、关闭节点和卸载只回收仍有对应记录且内容匹配的放行项。旧版本的通用注释、预先存在和手工改过的规则需要自己核对。云安全组需单独维护。始终保留管理用的 SSH 放行规则。

### Hysteria 2 端口跳跃

全新安装包含 HY2 时，默认在 10000–29999 中随机选择 8 个连续空闲端口，避开主端口、已占用、临时和保留端口。请按照安装结果在云安全组额外放行这段 UDP 范围。无 nftables、权限不足或没有合适范围时，默认安装会提示并仅启用 HY2 主端口。可用 `--no-hy2-hop` 跳过。

升级和重装沿用已有跳跃范围或关闭状态，保留可用的旧端口。旧版尚未开启跳跃时，使用 `sudo onevpn install --hy2-hop auto` 自动选取。明确指定跳跃且预检失败时会停止。下例需要向云安全组额外开放 UDP 23000–23007。范围仅允许 2 至 64 个连续端口。请避开其他服务、转发及预留规则，先检查 `sudo nft list ruleset`。

```bash
sudo onevpn install --plan --hy2-hop 23000-23007
sudo onevpn install --hy2-hop 23000-23007
sudo onevpn check
```

**通用订阅默认跟随服务端设置（`auto`）。** 启用跳跃时，Mihomo 在主端口和额外端口中每 30 秒选择一次，详见 [Mihomo 配置说明](https://wiki.metacubex.one/config/proxies/hysteria2/)。如果没有跳跃范围，就只使用主端口。各客户端按自身能力处理端口跳跃。

**短请求成功，长连接却周期性中断时**，先检查云安全组和本机防火墙。可以只改订阅来对比两种方式，保持代理进程、主端口、原跳跃范围和认证信息不变。用下面的命令预览并切换，刷新订阅后手选 Hysteria 2，用同一网络和应用连续使用至少一分钟。

```bash
sudo onevpn subscription --plan --hy2-client fixed
sudo onevpn subscription --hy2-client fixed
```

`fixed` 会从主账号和所有独立设备的 `clash.yaml` 中去掉跳跃参数。尚未刷新的设备仍可使用原转发规则。运行 `sudo onevpn subscription --hy2-client auto` 并刷新订阅即可恢复。使用 `sudo onevpn subscription` 查看当前选择。这个偏好会随升级保留，单独调整服务端范围不会重置它。

如果固定端口同样失败，请尝试 REALITY 等 TCP 节点。`onevpn check` 可以核验本机转发规则，`onevpn diagnose --connectivity` 可以核对服务器出口。两者都无法替代从实际客户端到服务器的 UDP 测试。

OneVPN 仅为本机目的地址创建独立的 `inet onevpn_hy2` 转发表。核心进程无需网络管理权限。启用后随核心启动恢复规则，入站过滤在转发后仍需允许基本端口。遇到同名或外部修改的表会停止。执行 `sudo onevpn install --no-hy2-hop` 可关闭跳跃。

预览和安装完成时都会单列云安全组 UDP 变化。例如从 `23000-23007` 改为 `23004-23011`，新增 `23008-23011`，保留 `23004-23007`，可核对撤销 `23000-23003`。仍被其他 OneVPN UDP 监听复用的端口也会列为保留。请先刷新客户端，再确认其他服务无需使用旧端口，最后手动调整云安全组。

## 自动优选与续期

- **稳定优先（默认）。** [Fallback](https://wiki.metacubex.one/config/proxy-groups/fallback/) 按组内顺序选择第一个可用节点。推荐模式依次使用 **Naive HTTPS → Naive QUIC → REALITY → AnyTLS → XHTTP → Hysteria 2**。Naive HTTPS 使用 TCP，Naive QUIC 使用同一端口的 UDP。两条线路都不可用时再尝试其余协议。未启用或未参与健康检查的协议会跳过。首选恢复后，新连接可以切回。
- **自动优选（延迟优先）。** [URL Test](https://wiki.metacubex.one/config/proxy-groups/url-test/) 根据延迟选线，容差 15 毫秒。测速结果不代表下载带宽。
- **故障切换。** 自动组不含 DIRECT。所选节点故障后，新连接可以改走其他可用节点，现有连接可能需要重连。同一台服务器的所有协议共用上游网络，整机宕机或本地断网时仍可能中断。
- **证书续期。** 一个公网 IP 的单张证书有效期为 [160 小时](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/)。系统仍每 6 小时检查一次，无需每周重装。已有证书续期时，lego 5.10.3 会先查询 ACME Renewal Information（ARI）；ARI 建议当前续期时，即使证书还有超过 3 天也会续期。ARI 没有建议或不可用时，IP 短周期证书使用 `--renew-days 3` 的本地兜底阈值，在到期前 72 小时进入续期；域名证书继续使用 lego 的动态策略。升级时，受管证书剩余超过 72 小时会直接复用，不提交新的 ACME 申请；剩余不超过 72 小时、缺失、损坏、主机不匹配或链校验失败时才回退原签发路径。请保持安装时选定的验证端口畅通。自备证书仍由你原先的签发工具负责续期。

### 自动测速设置

`--health-check` 决定哪些节点进入「稳定优先」和「自动优选」。它不会增删服务器上的节点。你始终可以在客户端的 `OneVPN` 组里手选当前订阅中的任一节点。

| 安装参数 | 自动组使用的节点 |
| --- | --- |
| `--health-check default` | 只使用订阅中已启用的推荐协议。精简模式有 2 个候选，推荐和完整模式的主订阅各有 6 个 |
| `--health-check reality,naive` | 检测 REALITY 和两个 Naive 节点，只包含已启用的协议 |
| `--health-check off` | 不生成自动测速组，只能手选 |
| `--health-check all` | 沿用旧版范围。有支持 UDP 的节点时，纯 TCP 的 HTTPS CONNECT 只供手选。完整模式的主订阅有 14 个候选 |
| `--health-check hy2,tuic` | 只使用指定的已启用节点。可替换为[协议表](#协议和端口)中的其他节点标识，用英文逗号分隔 |

主订阅和独立设备订阅各自筛选候选节点。HTTPS CONNECT 只有在它是该配置的唯一节点时才可参加自动测速。如果没有符合条件的节点，就只生成手选组。例如只安装了 Snell v6 和 Shadowsocks 2022 时，默认只可手选。停用最后一个符合自定义策略的节点后，原偏好仍保留。安装预览列出受影响的主账号和独立设备，恢复对应协议后可再次使用。要重新跟随推荐范围，可选 `--health-check default`。

升级会沿用已指定的测速设置。未设置时使用 `default`，自动组按当前推荐范围筛选。保留 v2.7.0 的原推荐组合时，Trojan 仍可手选，默认自动组有 4 条线路。要保留原来的 5 条自动线路，指定 `--health-check reality,trojan,hy2,naive`。切换协议后，可用 `--health-check default` 让 AnyTLS 参加检测。

已安装的服务器可先预览，再应用。下面的例子保留现有节点，只让 HY2 和 TUIC 参与自动测速，前提是两个节点均已启用。

```bash
sudo onevpn subscription --plan --health-check hy2,tuic
sudo onevpn subscription --health-check hy2,tuic
```

修改后请在各台设备上刷新订阅。需要恢复默认范围时，执行 `sudo onevpn subscription --health-check default` 并再次刷新。单独修改订阅策略只更新 HTTPS 订阅服务，保留核心进程，不执行签发、系统调优或程序更新。重复提交相同设置不会重启服务。同版 `sudo onevpn install --health-check off` 也走这条路径。附带安装模式、端口等其他安装参数或升级软件版本时仍执行完整安装流程。

如果全部节点同时超时，可运行 `sudo onevpn diagnose --connectivity`。它执行本机检查并从 VPS 分别请求 Google 和 Cloudflare 的 204 检测网址一次，不做大文件下载。默认检测网址为 `https://www.gstatic.com/generate_204`。如果只有这个网址失败，可运行 `sudo onevpn subscription --probe cloudflare` 改用 `https://cp.cloudflare.com/generate_204`，恢复时使用 `--probe google`。刷新订阅后客户端只用所选的一个目标。VPS 直出结果无法判断手机、电脑到 VPS 的链路是否通畅。

YAML 配置中的两个自动组都启用按需检测（`lazy: true`），使用期间「稳定优先」的检测间隔为 30 秒，「自动优选」为 60 秒。每次检测超时 4 秒，要求 HTTP 204，`max-failed-times` 设为 2。实际切换时间还取决于客户端、连接状态和探测目标的可用性。Mihomo 加载配置时仍可能先检测一次。选择 `off` 只会关闭 OneVPN 配置里的自动测速组，客户端自己的测速、订阅更新和规则下载仍可能产生流量。

## 客户端和订阅

运行 `sudo onevpn url` 查看主链接，独立设备使用 `sudo onevpn device url 设备名`。同一条地址在浏览器中显示下载与导入页，在客户端中返回订阅。浏览器需要同时发送支持 HTML 的 Accept 头和相应的浏览器标识。明确排除 HTML 的请求仍取回 YAML。Shadowrocket 的一键导入和复制按钮使用同一条 `clash.yaml` 链接。

### 浏览器导入

页面根据系统推荐客户端，也可以通过「切换」或「设备与客户端」改选。先安装，再返回浏览器点「一键导入」并允许打开应用。若多个应用接管了同一协议，请在系统弹窗中确认应用。也可点「导入订阅」中的「复制订阅链接」，粘贴到客户端。剪贴板权限被拒绝时可以手动复制。无 JavaScript 时仍提供安装包和导入链接，切换架构可以展开「其他安装包」。OneClash 的分段、普通和 GitHub 备用入口集中在「其他下载方式」。

页面可在右上角切换深浅色，选择仅在本页有效。中文、英文和数字使用[荆南麦圆体 1.20](https://github.com/maoken-fonts/KNMaiyuan/tree/580b2bb873828122f7816f1c5c4caf2667cba62f)，手动复制时的长网址使用系统字体，方便核对。字形子集依照 SIL OFL 1.1 分发，字体名称表中保留作者与完整许可。可用[字形构建脚本](../tools/portal_fonts.py)复现。图片和字体均由自己的服务器提供。

| 系统 | 客户端与安装包 |
| --- | --- |
| Windows | 推荐 [OneClash](https://github.com/GuyueHermit/OneClash/releases/latest) 离线安装包，内含运行库。首次升级前从托盘退出旧版本。OneClash、FlClash、Clash Verge Rev 和 Clash Party 有 x64、ARM64。Clash Mi、Karing 提供 x64 版 |
| Android | 推荐 OneClash，未知架构时默认下载通用 APK。OneClash、FlClash 和 Clash Meta 提供 ARM64、ARMv7、x86_64，OneClash 和 Clash Meta 另有通用 APK。Clash Mi 和 Karing 提供 ARM64、ARMv7 和 ARM 通用包。默认通用 APK 时也能选 FlClash，切换后请确认架构 |
| macOS | [Clash](https://apps.apple.com/app/id6794257189) 通过 Mac App Store 安装。FlClash、Clash Verge Rev 提供 Apple 芯片和 Intel 两版 DMG，Clash Party 提供两版 PKG，Clash Mi 和 Karing 提供通用 DMG。浏览器可能把 Apple 芯片报告为 Intel，请在「关于本机」核对 |
| iOS、iPadOS | 首选 [Shadowrocket（小火箭）](https://apps.apple.com/app/id932747118)，也可用 [Clash Mi](https://apps.apple.com/us/app/id6744321968) 或 [Karing](https://apps.apple.com/us/app/id6472431552)。所需系统版本、价格和地区以商店为准 |
| Linux | FlClash 的 DEB、RPM、AppImage 均有 x64 和 ARM64 两种构建。Clash Verge Rev 和 Clash Party 有 x64、ARM64 两种 DEB 和 RPM。Clash Mi、Karing 提供 x64 版 DEB、RPM 和 AppImage。桌面环境未注册协议时请复制链接导入 |

**Mac 上的 Clash** 的 [NaiveProxy 说明](https://clash.md/zh/guide/config/outbound/naive)列出了所需的版本。使用 Naive 时至少需要 1.0.22。Mac 商店若只有较早版本，可先选 FlClash。页面按[官方导入文档](https://clash.md/zh/guide/install-links)使用 `hako://install-config?rules=original&url=…`，打开 Clash 并保留 OneVPN 的节点、规则和 DNS。若之前已用同一地址导入过，请手动确认「原始配置」，重复导入不会更改已有规则选择。

**OneClash** 在 Windows 安装时为当前用户注册 `oneclash://install-config?name=OneVPN&url=…`，安卓安装 APK 时由系统注册。网页对内层订阅地址进行 URL 编码。确认提示中的来源后再导入。自动识别架构有误时可从「安装客户端」手动更改。华为手机或平板需要支持 APK 和 Android VPN 功能。

导入采用应用注册的 URL Scheme。参考 [FlClash](https://github.com/concord-net/FlClash/blob/v0.9.7/README.md)、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.6.0/src-tauri/tauri.conf.json)、[Clash Meta](https://github.com/MetaCubeX/ClashMetaForAndroid/blob/v2.11.39/README.md)、[Clash Mi](https://github.com/KaringX/clashmi/blob/v1.0.35.3002/lib/screens/scheme_handler.dart) 和 [Karing](https://karing.app/cooperation/scheme)。Karing 的节点识别与分流以应用自身为准。不同客户端的功能随内核和系统版本变化，能唤起应用并不保证它能解析所有节点。

OneClash 的主下载走当前 VPS。长时间下载中断后，浏览器携带相同 ETag 发出续传请求时，可直接读取仍匹配且已校验的缓存。若安装包已更换，服务会返回完整文件，避免混用新旧版本。浏览器的续传支持取决于具体实现。

OneClash 的网页分段下载只使用当前站点。Windows Chrome 和 Edge 在支持流式请求、Web Crypto、报告内存至少 4 GB 且未开启省流量模式时默认使用该方式。浏览器报告的设备内存低于 4 GB 时只显示普通下载和备用入口。其他支持的浏览器可以手动选择分段下载。右键另存、关闭脚本和普通下载均使用浏览器的原生下载功能。

首次取包时，页面可以等待最多 4 分钟供服务器下载和校验。准备中的轮询独立于分段重试，等待时可取消或打开官方发布页。首个分段最多 1 MiB。收到文件信息后，页面按下载进度选择一到两个并发请求，后续请求用 `If-Range` 固定版本。慢连接的尾段可以交给快连接续传。不同浏览器可能共用同一条 HTTP/2 连接，实际速度受线路与时段影响。分段接收上限为 144 MiB，文件名、分段边界、总大小、ETag 和整包 SHA-256 都必须一致。遇到换版或校验失败时不会保存，请重新开始。

完整文件保存在页面内存中，校验后会请求浏览器保存。没有弹出提示时，可在 2 分钟内点「再次保存」。两路请求共享 3 轮自动重试。遇到 429 或 503 时按服务端的 `Retry-After` 等待，每次最多 60 秒。没有有效提示时按 0.5、1、2 秒退避。首次取包失败可从首段重试。中途断流可在 5 分钟内继续。刷新、关闭页面、切换安装包或取消任务会释放进度。下载链接和进度不写入本地存储。长期后台下载请选「普通下载」。

「GitHub 备用下载」可切换到官方发布渠道，选用相同架构并重新开始。备用入口只接受六种固定的 OneClash 包名，验证发布版本和附件元数据后跳转。无法确定版本时打开官方发布页。浏览器从 GitHub 获取文件，不会向 GitHub 传递订阅路径或令牌。服务器不代为校验备用入口下载的文件，可在发布页对照 SHA-256 清单。

只有点击主下载时，VPS 才向对应的 [OneClash](https://github.com/GuyueHermit/OneClash/releases)、[FlClash](https://github.com/concord-net/FlClash/releases)、[Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases)、[Clash Meta](https://github.com/MetaCubeX/ClashMetaForAndroid/releases)、[Clash Mi](https://github.com/KaringX/clashmi/releases)、[Clash Party](https://github.com/mihomo-party-org/clash-party/releases) 或 [Karing](https://github.com/KaringX/karing/releases) 官方 GitHub 发布页取包。会核对文件名、SHA-256、长度和格式，DMG 还会检查 UDIF 尾部标识，PKG 检查 XAR 文件头。单个安装包上限为 200 MiB，Clash Party 桌面版为 256 MiB。没有独立验证厂商签名，请核对系统安装提示。下载服务保留原始文件和对应源码版本链接，每个构建复用五分钟内的成功检查，OneClash 的六种安装包还共用一份短期发布信息。更新失败时使用已校验的上一版，30 秒后可重试。没有有效缓存时请点「帮助中心」使用官方渠道。安装包会占用 VPS 磁盘和流量，卸载时自动清理缓存。

网页仅引用本站资源。主链接、安装包和测速使用 HTTPS（HTTP/2 或 HTTP/1.1），不占用网页 UDP 端口。Caddy 会在转发下载请求前去除订阅路径和查询串，下载服务只接受预先列出的文件。点击「连接测速」才会从本台 VPS 下载 2 MiB，结果包含首包等待，不经过 GitHub，也不反映各代理节点的速度。

在 iPhone 或 iPad 上用 Safari 打开通用链接，点「一键导入」，在 Shadowrocket 中确认下载并选用配置。无法唤起时，复制同一个链接，在「配置 → ＋」中粘贴。

小火箭的「首页 → Subscribe」主要用于添加服务器。仅添加服务器不会启用 OneVPN 分流，需同时选用相应的配置。旧配置提示 `cn.mrs` 无法连接或显示 0/4 时，先更新远程配置，再点「编译配置」。若仍指向 GitHub，请用通用链接重新导入。核对「规则集 URL」达到 4/4，关闭广告过滤时为 3/3。若设备曾设置强制全局代理或直连，请切回「配置」路由。远程配置刷新由小火箭的配置更新设置管理。[社区手册](https://github.com/LOWERTOP/Shadowrocket/wiki#配置文件)介绍了含节点的 Clash YAML 导入方式。

同一身份在不同客户端收到的 YAML 内容完全一致。主账号在精简、推荐、完整模式下默认包含 **2、6、15 个节点**。已启用的 Naive、OpenVPN 和其他节点都原样保留。独立设备只包含支持独立身份的节点。客户端实际支持的协议、分流、广告过滤、DNS 和自动测速能力可能不同。

链接等同于个人访问凭据，请保密，避免发往在线订阅转换网站。原版 Clash 无法使用全部协议。Mihomo v1.19.35 会拒绝含 Naive 的配置，建议使用 OneClash、FlClash 0.9.7 或支持 Naive 的 Mihomo v1.19.36 及以上版本。若提示未知类型，请优先核对订阅和内核版本。

### 安装包缓存

```bash
sudo onevpn cache status             # 列出占用、版本、命中、回退、失败原因
sudo onevpn cache quota 512 --plan   # 预览缩减到 512 MiB 要移除的包
sudo onevpn cache quota 512
sudo onevpn cache clean --plan       # 查看可释放的空间
sudo onevpn cache clean              # 主动清理空闲包，保留使用统计
sudo onevpn cache quota 1024         # 恢复默认预算
```

总预算为 1–65536 MiB，默认 1024 MiB。版本检查的五分钟有效期与磁盘保留时间分开计算。达到上限时，按最近使用时间优先淘汰空闲的旧包。预算按包文件字节计，包括校验头、临时预留和仍在读取的旧版本。还要为磁盘保留 128 MiB 余量，文件系统本身的块和元数据占用可能与命令显示的字节数不同。

首次用到磁盘上的包时，服务会校验整个文件，并在内存中按 256 KiB 记录各块的 SHA-256。以后每次发送前重新校验本次读取覆盖的块。文件长度和时间戳都没有变化时也会检查，发现损坏后必须重新通过整包校验。服务重启后会重新建立这份记录。

升级前已有的包继续按原格式读取。若旧缓存超出预算，下载服务下次启动时会按最近使用顺序先清理空闲旧包。没有使用记录时以文件修改时间为准。降低配额时若中途断电，服务下次启动会继续执行已保存的配额。不能确认归属的文件留给管理员核对。

原子更新期间需要同时容纳新旧文件。空间不足时，仍可复用通过校验的旧包。配额小于单包且无可用缓存时请选择官方入口。传输进行中，主动清理或缩减配额可能提示繁忙，等下载结束后再试。不要手工删除 systemd 管理的缓存目录。

**浏览器缓存**单独管理。只有按内容摘要命名的本站图片、样式和脚本允许公开缓存一年。私密页面、订阅和安装包响应仍禁止缓存。升级时保留上一代校验过的公共静态资源，旧订阅路径不会因此恢复。卸载后重装只发布当前版本的资源。跨过多次升级后若旧标签页显示异常，请用最新订阅链接重新打开。

## 协议和端口

同一数字可分别用于 TCP 和 UDP。订阅由独立的 Caddy 服务提供 HTTPS。指定 `--port web=443 --port hy2=443` 时，网页使用 TCP 443，Hysteria 2 使用 UDP 443。REALITY 的握手目标为本机 Caddy，无需第三方握手站点。

| 节点 | 命令名称 | 新装端口 | 说明 |
| --- | --- | --- | --- |
| VLESS REALITY Vision | `reality` | TCP 随机 | XTLS Vision、XUDP |
| Hysteria 2 | `hy2` | UDP 随机 | 官方 Hysteria 2，QUIC、TLS |
| VLESS XHTTP | `xhttp` | TCP 随机 | Xray-core，TLS、HTTP/2、XUDP |
| TUIC v5 | `tuic` | UDP 随机 | QUIC，关闭 0-RTT |
| Trojan TLS | `trojan` | TCP 随机 | 独立随机密码 |
| Shadowsocks 2022 | `ss` | TCP/UDP 随机 | BLAKE3 AES-256-GCM |
| AnyTLS | `anytls` | TCP 随机 | TLS |
| VMess WS TLS | `vmess` | TCP 随机 | WebSocket、AEAD |
| VLESS WS TLS | `vless` | TCP 随机 | WebSocket、XUDP |
| Snell v6 | `snell` | TCP 随机 | 预共享密钥 |
| HTTPS CONNECT | `https` | TCP 随机 | 加密 HTTP 代理，仅转发 TCP |
| WireGuard | `wg` | UDP 随机 | 用户态隧道，含预共享密钥 |
| OpenVPN | `ovpn` | UDP 随机 | 独立 CA、双向证书、tls-crypt |
| NaiveProxy | `naive` | TCP/UDP 同号随机 | HTTPS、QUIC，随主订阅导入 |
| 订阅服务 | `web` | 优先 TCP 443 | HTTPS 订阅、客户端安装包下载与测速 |

这是面向 Mihomo 的个人节点组合。VLESS 提供 REALITY Vision、WebSocket 和 XHTTP 三种配置。WireGuard 和 OpenVPN 使用用户态协议栈，适合一般 TCP/UDP 上网，未配置站点互联、内网访问或完整的三层路由。项目不安装 IPsec/IKEv2、L2TP、PPTP 等服务，可为自己的设备单独发放订阅。

## 独立设备订阅

主订阅随安装生成。如果想单独撤销丢失手机的访问，可以再为手机生成独立链接。设备名限 1–32 位英文、数字、短横线或下划线。添加、轮换和移除会短暂重启代理。链接仅限设备主人使用。

```bash
sudo onevpn device add phone
sudo onevpn device list
sudo onevpn device url phone
```

- 设备订阅复用现有端口，每台设备有独立令牌和认证信息。推荐模式提供 REALITY、AnyTLS、HY2、XHTTP 和 NaiveProxy。可选的 Trojan、TUIC、VMess、VLESS WS、HTTPS CONNECT 和 WireGuard 也支持独立身份。WireGuard 为每台设备分配独立密钥和隧道地址。添加设备时需至少保留一个支持独立身份的常规协议。
- 为避免共享主订阅的密钥，额外设备订阅不包含 Snell、SS 2022 或 OpenVPN。主订阅继续包含所有已选择的节点。最多 32 台额外设备，实际数量还受[单服务凭据容量](https://manpages.ubuntu.com/manpages/noble/man5/systemd.exec.5.html)限制。`sudo onevpn device list` 显示设备数、订阅与服务配置大小、可用余量。两项服务分别按最终写入的 UTF-8 字节数校验，计入凭据名称并各预留 8 KiB。超出预算时保留当前运行配置。
- `device list` 还会估算剩余台数。切换模式前可运行 `sudo onevpn install --plan --mode full` 预览。估算使用当前证书或示例长度，针对新增协议使用固定长度的模拟字段，不生成密钥。实际结果会随证书、端口、设备名和例外列表变化。多设备可复用相同分流和 DNS 配置，链接与节点认证信息仍按设备隔离。
- `sudo onevpn device rotate phone` 更新指定设备的链接和密钥，`sudo onevpn device remove phone` 撤销该设备。之前用过主链接的设备仍可能持有主凭据。
- `sudo onevpn rotate-node hy2` 仅更换 Hysteria 2 的身份，相关客户端刷新原链接。单独使用 `rotate-link` 仅更换主链接，已经导入的密钥仍可用。若主订阅泄漏，请使用 `sudo onevpn rotate-all`，再为自己所有设备重新获取链接。

## 可选的高级用法

下面各例使用 [OneVPN.sh](https://github.com/GuyueHermit/OneVPN/releases/download/v2.8.4/OneVPN.sh) 单文件安装包。先下载并核对摘要，或者直接使用项目压缩包里的同名文件。

```bash
curl -fsSL --retry 3 https://github.com/GuyueHermit/OneVPN/releases/download/v2.8.4/OneVPN.sh -o OneVPN.sh
echo '6e2b1cf253cbcc241fd7a8af2c90bf1df70b647a4826d366786cfe9f4ac1ae71  OneVPN.sh' | sha256sum -c -
```

可使用 `--mode recommended`、`--mode lite`、`--mode full` 或 `--only reality,hy2,ss` 跳过模式菜单。`--mode custom` 可直接进入编号选择。无交互终端或使用 `--plan` 时，请用 `--only` 指定自定义列表。

在没有交互终端的环境下，可以使用 `sudo bash OneVPN.sh --host vpn.example.com --accept-tos`。替换域名或公网 IPv4。使用 `--accept-tos` 表示同意证书签发条款。可选参数 `--email` 允许提供证书账号邮箱。

### 只使用 Hysteria 2 和 VLESS REALITY

先用 `--plan` 查看协议和端口增减、出口及性能设置。升级请用 `sudo bash OneVPN.sh --plan`；普通账户只显示受限的按全新安装预览，不执行需要 root 的只读预检，也不写文件或触发修复。预览不改系统，实际端口以执行时的占用情况为准。自 v2.2.1 起，root 预检发现出口不可用、内核试启动待确认、部署未恢复、原有独立设备将失去所有节点或受管防火墙规则冲突等阻断条件时，返回非零退出码。预检通过仍需在安装时核验证书和服务。下例还需为 REALITY 放行一个分配的 TCP 端口。

```bash
bash OneVPN.sh --plan --mode lite
sudo bash OneVPN.sh --host vpn.example.com --accept-tos --mode lite
```

### 已有网站或已有证书

提供系统信任的 PEM 完整证书链和未加密的 PEM 私钥，域名必须匹配。已有网站占用的端口会自动避开。自备证书路径需长期有效，原签发工具负责续期。

```bash
sudo bash OneVPN.sh --host vpn.example.com \
  --cert /etc/letsencrypt/live/vpn.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/vpn.example.com/privkey.pem
```

可重复传入 `--port 名称=数字` 固定指定端口。如果本次明确要求的端口被占用，请去掉相应参数以启用自动选择。安装器检查端口冲突，不会停止已有网站或修改 SSH。添加 `--ufw` 会为**已经启用**的 UFW 添加本次需要的规则。交互安装需要放行新端口且检测到已启用的 UFW 时会征求同意，云安全组始终需在云平台设置。切换配置或卸载时请检查并清理多余规则。

### 重新部署或换端口

重复运行安装脚本会沿用上次的主机、证书模式、可用端口和凭据。**升级直接回车保留当前协议**。无交互终端或使用 `--accept-tos`、`--cert`、`--port`、`--acme`、`--plan` 跳过协议菜单时，未指定 `--mode` 或 `--only` 则新装默认推荐模式，升级保留当前协议。`--naive` 和 `--no-naive` 可以单独开关 NaiveProxy。指定 `--mode full` 或旧参数 `--only all` 可选择全部 14 个协议。保留以前的端口覆盖值，若要恢复默认端口需用 `--port` 显式指定。更换域名或 IP 后请重新导入新链接与 OpenVPN 配置。切换到自动签发时使用 `--acme --accept-tos`。

```bash
sudo onevpn install --mode full --port reality=9444
sudo onevpn check
sudo onevpn url
```

### 服务器无法直接下载软件包

在可以联网的电脑上下载对应架构的 Linux 文件，保持原文件名，上传到同一个目录。Hysteria 和 Xray 仅在启用对应协议时才需要。arm64 主机将文件名中的 amd64 改成 arm64，Xray 请选择 Xray-linux-arm64-v8a.zip。

| 上游版本 | x86_64 文件名 |
| --- | --- |
| [sing-box 1.14.13](https://github.com/SagerNet/sing-box/releases/tag/v1.14.13) | `sing-box-1.14.13-linux-amd64.tar.gz` |
| [Hysteria 2.14.2](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.14.2) | `hysteria-linux-amd64` |
| [Xray-core 26.12.31](https://github.com/XTLS/Xray-core/releases/tag/v26.12.31) | `Xray-linux-64.zip` |
| [Caddy 2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9) | `caddy_2.11.9_linux_amd64.tar.gz` |
| [lego 5.10.3](https://github.com/go-acme/lego/releases/tag/v5.10.3) | `lego_v5.10.3_linux_amd64.tar.gz` |

```bash
sudo bash OneVPN.sh --cache /opt/packages
```

本地包与在线下载均按 `release.py` 中的 SHA-256 校验。缺少系统依赖时仍需访问 APT。自动申请证书也需要公网验证。源代码目录中的 `sudo bash install.sh` 与单文件安装命令等效。

## 代理出口

交互安装先查看已启用网卡上的地址，排除环回、链路本地、尚未就绪和失效地址。随后用本地套接字检查到上游 DNS 的选路和源地址，不发送探测数据包。系统缺少 `ip` 工具时会提示无法核对网卡，改用本地选路结果。配置在 NAT 后的私网 IPv4 也可用。

**网卡检测不会自动放宽出口策略。** 新装默认允许双栈。只有一侧可用时，输入 `y` 将代理限制在这一侧，输入 `n` 允许双栈。已有双栈策略回车仍允许双栈，目前只走有路由的一侧。已有单栈且该族可用时，回车保留限制。

如果原来仅允许 IPv4，现在只检测到 IPv6，脚本会在下载候选程序、放行端口和切换服务前停止。反向情况同样处理。在这个冲突菜单中，回车或输入 `1` 保留原策略并取消升级，输入 `2` 显式切换到可用地址族，输入 `3` 允许双栈。没有检测到可用出口时，先修复路由再升级。

无人值守升级不能满足原限制时会返回非零退出码。请先用 `sudo bash OneVPN.sh --plan` 查看原策略、检测结果、目标和当前有效地址族。需要改变策略时，在安装命令中明确指定 `--egress ipv4`、`--egress ipv6` 或 `--egress dual`。预览不会替你修改配置，也不会验证公网可达性。

双栈可用时显示以下三个选项。

| 安装菜单 | 安装参数 | 生效范围 |
| --- | --- | --- |
| `1` 新装默认 | `--egress dual` | 允许 IPv4 和 IPv6，服务端解析优先使用 IPv4 |
| `2` 禁用 IPv6 出口 | `--egress ipv4` | 代理只用 IPv4 访问网站，仅支持 IPv6 的目标不可达 |
| `3` 禁用 IPv4 出口 | `--egress ipv6` | 代理只用 IPv6 访问网站，仅支持 IPv4 的目标不可达 |

双栈时，服务器同时尝试 Cloudflare 的 IPv4、IPv6 加密 DNS，主服务失败后再尝试 Google 的两条路径。单栈只使用对应地址族。订阅及原生配置会同步更新上游列表，具体的重试顺序由客户端决定。

服务器同时控制域名解析、上游 DNS 地址和实际目标 IP。地址族限制也适用于直接访问 IP 和隧道流量。脚本不修改主机网卡、SSH、节点或订阅入口。客户端本地直连流量仍由本地网络与分流规则处理。出口地址的地区分类取决于目标网站。

```bash
sudo onevpn egress         # 查看当前选择
sudo onevpn egress ipv4    # 仅 IPv4
sudo onevpn egress ipv6    # 仅 IPv6
sudo onevpn egress dual    # 恢复双栈
```

切换单栈前会检查所选地址族的出口路由，无法保证远端网站或 DNS 服务可达。实际切换会短暂重启服务，自检失败时恢复原配置。重复设置相同出口时，版本、文件和运行进程均核对一致才会保留连接。切换后链接与凭据保持不变，请刷新客户端订阅或重新导入原生配置。使用 `--mode`、`--only` 或其他非交互安装参数时，可直接加 `--egress` 指定出口。

## 客户端 IPv6

**先分清服务器能访问的目标，和客户端接管的流量。** 新装默认 `--egress dual --client-ipv6 auto`。如果服务器只用 IPv4 访问网站，客户端要按本机网络决定是否启用 IPv6，新装时可以加 `--egress ipv4 --client-ipv6 auto`。节点入口用 IPv4 即可。此组合不要求服务器具有 IPv6 出口，也不会给它分配 IPv6 地址。需要代理的纯 IPv6 目标仍不可达，自动组不会为此切到 `DIRECT`。匹配直连规则的目标仍走本地网络。

**已安装时先记录原值。** `sudo onevpn egress` 查看代理出口，`sudo onevpn subscription` 查看客户端策略和订阅实际写入的内容。升级保留原值。历史安装缺少字段与后来主动恢复 `legacy` 的结果相同。不能凭这个结果判断上次选择的原因。

| 客户端策略 | IPv4 出口时的两个开关 | 双栈或 IPv6 出口时 | IPv6 Fake-IP 地址池 | DoH 引导 |
| --- | --- | --- | --- | --- |
| `legacy` 或缺少字段 | 关 | 开 | 不指定 | 两个固定 IPv4 DoH 地址 |
| `ipv4` | 关 | 关 | 不指定 | 系统 |
| `auto` 新装默认 | 开 | 开 | 客户端决定 | 系统 |
| `dual` | 开 | 开 | `fdfe:dcba:9876::1/64` | 系统 |

两个开关分别是顶层 `ipv6` 和 DNS 的 `dns.ipv6`（AAAA）。`ipv4` 是独立的客户端限制，有意设置时可保持原样。旧安装跟随 IPv4 出口且希望客户端使用本地 IPv6 时，先预览。

```bash
sudo onevpn subscription --client-ipv6 auto --plan
```

核对两处开关、`dns.fake-ip-range6` 和 `dns.default-nameserver` 的差异。出现配置漂移、容量问题或未完成事务时，先按提示修复。确认后再执行。

```bash
sudo onevpn subscription --client-ipv6 auto
sudo onevpn subscription
```

这个操作只更新订阅策略，按需重载订阅服务，保留代理进程、监听、节点凭据和链接。**主账号和独立设备都要更新原远程订阅并应用。** 在 OneClash 检查活动配置、同一节点、严格路由、虚拟网卡地址和 DNS 应答。另存的本地副本不会自动更新。小火箭仍使用同一份 `clash.yaml`。原生 WireGuard 和 OpenVPN 的隧道与 DNS 跟随服务器出口，仅改客户端策略时无需重新导入。

**从 `legacy` 切出还会改变 DNS 引导。** 原来的两个 DoH 地址是 `https://223.5.5.5/dns-query` 和 `https://223.6.6.6/dns-query`，另外三种策略都写入 `[system]`。节点域名仍有独立的直连解析器。需代理域名的上游仍经 OneVPN，按代理出口选择地址族。国内、局域网和广告例外沿用原有分流。系统 DNS 与 TUN 可能互相影响，需在本机检查查询去向和是否回环。仅切换策略不能证明没有泄漏，也不能保证缩短 Windows 等待时间。

如果本地 IPv6 可用、传域名能访问，但单查 AAAA 为空，可以先用本地副本对比显式池。需要服务端下发时，运行 `sudo onevpn subscription --client-ipv6 dual --plan`，核对后去掉 `--plan` 执行。平台或内核可覆盖开关或池。合成地址本身不能证明存在可用的 IPv6 连接。OneClash 的 Android 系统隧道在本地只有 IPv4 时也可能显示 IPv6 地址。分别查看手机底层网络的默认路由、隧道地址和实际 DNS 应答。

**回退按原值操作。** 原为 `legacy` 时先运行 `sudo onevpn subscription --client-ipv6 legacy --plan`，核对后去掉 `--plan` 执行并刷新所有相关订阅。其他策略换成记录的原值。如果还单独改过代理出口，参考上节恢复，安排短暂断线窗口，按需重新导入原生文件。`subscription --plan` 只预览订阅变更。网卡、SSH、系统参数和云安全组都不随它改变。[预览样例和验证记录](v2.7.1/ipv6.md) · [客户端实测](v2.7.1/interop.md)

## TCP 拥塞控制

**启用策略。** 所有模式共用同一策略。自检后在当前算法为 CUBIC 时尝试加载并启用 BBR，保留自定义算法和队列规则。此设置影响整台服务器新建的 TCP 连接，Hysteria 2 的 QUIC 不使用此 TCP 参数。单独看到 `bbr` 无法确定版本。版本证据不足时显示「版本未确认」，不自动更换内核。

- 已有 BBRv3 时直接使用。普通升级、无人值守安装保留当前内核。可用 `--bbr system` 选择系统内核，`--no-bbr` 跳过所有 TCP 和内核调整。显式指定 `--bbr v3` 会在有终端时进入换核预检与确认。
- 换核限于 Debian 12/13、Ubuntu 24.04/26.04 上符合条件的 AMD64 KVM/QEMU 主机。要求 x86-64-v2 指令集、BIOS、标准 GRUB、普通 ext4 virtio 根盘、virtio 网卡、可用 IPv4 默认路由。安装前按文件系统估算解包、镜像、模块和生成 initrd 的额外空间，合并同一文件系统上的同时写入量，并为各文件系统预留 256 MiB。遇到 UEFI、DKMS、特殊磁盘布局、已占用的 custom.cfg、待处理的启动任务或网卡冲突时保留原内核。无法使用 BBR 时保留现有算法，已安装的 VPN 可继续运行。
- 安装器核对 [XanMod](https://xanmod.org/) 公钥、仓库签名、索引时效、软件包摘要、内核 BBR 版本及启动驱动。优先匹配该发行版提供的稳定 x64v2 镜像。x64v2 是 CPU 要求。独立镜像放在 `/boot/onevpn/`，保留发行版内核和原 GRUB 配置。

**首次启动。** 重启会断开 SSH 和 VPN。请事先确认可以使用服务商控制台。安装器通过 [GRUB 单次启动](https://manpages.debian.org/trixie/grub2-common/grub-reboot.8.en.html) 试运行新内核。重启后请在 **10 分钟内** 用原管理员账号重新 SSH 登录，执行 `sudo onevpn kernel confirm`。定时器和手动确认都会核对原管理员的活动 SSH 会话与本次开机时限，服务验证结束后还会再检查。只在控制台输入确认命令、登录会话已结束或超时都不能完成确认。通过内核版本、新 TCP 套接字、路由、SSH、服务、端口与 HTTPS 订阅验证后，才将该内核设为以后每次正常启动的默认项。

**恢复。** 超时未通过验证时，启动保护服务会恢复原启动项并尝试重启一次。若已回到原内核，只清理试用设置。若机器在 GRUB、加载内核、挂载根盘等阶段卡住，系统内的定时器无法运行。请从服务商控制台重启或在 GRUB 选择发行版原内核。手工更改过的自定义菜单不会被自动覆盖。

```bash
sudo onevpn kernel status     # 当前算法、可识别的版本及启动状态
sudo onevpn kernel plan       # 查看本机是否满足换核条件
sudo onevpn kernel install    # 已安装用户主动申请换核
sudo onevpn kernel confirm    # 首次启动后从 SSH 确认
sudo onevpn kernel rollback   # 撤销试启动或长期默认项，下次正常重启回系统内核
```

**后续维护。** 独立镜像不随 APT 更新。请定期检查上游安全公告。更新时先确认系统内核可用，执行 `kernel rollback` 并重启，再运行 `sudo onevpn kernel install` 安装上游最新兼容版并重新验证。回退和卸载都会保留独立镜像及模块。希望卸载后使用系统内核时，请先完成回退与重启。

OneVPN 通过 `/etc/modules-load.d/onevpn-bbr.conf` 和 `/etc/sysctl.d/99-onevpn-bbr.conf` 持久化自身的切换。卸载时只清理内容仍与安装器一致的受管文件。若受管 sysctl 文件仍在且当前算法仍是 BBR，卸载会恢复 CUBIC。原先已启用的 BBR 不由安装器接管。预览、证书续期和凭据轮换均不调整拥塞控制。

## 查看性能与排查卡顿

```bash
sudo onevpn performance
sudo onevpn diagnose --duration 10
sudo onevpn diagnose --speed  # 可选，主动测试服务器直出，含 1 MiB 下载
sudo onevpn performance apply --plan
```

建议在卡顿时采样。默认诊断不发送测速流量。显式加 `--speed` 会按出口地址族直连 Google、Cloudflare、Apple 各一次，校验 HTTPS 响应状态和长度，报告成功数、首字节耗时及中位数，再从 Cloudflare 下载 1 MiB。目标站将看到出口 IP。短下载速率包含建连时间，不能代表持续带宽。

电脑端在源码目录运行 `python performance.py --proxy-port 7890`（改为本机实际 HTTP 或混合端口，需有 curl）。逐个固定节点并确认测速目标走同一节点再比较。客户端规则可能让部分目标直连。以上命令不会改自动选线。全部轻量探测失败或下载失败时返回非零。UDP 错误计数包含同一网络命名空间的其他程序。内核 TCP BBR 与 QUIC 的拥塞控制相互独立。

默认保留 Socket 缓冲区上限。若持续观察到本机缓冲区错误，可预览后用 `sudo onevpn performance apply` 尝试提高不足的上限。该设置影响整机，已打开的套接字可能需要等下次服务重启才有变化。方便断开连接时可运行 `sudo onevpn restart`。用 `sudo onevpn performance restore` 撤销受管调整。两条命令都不会换内核或重启服务器。

发现 UDP 调整未完成时，先用 `sudo onevpn performance restore --plan` 预览，再用 `sudo onevpn performance restore` 恢复。直接执行 `apply` 会先恢复可确认的未完成调整，再决定是否需要提高上限。文件被修改或归属不明时，请先按[恢复说明](../PERFORMANCE.md#中断恢复)核对。状态查询和预览不会修复或删除文件。

v2.7.1 的 `clash.yaml` 沿用客户端默认接收窗口。使用旧版大窗口订阅的设备需要[重新导入通用链接](#客户端和订阅)。此前增大 HY2 接收窗口带来的吞吐、延迟和资源变化见[历史测试](../PERFORMANCE.md#hy2-接收窗口与历史对照)。

安装参数 `--udp-tuning` 可在启动节点前应用上述调整，`--no-udp-tuning` 保留当前值（默认），与 `--no-bbr` 独立。参阅[适用条件、恢复方法与实测数据](../PERFORMANCE.md)。

## 只读诊断

```bash
sudo onevpn doctor
sudo onevpn doctor --json
sudo onevpn doctor --network
sudo onevpn doctor --client /path/to/client.json --json
```

默认只读本机状态并通过回环核对 HTTPS，既不联网也不执行恢复。第一层核对安装清单、凭据和候选配置，第二层核对服务进程、监听归属、订阅、定时任务、受管规则、下载套接字、磁盘和 UDP。异常优先显示。即使核心正常，云安全组与公网入站也可能显示“无法确认”。

第三层仅在加 `--network` 时使用系统 DNS，直连 Google 和 Cloudflare 的 204 检测地址。两种地址族各至多连接每个目标一次，只发 HTTPS HEAD，不跟随重定向，每次最多读取 8192 字节响应头，另有 DNS、TLS 和协议开销。不会测速或上传报告。会按当前出口和选线目标报告可达性，只能说明服务器直出情况。第四层按需读取[匿名客户端结果](v2.7.1/interop.md)，不主动联系设备。

本机、联网、客户端文件三部分的时限分别为 60、18、2 秒。JSON 使用 `schema: 1`，包括 `version`、`summary`、`checks` 和 `exit_code`。退出码 0 表示所要求的检查通过，1 表示失败，2 表示警告，3 表示检查不完整。同时出现时按失败、不完整、警告排序。云安全组、缺省的客户端和缺少实测的公网入站只作提示。未完成的部署或卸载请按[恢复步骤](v2.7.1/release.md)处理。

## 运维与安全

| 命令 | 用途 |
| --- | --- |
| `sudo onevpn url` | 查看主订阅链接 |
| `sudo onevpn doctor` | 分层诊断，默认不联网、不执行修复 |
| `sudo onevpn firewall` | 查看主机防火墙和待确认状态，参见 [UFW 放行与撤销](#ufw-放行与撤销) |
| `sudo onevpn cache` | 查看本机安装包缓存和配额 |
| `sudo onevpn status` | 查看安装模式、系统默认 TCP 拥塞控制、服务状态、端口、证书剩余时间和最近续期结果 |
| `sudo onevpn subscription` | 查看自动测速范围、检测网址、广告过滤和例外列表 |
| `sudo onevpn ports` | 查看运行配置对应的入站端口 |
| `sudo onevpn check` | 验证配置、端口归属、实际 HTTPS 证书及订阅正文，检查无效令牌、续期和客户端下载套接字 |
| `sudo onevpn restart` | 重启服务并自检 |
| `sudo onevpn renew` | 立即检查证书并在内容变化时应用 |
| `sudo onevpn rotate-link` | 更换链接，旧链接失效。已下载的节点凭据仍然有效 |
| `sudo onevpn rotate-all` | 更换订阅链接及所有节点凭据，旧客户端需要重新导入 |
| `sudo onevpn uninstall` | 停止服务并移除程序，保留密钥、证书及历史配置。清理归属明确且未被修改的 OneVPN 防火墙规则。用户自行创建的规则和云安全组设置保持不变 |

- **链接或订阅内容泄露时，运行 `sudo onevpn rotate-all`。** 主账号和每台独立设备各有自己的访问令牌。仅更换链接不能撤销已下载的账号、密码和密钥。
- 启用对应协议后，原生 WireGuard 文件为 `/var/lib/onevpn/current/wg.conf`，OpenVPN 文件为 `/var/lib/onevpn/current/client.ovpn`。请通过受保护的通道传给自己的设备。同一 WireGuard 或 OpenVPN 身份不要同时在多台设备或多个应用中使用。原生 OpenVPN 配置以 2.6 客户端为目标，仅 IPv4 出口模式下请求阻止 IPv6。
- 所有敏感文件位于 `/var/lib/onevpn`，仅 root 可读。请加密备份整个目录，包含 `current` 符号链接及其目标。不要公开 `state.json`、订阅、终端截图或原始日志。
- **自动续期**由 `onevpn-renew.timer` 执行，每 6 小时检查一次，另加最多 15 分钟的随机延迟。已有证书时，lego 先看 CA 的 ARI 续期建议；ARI 无建议或不可用时，IP 短周期证书按到期前 72 小时（`--renew-days 3`）的本地阈值，域名证书仍按动态寿命策略。升级只复用剩余超过 72 小时的受管证书，不提交新的 ACME 申请；`renew` 和定时器不使用该复用判断，仍照常执行续期检查。失败后每 30 分钟重试，3 小时内最多启动 3 次，此后等下一轮。关机期间错过的定时检查会在开机后补跑。续期成功后订阅地址和节点凭据不变，应用证书时服务会短暂重启。自备证书由原签发工具续期，本项目只负责读取并应用变化。
- **长期运行**需要稳定的 IP 或正确的域名解析、可用的公网验证端口、出站网络、准确的系统时间以及正常工作的 systemd 定时器。若验证一直失败直到旧证书过期，HTTPS 订阅和使用该证书的节点会受影响。修复网络或端口后可用 `sudo onevpn renew` 立即检查，再用 `sudo onevpn check` 验证。服务器安全更新与内核升级仍需安排。
- **独立的 OpenVPN 身份**每 5 年在到期前最后 24 小时自动重新生成，只有 OpenVPN 节点会变化。请开启 Mihomo 客户端的订阅自动更新。独立使用原生 OpenVPN 时，届时要重新导入 `client.ovpn`。普通 HTTPS 证书续期无需重新导入。
- Caddy 与代理服务以不同的 systemd 动态用户运行，通过只读凭据读取配置。更新先用候选程序校验。切换失败会联合恢复程序、管理命令、服务定义、配置、凭据与本次 UDP 调整，再检查旧服务。本版创建的 UFW 与跳跃规则一并回滚。系统依赖包、外部签发证书和云安全组单独管理。
- 存在待确认的内核试启动时，先确认或回退内核再升级。遇到“联合回滚失败”时请保留 `/var/lib/onevpn/.transaction`，按[恢复说明](../TESTING.md#恢复中断的更新)处理。
- 订阅默认仅本机监听混合端口 7890。自动测速默认使用 `https://www.gstatic.com/generate_204`，可按[自动测速设置](#自动测速设置)切换。服务端收到域名时使用 Cloudflare DoH，失败时可转到 Google DoH，并拒绝访问私有地址、部分保留地址以及目的端口 25。Mihomo 的 WireGuard、OpenVPN 节点在隧道内使用 1.1.1.1 和 8.8.8.8 解析远端域名。单独导入的原生 `wg.conf`、`client.ovpn` 沿用 1.1.1.1 和 9.9.9.9，不包含 Mihomo 分流规则。

## 证书常见问题

**多久没检查算逾期？** 从最近一次检查或首次安装记录起算，超过 6 小时 30 分钟会提示逾期，超过 12 小时 30 分钟会让 `check` 失败。已含 15 分钟随机延迟和 15 分钟补跑余量。刚开机且没有已知失败时另留 15 分钟补跑。安装时间和最近检查时间都缺失时，会提示无法确认，请重新检查。系统时间回拨、定时器停用、已知续期失败和触发频率限制会单独提示。

**还能连接，但自检提示续期异常怎么办？** `sudo onevpn status` 显示当前证书剩余时间、最近检查、最近成功和连续失败次数。成功包括证书仍有效且无需更新的检查。首次执行前暂无历史记录。一次性续期服务正常结束后可处于 inactive 状态。续期失败时，自检会返回非零，剩余 48 小时内提示预警，24 小时内提示严重。自备证书请先确认外部工具已经更新正确的文件。

**升级时为什么没有重新申请证书？** v2.8.4 起，升级会先核对受管证书；剩余超过 72 小时且证书、私钥、主机和信任链校验通过时直接复用，避免在 ARI 建议窗口前多下订单。`sudo onevpn renew` 和每 6 小时的定时检查仍会按 ARI 与本地阈值续期；剩余不超过 72 小时、证书缺失或校验失败时，安装也会回退原签发路径。受管证书和自备证书都不需要因为本版升级而手工删除。

```bash
sudo journalctl -u onevpn-renew.service -n 60 --no-pager
sudo systemctl start onevpn-renew.service   # 排除故障后复查定时任务
sudo onevpn check
```

**提示「启动次数达到上限」怎么办？** 短时间内多次手动启动也会计入 [systemd 的启动频率限制](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#StartLimitIntervalSec=interval)。被拦下的这一次没有运行，最近成功记录仍可能正常。先查看上面的日志，解决原始故障后等待下次定时检查。如果需要立即确认，先运行 `sudo systemctl reset-failed onevpn-renew.service`，再执行上面的启动和自检命令。不要循环重试。

**旧证书已过期，恢复事务未结束怎么办？** 保留 `/var/lib/onevpn/.transaction`。确认验证端口、系统时间或自备证书已修复，运行 `sudo onevpn renew`。旧版命令仍受阻时可重新运行新版安装器。程序先恢复并核对旧配置、身份、文件和端口归属，确认旧证书过期后才尝试更新证书。新证书必须通过当前时间、信任链、主机名、实际 HTTPS 和设备订阅校验。若报告外部文件变更，请核对备份和恢复日志，勿手工删除事务或关闭证书校验。

**首次安装等了几十秒，是否需要重新运行？** 先看当前进度。脚本会分阶段显示连接、地址验证、等待签发、下载和校验结果，等待期间每 10 秒报告一次。证书和私钥加载成功后才会启动节点和自检。获取签发机构目录时遇到临时网络故障，会在下单前自动重试一次。单次 HTTP 请求限时 30 秒，签发轮询窗口 120 秒，整个证书操作最多等待约 4 分钟。出现错误时按提示排查，避免反复申请。

**遇到 `404 Certificate not found` 怎么办？** 如果错误地址是 `/acme/cert/…/1`，说明异常发生在下载备用证书链时。v1.0.1 启用 [lego 的 404 重试选项](https://github.com/go-acme/lego/pull/3260)，优先重试同一个资源，无需关闭证书校验。先运行 `sudo onevpn check` 判断是否已安装成功。若没有安装成功，可用下方与首页一致的当前安装入口重试一次，避免短时间内连续申请。如果已出现限流，请按服务器提示的时间等待。需要固定版本时，请先下载并核对本版安装包，再执行 `sudo bash OneVPN.sh`。v2.8.4 的本地阈值和升级复用不会通过新 ACME 账户、更改主机或系统时钟绕过限流；收到 `Retry-After` 仍应等待。

```bash
curl -fsSL https://raw.githubusercontent.com/GuyueHermit/OneVPN/main/install.sh | bash
```

**能不用公网证书吗？** 这套完整安装使用受信任的证书提供 HTTPS 订阅和多个 TLS 节点。已有自备证书可直接指定 `--cert` 和 `--key`，无需自动向 Let's Encrypt 申请。WireGuard、Shadowsocks 2022 和 Snell 本身不需要公网证书，OpenVPN 使用独立的私有 CA。REALITY 本身使用密钥认证，本项目的握手目标仍是本机 HTTPS 服务。当前安装器即便只选部分协议，也会配置 HTTPS 订阅。完全省掉公网证书需要另行安排配置分发或客户端信任，不建议关闭证书校验。

## 排错

1. **签发失败**时先确认 DNS、实际公网 IP、云安全组和提示中的 TCP 80 或 TCP 443。若有 AAAA 记录，请确认 IPv6 也指向本机。
2. **订阅无法下载**时执行 `sudo onevpn check`。本机检查通过后，请在外部网络确认 TCP 443 或自定义 web 端口能连通。保持证书校验开启。
3. **仅部分节点超时**时检查对应 TCP 或 UDP 端口。若网络限制 UDP，可手动选择 VLESS REALITY。若所有自动测速都失败，可手动选一个节点确认测速网址是否可达。若没有自动组，请核对[自动测速设置](#自动测速设置)和当前订阅中的节点。
4. **查看日志**可运行下列命令。分享前删除域名、IP、令牌和密钥。

```bash
sudo journalctl -u onevpn-core -u onevpn-web -u onevpn-renew -n 80 --no-pager
sudo systemctl list-timers onevpn-renew.timer
```

更多验证方法见 [测试说明](../TESTING.md)。协议配置可参阅 [Mihomo 节点文档](https://wiki.metacubex.one/config/proxies/)、[sing-box 入站文档](https://github.com/SagerNet/sing-box/tree/v1.14.13/docs/configuration/inbound) 和 [隧道端点文档](https://github.com/SagerNet/sing-box/tree/v1.14.13/docs/configuration/endpoint)。
