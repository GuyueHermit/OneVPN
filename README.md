# OneVPN · 一键搭建个人代理 VPS

**有一台 VPS，想让自己的电脑和手机用它上网？** 登录服务器，粘贴一条命令，按提示确认公网地址和证书条款。OneVPN 会装好代理服务、生成密钥和私密订阅链接。把链接导入 Clash Verge Rev、FlClash 或 Shadowrocket 就能用，无需手写配置文件。

你需要一台自己能管理的 Linux VPS、可用的公网 IPv4 或域名，以及放行云安全组端口的权限。服务器和流量由你自行提供。只想按默认设置使用，读完下面五步即可。

## v2.6.0-beta.1 测试版

想继续使用正式版，请看 [v2.5.0](https://github.com/GuyueHermit/OneVPN/releases/tag/v2.5.0)。本页的安装命令会显式启用 NaiveProxy。它与原协议共用 sing-box 和 HTTPS 证书，额外监听同一个随机端口的 TCP、UDP。按最终安装结果放行这两项。预览时显示的随机端口可能不同。

- 安装完成后用 `sudo onevpn url` 查看 `mihomo-naive.yaml`，请把它作为独立订阅导入支持 Naive 的 Mihomo v1.19.36 或更新内核。推荐模式的测试订阅含原来的七个节点，以及 Naive HTTPS、Naive QUIC。选中相应节点即可单独试用。两者都启用 UoT v2。
- 原主链接、兼容订阅和小火箭配置保持原有节点集合。旧内核可能拒绝整份测试订阅，请勿用它覆盖原订阅。暂未验证 iPhone 小火箭的 Naive 导入。
- 独立设备用 `sudo onevpn device url phone` 查看自己的链接。两种 Naive 传输共用该设备的独立身份。`sudo onevpn rotate-node naive` 会同时轮换所有设备的 Naive 密码。
- 新装不加 `--naive` 不开启此功能，升级沿用上次设置。用 `sudo onevpn install --no-naive` 关闭两种传输并移除测试订阅。切换常规节点组合不会关闭单独启用的 Naive。
- 成功移除常规协议后，服务端不再加载对应入站。历史端口和密钥会保留供重新启用。需要永久废止旧密码时，应在停用前轮换，云安全组规则请另行核对。

## 安装

在 Debian 12 或 Ubuntu 22.04 及以上版本的 SSH 终端粘贴这一行。需要使用 systemd 的 x86_64 或 arm64 服务器，支持 root 和 sudo 用户。

```bash
curl -fsSL https://raw.githubusercontent.com/GuyueHermit/OneVPN/v2.6.0-beta.1/install.sh | bash -s -- --naive
```

1. **选择模式。** 首次安装回车启用推荐的 7 个节点。可输入 `2` 自选协议。升级回车沿用原来的协议。
2. **确认地址。** 如果检测到了正确的公网 IP，直接回车。否则输入你的固定公网 IPv4 或已直接解析到这台服务器的域名。
3. **确认安装。** 阅读 [Let's Encrypt 服务条款](https://letsencrypt.org/repository/)，同意后输入 `y`。不用填写邮箱、密钥或 GitHub 令牌。如果已启用 UFW，会额外询问是否自动放行端口。
4. **选择代理出口。** 脚本先检查网卡地址和路由。双栈可用时，新装回车启用 IPv4 + IPv6，升级保留原选择，输入 `2` 禁用 IPv6 出口，输入 `3` 禁用 IPv4 出口。原来限制的地址族不可用时，回车保留原选择并取消升级。详见[代理出口](#代理出口)。
5. **放行并导入。** 在云安全组按安装器列出的协议和端口放行。在 Clash Verge Rev、FlClash 或 Clash Meta 里粘贴安装结束时显示的私密链接，选择「规则」模式，选择 OneVPN 组的「稳定优先」。若客户端保留了之前的选择，可手动切换。Windows、Linux、安卓浏览器或 iPhone Safari 打开同一主链接可[下载客户端并一键导入](#浏览器导入)。

默认按规则分流，局域网、国内网站和 Steam 游戏下载一般直连，境外网站和 Steam 商店通过 VPS 访问。支持自动检查证书续期。

入口脚本优先从 [v2.6.0-beta.1 Release](https://github.com/GuyueHermit/OneVPN/releases/tag/v2.6.0-beta.1) 下载单文件安装程序。下载失败时会尝试仓库中的同名文件。两种来源都必须通过同一个固定的 SHA-256 校验。安装时自动生成独立的随机密码和密钥。

**Ubuntu 云主机。** 使用发行版自带的 Python 和软件包。依赖齐全时跳过 APT，新机器首次登录赶上后台更新时会短暂等待锁。若锁仍被占用，等后台任务结束后重新运行同一条命令，无需删除锁文件。遇到开机等待网络，可用 `sudo onevpn performance` 查看最近一次网络启动任务。不会改写 Netplan 或禁用系统地址族。详见[测试范围](TESTING.md#v221-验收)。

**默认推荐 BBRv3。** 安装通过自检并显示订阅后，优先使用系统已有的 BBRv3。需要另装内核时，仅在通过预检的交互新装中显示选择菜单。回车查看推荐项，输入 `2` 使用当前内核的 BBR（通常为 BBRv1）。换核、立即重启各需单独确认。请先阅读[内核和回退说明](#tcp-拥塞控制)，确保可访问服务商控制台。

**升级**时在原服务器再运行一次上面的命令，完成后刷新原订阅。升级保留现有身份、出口和可用端口，不会自动扩充协议。应用配置会短暂重启代理和订阅服务。切换到七协议可选 `1`，或使用 `sudo onevpn install --mode recommended`。核对新增端口，订阅端口改变时重新导入新地址。

## 安装模式

| 输入 | 模式 | 启用的节点 |
| --- | --- | --- |
| `1` | 推荐（新装默认） | VLESS REALITY Vision、Hysteria 2、Trojan TLS、AnyTLS、TUIC v5、Snell v6、Shadowsocks 2022 |
| `2` | 自定义 | 按提示输入编号，用空格或逗号隔开。例如 `1,2` 只启用 Hysteria 2 和 VLESS REALITY Vision |
| `3` | 保留当前协议（升级默认） | 沿用上次选择的节点，包括旧版精简模式的协议组合 |

Hysteria 2 使用 UDP，VLESS REALITY Vision 和 Snell v6 使用 TCP，Shadowsocks 2022 同时监听 TCP 和 UDP。Snell v6 和 Shadowsocks 2022 的节点导入后可以独立于公网证书工作。需要全部 12 种协议时仍可用 `--mode full` 或 `--only all`。HTTPS 订阅和部分其他节点仍需要有效证书。所有模式共用端口避让、自动优选、国内外分流、Steam 下载直连和证书续期。

旧的 `--mode lite` 已移除。若需要相同的四个协议，请使用 `sudo onevpn install --only hy2,reality,snell,ss`。

切换模式会重建节点、原生配置和订阅，重启服务并检查停用的端口。安装器会列出不再使用的端口，方便核对云安全组和主机防火墙。请确认没有其他服务需要相应规则后再移除，注意 TCP 和 UDP 分别核对。已有身份保存在仅 root 可读的状态文件中，重新启用时可以复用。首次安装只生成所选协议的密钥。需要撤销旧凭据时使用 `sudo onevpn rotate-all`，并重新导入新链接。

## 国内外分流与规则更新

Clash 完整订阅 `clash.yaml` 和兼容订阅 `compat.yaml` 自带以下设置，无需额外的安装步骤。

| 访问目标 | Mihomo 需要解析域名时 | 连接方式 |
| --- | --- | --- |
| 常用内网地址及 `localhost`、`.lan`、`.local`、`.home.arpa` | 系统 DNS | 直连 |
| Steam 游戏下载、补丁和客户端更新的已知下载域名 | 国内加密 DNS | 直连 |
| Steam 登录、商店、社区、好友和其他已识别的服务域名 | 通过 OneVPN 使用境外加密 DNS | OneVPN 所选策略 |
| 其余 `.cn` 或 GeoSite 中国域名库命中 | 直连阿里云、腾讯 DNSPod 的加密 DNS | 直连 |
| 直接访问 IP | 无需 DNS | GeoIP 中国大陆 IPv4、IPv6 直连，其他公网 IP 走 OneVPN |
| 其余域名 | 通过 OneVPN 使用 Cloudflare、Google 的加密 DNS | 解析结果命中中国大陆 IP 时直连，否则走 OneVPN |

Mihomo 首次使用时通过 `OneVPN` 下载 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) 的 GeoSite 和 GeoIP 中国规则子集。两份 [MRS 规则集](https://wiki.metacubex.one/config/rule-providers/) 在客户端分别缓存，每 24 小时检查一次更新，无需下载全球数据库或定期重跑安装脚本。在客户端规则集列表里可以查看 `onevpn-geosite-cn` 和 `onevpn-geoip-cn`。更新失败时保留已有缓存。首次下载未成功时，内置的局域网、Steam 和 `.cn` 规则仍生效，其他公网流量先走 OneVPN。此时请检查节点是否可用，然后刷新规则集。

分流仅覆盖交给 Mihomo 处理的流量和 [DNS 查询](https://wiki.metacubex.one/config/dns/)。客户端的 DNS 覆写、浏览器自带安全 DNS 或绕过系统代理的应用会影响结果。节点本身的域名先由国内 DNS 解析，确保代理可以启动。全局模式会跳过分流规则，在 `OneVPN` 中手动选择 `DIRECT` 也会让默认代理流量直连。

### Steam 下载直连

使用完整或兼容订阅的「规则」模式即可。局域网传输优先直连，随后按 [Mihomo 规则顺序](https://wiki.metacubex.one/config/rules/) 先检查下载，再检查其他 Steam 服务，最后才匹配国内通用规则。连接记录中可以看到这两条[内置规则集](https://wiki.metacubex.one/config/rule-providers/)。

- **`onevpn-steam-download → DIRECT`** 匹配游戏、更新和使用 SteamPipe 的创意工坊文件，例如 `*.steamcontent.com`、`dl.steam.clngaa.com`、`st.dl.eccdnx.com`。直连使用设备本地网络，具体下载节点由 Steam 分配。
- **`onevpn-steam → OneVPN`** 匹配登录、商店、社区、好友聊天、云存档和页面资源。即使解析到中国大陆公网 IP，`store.steampowered.com`、`steamcommunity.com` 等也会使用所选代理。默认跟随稳定优先。

小火箭完整配置和原生 `shadowrocket.conf` 使用相同的域名清单，展开为逐条域名规则。纯节点订阅不带分流。Steam 清单随 OneVPN 版本更新，参考 [Steam 域名清单](https://github.com/v2fly/domain-list-community/blob/master/data/steam) 和[下载服务器记录](https://zincles.cc/2025/01/07/2025-01-07-steam-sing-box-rules/)。GeoSite 和 GeoIP 仍独立按天更新。

如果桌面端连接记录里没有 Steam 流量，可启用客户端的 TUN 模式，完全退出并重新打开 Steam。本项目不强制开启 TUN。Mihomo 能识别 Steam 进程时，会把未命中下载和局域网规则的客户端连接交给 OneVPN。新 CDN、只显示 IP 的连接或混用同一域名的流量可能无法精确区分，例如和社区图片共用域名的旧版工坊文件会走代理。独立游戏进程仍按常规规则分流。

## 需要开放的端口

**按安装结果放行。** 新装优先使用 TCP 443 提供订阅、UDP 443 提供 Hysteria 2，其余新节点从 10000–29999 打乱顺序分配。检查 TCP、UDP、IPv4、IPv6、本机保留和临时端口范围。Shadowsocks 同时检查 TCP 与 UDP。用 `--port reality=8443` 等参数可以固定端口。已指定的端口冲突时会停止。

自动分配的顺序取自当前系统本次启动的随机标识。相同启动、相同配置和相同占用下，root 预览与安装选择相同。安装成功会持久保存结果，重启不换端口。

**切换模式后恢复节点。** 本次指定的 `--port` 优先。重新启用的节点优先恢复上次用过的端口，端口已被占用才重新分配。v2.2.1 开始单独保存启用历史。升级旧配置时，根据启用列表、非模板端口和遗留凭据识别曾经用过的节点。如果只剩模板值且缺少使用记录，按首次启用处理。云安全组只允许某个固定端口时，请显式传入 `--port`，避免冲突时自动换号。

端口对网络可见，随机分配不能替代认证。妥善保管订阅链接。

云安全组需要在云平台放行**安装器实际列出的端口**，可用 `sudo onevpn ports` 再次查看，无需开放整段候选端口。保留原来的 SSH 管理端口。域名请直接指向这台机器，关闭 CDN 代理。如有 AAAA 记录，IPv6 也要可达。

自动签发和续期须满足 [Let's Encrypt 的地址验证要求](https://letsencrypt.org/docs/challenge-types/)。首次安装优先使用 TCP 80 做 HTTP-01 验证。80 被占用且 TCP 443 空闲时，自动为 TLS-ALPN-01 验证预留 443，HTTPS 订阅改到其他端口。两者均不可用时安装器会停止并提示，可使用[已有证书](#已有网站或已有证书)。脚本不会停止已有服务或更改云安全组。

| 模式 | 常驻 TCP 数（含订阅） | 常驻 UDP 数（不含可选跳跃） |
| --- | ---: | ---: |
| 推荐 | 6 | 3 |
| 完整 | 9 | 5 |

另计 Naive 的一个 TCP 和一个 UDP 监听，以及启用网页 HTTP/3 时的一个 UDP 监听。使用自动证书时，表格以外还要放行验证端口。常规情况下 TCP 80 仅在签发和续期验证期间临时监听。使用自备证书时无需为 OneVPN 放行证书验证端口。

### UFW 放行与撤销

`--ufw` 仅用于已启用 UFW 的服务器，先用 `sudo onevpn install --plan --ufw` 核对。安装器会核对 `ufw show added`，即使重装沿用原端口也会检查缺项。确认管理 UFW 后，先放行本次[证书验证](https://letsencrypt.org/docs/challenge-types/)需要的 TCP 80 或 443，其余规则随部署生效。签发或部署中断时，恢复程序会撤销本次新增且仍能确认归属的放行。成功后保留验证端口供续期。

发现受管规则缺失时，交互安装可确认恢复，无人值守安装请先核对预览，再用 `sudo onevpn install --ufw` 补齐。修改过的受管规则或冲突的拒绝规则会阻止更新。已有外部规则不会被接管，请用 `sudo ufw status numbered` 自行确认来源、顺序与适用范围。

OneVPN 会标记自己新建的规则。升级、关闭节点和卸载只回收仍有对应记录且内容匹配的放行项。旧版本的通用注释、预先存在和手工改过的规则需要自己核对。云安全组需单独维护。始终保留管理用的 SSH 放行规则。

### 可选的 Hysteria 2 端口跳跃

默认关闭。如果确实需要，可在装有 nftables 且允许管理防火墙的 VPS 上操作。下例需要向云安全组额外开放 UDP 23000–23007。范围仅允许 2 至 64 个连续端口。请避开其他服务、转发及预留规则，先检查 `sudo nft list ruleset`。

```bash
sudo onevpn install --plan --hy2-hop 23000-23007
sudo onevpn install --hy2-hop 23000-23007
sudo onevpn check
```

主订阅、Mihomo 大窗口订阅和纯节点 YAML 为 HY2 加入固定端口和额外端口，每 30 秒切换。[Mihomo 配置说明](https://wiki.metacubex.one/config/proxies/hysteria2/)。兼容订阅和小火箭继续使用固定端口。切换端口不能解决整个网络都无法使用 UDP 的问题。

OneVPN 仅为本机目的地址创建独立的 `inet onevpn_hy2` 转发表。核心进程无需网络管理权限。启用后随核心启动恢复规则，入站过滤在转发后仍需允许基本端口。遇到同名或外部修改的表会停止。执行 `sudo onevpn install --no-hy2-hop` 关闭，刷新订阅后撤销额外的云安全组放行。

## 自动优选与续期

- **稳定优先（默认）。** [Fallback](https://wiki.metacubex.one/config/proxy-groups/fallback/) 按推荐模式表中的顺序选择第一个可用节点。首选恢复后可能切回。每台客户端根据自己的网络选择。
- **自动优选（延迟优先）。** [URL Test](https://wiki.metacubex.one/config/proxy-groups/url-test/) 每 60 秒探测，超时 4 秒，容差 15 毫秒。探测结果不代表下载带宽。需要固定线路时可以手选节点。
- **故障切换。** 探测到异常后，新的连接可以改走其他可用节点。自动组优先使用同时支持 TCP 和 UDP 的线路。主订阅在推荐模式下有 7 条候选线路，完整模式下有 11 条。仅支持 TCP 的 HTTPS CONNECT 仍可手动选用。自动组不包含 DIRECT，避免所有节点故障时自动直连。现有连接可能需要重连。同一台服务器的所有协议共用一条上游网络，整机宕机或本地断网时仍可能中断。
- **证书续期。** 一个公网 IP 的单张证书有效期为 [160 小时](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/)。服务会提前检查和续期，无需每周重装。请保持安装时选定的验证端口畅通。自备证书仍由你原先的签发工具负责续期。
- **手动选择。** 可在客户端的 `OneVPN` 组直接选择某个节点，切回「稳定优先」或「自动优选」即可恢复自动选线。

## 客户端和订阅

运行 `sudo onevpn url` 可以查看本次安装生成的链接。通常只需要复制主链接。

| 链接结尾 | 用途 |
| --- | --- |
| `clash.yaml` | 主链接。Clash 系客户端得到完整配置，小火箭请求得到适配版 YAML，iPhone 的 Safari 打开时显示导入按钮 |
| `compat.yaml` | 兼容配置，推荐模式 5 个节点，完整模式 8 个。排除 AnyTLS、Snell v6、WireGuard 和 OpenVPN。所选协议均被排除时不生成此链接 |
| `proxies.yaml` | 仅节点，供已有配置的 `proxy-providers` 使用 |
| `shadowrocket.yaml` | 小火箭专用完整配置，含节点、自动优选、DNS 和规则。支持在「配置 → ＋」粘贴导入 |
| `shadowrocket.txt` | 旧版纯节点订阅，完整模式 8 个节点。要使用 Snell v6，请导入 `shadowrocket.yaml` |
| `shadowrocket.conf` | 旧版单独的分流配置，与旧版纯节点订阅配合使用 |

**Clash 系客户端**使用同一份配置。已用 Mihomo 和 [FlClash 0.9.7](https://github.com/concord-net/FlClash/releases/tag/v0.9.7) 自带的 Concord 内核验证。兼容版仍需要支持 MRS 和内置规则集的内核。

### 浏览器导入

用浏览器打开主订阅链接，选择 Windows x64 的 Clash Verge Rev 或 Android ARM64 的 FlClash 下载按钮。iOS 使用 App Store。安装后回到本页点导入。仅在请求下载时由 VPS 访问 GitHub，用户无需直接连接 GitHub。每个平台复用五分钟内的成功检查，失败后等待 30 秒再重试。若无法更新会提供已校验的缓存版本，请看文件名确认版本。

Linux 用户可以选择 FlClash 的 DEB（Ubuntu / Debian）、RPM（Fedora / RHEL）或 AppImage，下载前请核对 x64 或 ARM64。如果系统没有注册导入协议，复制主链接手动添加订阅。Linux 选择器和测速需要 JavaScript。

**下载连接。** 如果 HTTPS 同号 UDP 端口空闲且未检测到 UFW 拒绝规则，安装器会启用 HTTP/3。请在云安全组放行安装结果中列出的 UDP 端口。若 Hysteria 2 等已使用该端口，保留节点并使用 HTTP/2 或 HTTP/1.1。安装时可加 `--no-http3` 跳过本次启用。浏览器自行协商，首次访问可能先走 TCP，HTTP/3 不保证更快。

页脚显示浏览器报告的本次页面连接协议。展开「其他设备与客户端」点击「下载测速」，可单独查看测速请求的协议和含首包等待的平均速度。每次从 VPS 下载 2 MiB，不经过 GitHub，不测速代理节点。安装包请求可能使用另一条连接。

安装包来自 [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases) 和 [FlClash](https://github.com/concord-net/FlClash/releases)，原样提供，源码及 GPLv3 许可见对应版本。服务核对 GitHub 发布的 SHA-256、文件长度和格式标识，未独立验证厂商签名。请核对系统安装提示。缓存占用 VPS 磁盘和流量，替换时需留出新版空间，卸载时自动清理。订阅链接同时授权下载，请勿公开。

在 Windows 浏览器中打开主链接，在 Clash Verge Rev 卡片点击「一键导入」并允许打开应用。浏览器使用 [Clash Verge Rev 的 URL Scheme](https://www.clashverge.dev/guide/url_schemes.html)。如果系统没有注册该协议或其他应用接管了它，请直接复制地址栏链接，在 Clash Verge 的「订阅」中手动导入。

在安卓浏览器中打开主链接，在 FlClash 卡片点「一键导入」，或展开「其他设备与客户端」选择「导入 Clash Meta」。多个应用注册相同协议时，请在系统弹窗中选择目标应用。浏览器拦截唤起时可手动粘贴原链接。

在 iPhone Safari 打开主链接，在 Shadowrocket 卡片点「一键导入」，确认下载并选用配置。无法唤起时，展开「其他设备与客户端」，长按「小火箭配置地址」复制到「配置 → ＋」。代理类型沿用小火箭自身设置。页面底部的「一键复制链接」复制原主订阅链接。剪贴板权限被拒绝时可手动复制。仅使用带摘要校验的本站复制脚本，不加载第三方资源。订阅链接请保密。

小火箭的「首页 → Subscribe」主要用于添加服务器。仅添加服务器不会启用 OneVPN 分流，需同时选用相应的配置。若设备曾设置强制全局代理或直连，请切回「配置」路由。远程配置刷新由小火箭的配置更新设置管理。[社区手册](https://github.com/LOWERTOP/Shadowrocket/wiki#配置文件)介绍了含节点的 Clash YAML 导入方式。

小火箭完整配置在推荐模式下导出 **7 个节点**，包含 Snell v6。完整模式导出 **11 个节点**，在 8 种分享链接以外还包含 HTTPS CONNECT、WireGuard 和 Snell v6。旧版小火箭可能无法识别部分协议，建议更新。参考 [Sub-Store 的小火箭适配实现](https://github.com/sub-store-org/Sub-Store/blob/db2bea4c84e7b14a73b8af9ab91f8500e4ac2d0b/backend/src/core/proxy-utils/producers/shadowrocket.js)，此配置不包含 OpenVPN。选择 OpenVPN 时，服务器仍部署它，Clash 主订阅和原生 `client.ovpn` 均保留它。自选安装只导出已启用的节点，仅安装 OpenVPN 时不生成小火箭配置。

小火箭 YAML 优先匹配局域网、内置国内服务和 Steam 规则，随后将 `.cn`、GeoSite 中国域名和中国大陆 IP 直连，其余流量交给 OneVPN 选择组。组内优先使用支持 UDP 的节点，推荐模式 7 个，完整模式 10 个，HTTPS CONNECT 仅支持 TCP。配置使用 [GeoSite 中国域名 YAML](https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.yaml)，请求每 24 小时刷新，GeoIP 使用客户端数据库。不同版本对 DNS 策略、远端规则更新和测速参数的支持可能不同。已通过 Mihomo 互通测试，未在 iOS 真机验证。

链接等同于个人访问凭据，请保密，避免发往在线订阅转换网站。原版 Clash 无法使用全部协议，建议使用本项目验证过的 Mihomo v1.19.35 或兼容新版本。旧内核若提示未知类型，优先更新内核，或试用兼容订阅。

## 协议和端口

同一数字可分别用于 TCP 和 UDP。订阅由独立的 Caddy 服务提供 HTTPS，已关闭 HTTP/3，UDP 443 留给 Hysteria 2。REALITY 的握手目标为本机 Caddy，无需第三方握手站点。

| 节点 | 命令名称 | 新装端口 | 说明 |
| --- | --- | --- | --- |
| VLESS REALITY Vision | `reality` | TCP 随机 | XTLS Vision、XUDP |
| Hysteria 2 | `hy2` | UDP 443 | QUIC、TLS |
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
| 订阅服务 | `web` | TCP 443 | 仅提供带随机令牌的订阅和客户端配置 |

这是面向 Mihomo 的个人节点组合。VLESS 提供两种传输配置。WireGuard 和 OpenVPN 使用用户态协议栈，适合一般 TCP/UDP 上网，未配置站点互联、内网访问或完整的三层路由。项目不安装 IPsec/IKEv2、L2TP、PPTP 等服务，可为自己的设备单独发放订阅。

## 独立设备订阅

主订阅随安装生成。如果想单独撤销丢失手机的访问，可以再为手机生成独立链接。设备名限 1–32 位英文、数字、短横线或下划线。添加、轮换和移除会短暂重启代理。链接仅限设备主人使用。

```bash
sudo onevpn device add phone
sudo onevpn device list
sudo onevpn device url phone
```

- 设备订阅复用现有端口，每台设备有独立令牌和认证信息。推荐模式提供 REALITY、HY2、Trojan、AnyTLS 和 TUIC。可选的 VMess、VLESS WS、HTTPS CONNECT 和 WireGuard 也支持独立身份。WireGuard 为每台设备分配独立密钥和隧道地址。
- 为避免共享主订阅的密钥，额外设备订阅不包含 Snell、SS 2022 或 OpenVPN。主订阅继续包含所有已选择的节点。最多 32 台额外设备，实际数量还受[单服务凭据容量](https://manpages.ubuntu.com/manpages/noble/man5/systemd.exec.5.html)限制。`sudo onevpn device list` 显示设备数、订阅与服务配置大小、可用余量。两项服务分别按最终写入的 UTF-8 字节数校验，计入凭据名称并各预留 8 KiB。超出预算时保留当前运行配置。
- `sudo onevpn device rotate phone` 更新指定设备的链接和密钥，`sudo onevpn device remove phone` 撤销该设备。之前用过主链接的设备仍可能持有主凭据。
- `sudo onevpn rotate-node ss` 仅更换指定协议的身份，相关客户端刷新原链接。单独使用 `rotate-link` 仅更换主链接，已经导入的密钥仍可用。若主订阅泄漏，请使用 `sudo onevpn rotate-all`，再为自己所有设备重新获取链接。

## 可选的高级用法

下面各例使用 [OneVPN.sh](https://github.com/GuyueHermit/OneVPN/releases/download/v2.6.0-beta.1/OneVPN.sh) 单文件安装包。先下载并核对摘要，或者直接使用项目压缩包里的同名文件。

```bash
curl -fsSL --retry 3 https://github.com/GuyueHermit/OneVPN/releases/download/v2.6.0-beta.1/OneVPN.sh -o OneVPN.sh
echo '30ae6d021ea60f303115cca5d398ac52901c9ec0fad8bd408aa1ec357bf6e556  OneVPN.sh' | sha256sum -c -
```

可使用 `--mode recommended`、`--mode full` 或 `--only hy2,reality` 跳过模式菜单。`--mode custom` 可直接进入编号选择。无交互终端或使用 `--plan` 时，请用 `--only` 指定自定义列表。

在没有交互终端的环境下，可以使用 `sudo bash OneVPN.sh --host vpn.example.com --accept-tos`。替换域名或公网 IPv4。使用 `--accept-tos` 表示同意证书签发条款。可选参数 `--email` 允许提供证书账号邮箱。

### 只使用 Hysteria 2 和 VLESS REALITY

先用 `--plan` 查看协议和端口增减、出口及性能设置。升级请用 `sudo bash OneVPN.sh --plan`，普通账户只能按新装预览。预览不改系统，实际端口以执行时的占用情况为准。自 v2.2.1 起，root 预检发现出口不可用、内核试启动待确认、部署未恢复、原有独立设备将失去所有节点或受管防火墙规则冲突等阻断条件时，返回非零退出码。预检通过仍需在安装时核验证书和服务。下例还需为 REALITY 放行一个分配的 TCP 端口。

```bash
bash OneVPN.sh --plan --only hy2,reality
sudo bash OneVPN.sh --host vpn.example.com --accept-tos --only hy2,reality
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

重复运行安装脚本会沿用上次的主机、证书模式、可用端口和凭据。**升级直接回车保留当前协议**。无交互终端或使用 `--accept-tos`、`--cert`、`--port`、`--acme`、`--plan` 跳过协议菜单时，未指定 `--mode` 或 `--only` 则新装默认推荐模式，升级保留当前协议。指定 `--mode full` 或旧参数 `--only all` 可恢复 12 个节点。保留以前的端口覆盖值，若要恢复默认端口需用 `--port` 显式指定。更换域名或 IP 后请重新导入新链接与 OpenVPN 配置。切换到自动签发时使用 `--acme --accept-tos`。

```bash
sudo onevpn install --mode full --port reality=9444
sudo onevpn check
sudo onevpn url
```

### 服务器无法直接下载软件包

在可以联网的电脑上从下列官方发布页下载对应架构的三个 Linux 压缩包，保持原文件名，上传到服务器同一个目录。将文件名中的 `amd64` 按需换为 `arm64`。

| 上游版本 | x86_64 文件名 |
| --- | --- |
| [sing-box 1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) | `sing-box-1.14.10-linux-amd64.tar.gz` |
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

切换单栈前会检查所选地址族的出口路由，无法保证远端网站或 DNS 服务可达。切换会短暂重启服务，自检失败时恢复原配置。链接与凭据保持不变，请刷新客户端订阅或重新导入原生配置。使用 `--mode`、`--only` 或其他非交互安装参数时，可直接加 `--egress` 指定出口。

## TCP 拥塞控制

**启用策略。** 所有模式共用同一策略。自检后在当前算法为 CUBIC 时尝试加载并启用 BBR，保留自定义算法和队列规则。此设置影响整台服务器新建的 TCP 连接，Hysteria 2 的 QUIC 不使用此 TCP 参数。单独看到 `bbr` 无法确定版本。版本证据不足时显示「版本未确认」，不自动更换内核。

- 已有 BBRv3 时直接使用。普通升级、无人值守安装保留当前内核。可用 `--bbr system` 选择系统内核，`--no-bbr` 跳过所有 TCP 和内核调整。显式指定 `--bbr v3` 会在有终端时进入换核预检与确认。
- 换核限于 Debian 12/13、Ubuntu 24.04/26.04 上符合条件的 AMD64 KVM/QEMU 主机。要求 x86-64-v2 指令集、BIOS、标准 GRUB、普通 ext4 virtio 根盘、virtio 网卡、可用 IPv4 默认路由及至少 3 GiB 空间。遇到 UEFI、DKMS、特殊磁盘布局、已占用的 custom.cfg、待处理的启动任务或网卡冲突时保留原内核。无法使用 BBR 时保留现有算法，已安装的 VPN 可继续运行。
- 安装器核对 [XanMod](https://xanmod.org/) 公钥、仓库签名、索引时效、软件包摘要、内核 BBR 版本及启动驱动。优先匹配该发行版提供的稳定 x64v2 镜像。x64v2 是 CPU 要求。独立镜像放在 `/boot/onevpn/`，保留发行版内核和原 GRUB 配置。

**首次启动。** 重启会断开 SSH 和 VPN。请事先确认可以使用服务商控制台。安装器通过 [GRUB 单次启动](https://manpages.debian.org/trixie/grub2-common/grub-reboot.8.en.html) 试运行新内核。重启后请在 **10 分钟内** 用原管理员账号重新 SSH 登录，执行 `sudo onevpn kernel confirm`。定时器也会尝试识别该账号的远程登录。通过内核版本、新 TCP 套接字、路由、SSH、服务、端口与 HTTPS 订阅验证后，才将该内核设为以后每次正常启动的默认项。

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

发现 UDP 调整未完成时，先用 `sudo onevpn performance restore --plan` 预览，再用 `sudo onevpn performance restore` 恢复。直接执行 `apply` 会先恢复可确认的未完成调整，再决定是否需要提高上限。文件被修改或归属不明时，请先按[恢复说明](PERFORMANCE.md#中断恢复)核对。状态查询和预览不会修复或删除文件。

高速、高延迟线路可用 `sudo onevpn url` 获取单独的 `mihomo-bdp.yaml`（需启用 Hysteria 2）。它只放宽 Mihomo 客户端的 Hysteria 2 接收窗口上限。在此前候选版的 30 秒独立下载实验中，500 Mbps / 150 ms 和 1 Gbps / 200 ms 的吞吐提高，负载时延、CPU 和内存开销也升高。独立上传没有重现此前短测的大幅降速。详见[实验汇总](docs/performance-v2.1.1.md)。切回原链接即可恢复。

安装参数 `--udp-tuning` 可在启动节点前应用上述调整，`--no-udp-tuning` 保留当前值（默认），与 `--no-bbr` 独立。参阅[适用条件、恢复方法与实测数据](PERFORMANCE.md)。

## 运维与安全

| 命令 | 用途 |
| --- | --- |
| `sudo onevpn url` | 查看订阅链接和原生客户端配置路径 |
| `sudo onevpn status` | 查看安装模式、系统默认 TCP 拥塞控制、服务状态、端口和证书到期时间 |
| `sudo onevpn ports` | 查看运行配置对应的入站端口 |
| `sudo onevpn check` | 验证服务端配置、各端口进程归属、证书、订阅正文和无效令牌 |
| `sudo onevpn restart` | 重启服务并自检 |
| `sudo onevpn renew` | 立即检查证书并在内容变化时应用 |
| `sudo onevpn rotate-link` | 更换链接，旧链接失效。已下载的节点凭据仍然有效 |
| `sudo onevpn rotate-all` | 更换订阅链接及所有节点凭据，旧客户端需要重新导入 |
| `sudo onevpn uninstall` | 停止服务并移除程序，保留密钥、证书及历史配置。清理归属明确且未被修改的 OneVPN 防火墙规则。用户自行创建的规则和云安全组设置保持不变 |

- **链接或订阅内容泄露时，运行 `sudo onevpn rotate-all`。** 主订阅的各格式共用一个访问令牌，独立设备使用各自的令牌。仅更换链接不能撤销已下载的账号、密码和密钥。
- 启用对应协议后，原生 WireGuard 文件为 `/var/lib/onevpn/current/wg.conf`，OpenVPN 文件为 `/var/lib/onevpn/current/client.ovpn`。请通过受保护的通道传给自己的设备。同一 WireGuard 或 OpenVPN 身份不要同时在多台设备或多个应用中使用。原生 OpenVPN 配置以 2.6 客户端为目标，仅 IPv4 出口模式下请求阻止 IPv6。
- 所有敏感文件位于 `/var/lib/onevpn`，仅 root 可读。请加密备份整个目录，包含 `current` 符号链接及其目标。不要公开 `state.json`、订阅、终端截图或原始日志。
- **自动续期**由 `onevpn-renew.timer` 执行，每 6 小时检查一次，另加最多 15 分钟的随机延迟。lego 根据证书有效期和 CA 建议的窗口决定续期时间。失败后每 30 分钟重试，3 小时内最多启动 3 次，此后等下一轮。关机期间错过的定时检查会在开机后补跑。续期成功后订阅地址和节点凭据不变，应用证书时服务会短暂重启。自备证书由原签发工具续期，本项目只负责读取并应用变化。
- **长期运行**需要稳定的 IP 或正确的域名解析、可用的公网验证端口、出站网络、准确的系统时间以及正常工作的 systemd 定时器。若验证一直失败直到旧证书过期，HTTPS 订阅和使用该证书的节点会受影响。修复网络或端口后可用 `sudo onevpn renew` 立即检查，再用 `sudo onevpn check` 验证。服务器安全更新与内核升级仍需安排。
- **独立的 OpenVPN 身份**每 5 年在到期前最后 24 小时自动重新生成，只有 OpenVPN 节点会变化。请开启 Mihomo 客户端的订阅自动更新。独立使用原生 OpenVPN 时，届时要重新导入 `client.ovpn`。普通 HTTPS 证书续期无需重新导入。
- Caddy 与 sing-box 以不同的 systemd 动态用户运行，通过只读凭据读取配置。更新先用候选程序校验。切换失败会联合恢复程序、管理命令、服务定义、配置、凭据与本次 UDP 调整，再检查旧服务。本版创建的 UFW 与跳跃规则一并回滚。系统依赖包、外部签发证书和云安全组单独管理。
- 存在待确认的内核试启动时，先确认或回退内核再升级。遇到“联合回滚失败”时请保留 `/var/lib/onevpn/.transaction`，按[恢复说明](TESTING.md#恢复中断的更新)处理。
- 订阅默认仅本机监听混合端口 7890。自动测速使用 `https://www.gstatic.com/generate_204`。服务端收到域名时使用 Cloudflare DoH，失败时可转到 Google DoH，并拒绝访问私有地址、部分保留地址以及目的端口 25。Mihomo 的 WireGuard、OpenVPN 节点在隧道内使用 1.1.1.1 和 8.8.8.8 解析远端域名。单独导入的原生 `wg.conf`、`client.ovpn` 沿用 1.1.1.1 和 9.9.9.9，不包含 Mihomo 分流规则。

## 证书常见问题

**首次安装等了几十秒，是否需要重新运行？** 先看当前进度。脚本会分阶段显示连接、地址验证、等待签发、下载和校验结果，等待期间每 10 秒报告一次。证书和私钥加载成功后才会启动节点和自检。获取签发机构目录时遇到临时网络故障，会在下单前自动重试一次。单次 HTTP 请求限时 30 秒，签发轮询窗口 120 秒，整个证书操作最多等待约 4 分钟。出现错误时按提示排查，避免反复申请。

**遇到 `404 Certificate not found` 怎么办？** 如果错误地址是 `/acme/cert/…/1`，说明异常发生在下载备用证书链时。v1.0.1 启用 [lego 的 404 重试选项](https://github.com/go-acme/lego/pull/3260)，优先重试同一个资源，无需关闭证书校验。先运行 `sudo onevpn check` 判断是否已安装成功。若没有安装成功，可用下方命令重试一次，避免短时间内连续申请。如果已出现限流，请按服务器提示的时间等待。

```bash
curl -fsSL https://raw.githubusercontent.com/GuyueHermit/OneVPN/v2.6.0-beta.1/install.sh | bash -s -- --naive
```

**能不用公网证书吗？** 这套完整安装使用受信任的证书提供 HTTPS 订阅和多个 TLS 节点。已有自备证书可直接指定 `--cert` 和 `--key`，无需自动向 Let's Encrypt 申请。WireGuard、Shadowsocks 2022 和 Snell 本身不需要公网证书，OpenVPN 使用独立的私有 CA。REALITY 本身使用密钥认证，本项目的握手目标仍是本机 HTTPS 服务。当前安装器即便只选部分协议，也会配置 HTTPS 订阅。完全省掉公网证书需要另行安排配置分发或客户端信任，不建议关闭证书校验。

## 排错

1. **签发失败**时先确认 DNS、实际公网 IP、云安全组和提示中的 TCP 80 或 TCP 443。若有 AAAA 记录，请确认 IPv6 也指向本机。
2. **订阅无法下载**时执行 `sudo onevpn check`。本机检查通过后，请在外部网络确认 TCP 443 或自定义 web 端口能连通。保持证书校验开启。
3. **仅部分节点超时**时检查对应 TCP 或 UDP 端口。若网络限制 UDP，先选择 VLESS REALITY 或 Snell v6。若所有自动测速都失败，可手动选一个节点确认测速网址是否可达。
4. **查看日志**可运行下列命令。分享前删除域名、IP、令牌和密钥。

```bash
sudo journalctl -u onevpn-core -u onevpn-web -u onevpn-renew -n 80 --no-pager
sudo systemctl list-timers onevpn-renew.timer
```

更多验证方法见 [测试说明](TESTING.md)。协议配置可参阅 [Mihomo 节点文档](https://wiki.metacubex.one/config/proxies/)、[sing-box 入站文档](https://github.com/SagerNet/sing-box/tree/v1.14.10/docs/configuration/inbound) 和 [隧道端点文档](https://github.com/SagerNet/sing-box/tree/v1.14.10/docs/configuration/endpoint)。
