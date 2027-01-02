# OneVPN · 一键搭建个人代理

[**v2.8.4**](https://github.com/GuyueHermit/OneVPN/releases/tag/v2.8.4) · [更新与回退说明](docs/v2.8.4.md) · [进阶设置](docs/advanced.md) · [验收记录](docs/v2.8.4.md#验证范围)

在自己的云服务器（VPS）上安装 OneVPN，就能获得一条私密订阅链接。用浏览器打开它，选择客户端并一键导入。也可以直接粘贴到已有的客户端。默认配置包含分流、广告过滤和自动选线。

**iPhone 和 iPad 推荐 [Shadowrocket（小火箭）](https://apps.apple.com/app/id932747118)，Windows 和 Android 推荐 [OneClash](https://github.com/GuyueHermit/OneClash/releases/latest)。** 用浏览器打开订阅页即可选择客户端并导入。

**从旧版升级？** 每个账号和设备只保留一条以 `clash.yaml` 结尾的通用订阅。请在每台设备上刷新订阅并应用新配置，让新的 UDP 分流规则生效。仍用其他旧地址的设备请[重新导入](#升级现有服务器)。

**v2.8.4** 改进证书续期与升级可靠性：仍每 6 小时检查；公网 IP 短周期证书在 lego 5.10.3 中优先按 ARI 建议续期，ARI 无建议或不可用时使用到期前 3 天的本地阈值（域名证书保持原动态策略）；升级时剩余超过 72 小时的受管证书直接复用，不提交新的 ACME 申请，剩余 ≤72 小时、缺失或校验失败时才回退原签发路径。v2.8.3 的普通账户受限预览修复仍包含在内。推荐协议、节点凭据、订阅地址和服务运行方式不变，连接出问题时，先在服务器运行 `sudo onevpn doctor`。默认只检查本机，不联网、不修复，也不会打印订阅链接。

**已经拿到链接？** 直接跳到[第三步，下载客户端或导入订阅](#第三步-在电脑或手机上导入订阅)。

## 第一步 登录服务器，复制命令

你需要自己准备一台有公网 IPv4 的云服务器和流量。新手建议用一台空闲的 Ubuntu 服务器（22.04 及以上），也可以用 Debian 12。

1. 在云服务商的网站打开这台服务器的详情页，记下 **公网 IPv4**。没有域名也能安装。
2. 点击「远程连接」或「控制台」，用管理员账号登录。复制下面一整行，粘贴到**服务器的终端**里，按回车。

```bash
curl -fsSL https://raw.githubusercontent.com/GuyueHermit/OneVPN/main/install.sh | bash
```

如果提示输入密码，请输入服务器账号的密码。输入时屏幕可能不显示字符，输完按回车即可。

## 第二步 跟着安装提示选择

下面按首次安装的顺序列出。没有出现的提示可以跳过。「直接回车」表示接受屏幕上的默认选项。

| 屏幕上的提示 | 它有什么用 | 第一次怎么选 |
| --- | --- | --- |
| 选择安装模式 | 决定有几条连接方式可供切换，客户端里叫「节点」 | **直接回车**用推荐的 5 个协议、6 个节点。输入 `1` 只装 2 个，输入 `3` 自己挑 |
| 检测到公网 IP，或请输入服务器公网 IPv4 或域名 | 告诉电脑和手机去哪里连接 | 和服务器详情页一致就**直接回车**。不同或没检测到，就填刚才记下的公网 IPv4 |
| 同意条款并开始安装？ | 申请保护订阅链接的 HTTPS 证书，之后自动续期 | 阅读 [Let’s Encrypt 条款](https://letsencrypt.org/repository/)，同意后输入 `y` 并回车 |
| 选择代理访问网站时使用的出口 | 决定服务器用 IPv4 还是 IPv6 访问网站 | **直接回车**保留默认设置。即使只检测到一种网络，问是否禁用另一种时也可以回车 |
| 安装成功后开启 UFW 防火墙？ | 首次启用会先保留 SSH 和 OneVPN 端口，其他服务可能无法从外部访问 | 先核对端口。只有 OneVPN 的专用服务器可输入 `y`，回车保持现状 |
| 检测到 UFW，允许放行缺少的端口？ | 已开启防火墙时，只询问缺少的 OneVPN 端口 | 核对后输入 `y` 并回车 |

**首次开启防火墙时，请保留原来的窗口。** 看到「UFW 已临时开启」后，用同一账号另开一个 SSH 连接，在 5 分钟内执行 `sudo onevpn firewall confirm`。如果连不上，等它自动撤销，或在原窗口运行 `sudo onevpn firewall rollback`。云安全组仍需单独放行。[检查与回退方法](docs/advanced.md#ufw-放行与撤销)

精简模式只装 VLESS REALITY Vision 和 Hysteria 2。推荐模式再加上 AnyTLS、VLESS XHTTP 和 NaiveProxy。XHTTP 单独使用一个随机 TCP 端口。Naive HTTPS 和 Naive QUIC 共用一个随机端口号，云安全组需要同时放行这个端口的 TCP 和 UDP。需要 Trojan TLS、TUIC v5、Shadowsocks 2022 或 Snell v6 时，可选[自定义或完整模式](docs/advanced.md#安装模式)。

看到「**已启用 6 个节点，本机检查通过**」后，复制从 `https://` 开始到 `/clash.yaml` 结束的完整一行，包括可能出现的端口号。每台设备只需管理一条链接。推荐模式直接包含 Naive HTTPS 和 Naive QUIC 两个节点。

> **这条链接相当于密码。** 拿到它的人可以使用你的服务器。请勿分享链接或包含它的截图。如果不小心泄露了，请按[更换链接和密码的说明](docs/advanced.md#运维与安全)处理。

**如果链接下方出现内核选择菜单**，说明代理已经装好了。直接回车或输入 `2` 即可保留当前内核，无需重启。选项 `1` 需要另装内核并重启，请先了解[风险和恢复步骤](docs/advanced.md#tcp-拥塞控制)。

## 第三步 在电脑或手机上导入订阅

**下面两种方法选一种。** 在想使用代理的那台设备上操作。

### 方法一 用浏览器下载客户端并一键导入

在目标设备上把链接粘贴到浏览器**地址栏**。页面会识别设备。在「安装客户端」里选好架构并下载。点设备名称或「设备与客户端」可改选系统，点「切换」可换应用。右上角可切换深浅色。

<details>
<summary>预览电脑和手机的订阅页</summary>

<img src="docs/portal-win.png" width="100%" alt="Windows 订阅页面，首选 OneClash，可选 x64 或 ARM64">

<img src="docs/portal-android.png" width="39%" alt="安卓手机订阅页，通用 APK 与一键导入 OneClash">
<img src="docs/portal-ios.png" width="39%" alt="iPhone 订阅页，首选 Shadowrocket（小火箭）">

</details>

| 设备 | 可选客户端 | 如何选择 |
| --- | --- | --- |
| Windows | **OneClash**、FlClash、Clash Verge Rev、Clash Party、Clash Mi、Karing | Intel 或 AMD 通常选 x64，骁龙等选 ARM64。下载 OneClash 离线安装包，安装并打开后再导入 |
| Android | **OneClash**、FlClash、Clash Meta、Clash Mi、Karing | 新设备通常选 ARM64。不确定时选通用 APK。OneClash 适用于支持 APK 和系统 VPN 的 Android 9 及以上手机或平板 |
| iPhone / iPad | **Shadowrocket（小火箭）**、Clash Mi、Karing | 用 Safari 打开链接，点「App Store」安装，再回到网页导入 |
| macOS | **FlClash**、Clash、Clash Verge Rev、Clash Party、Clash Mi、Karing | 在苹果菜单 → 关于本机，查看是 Apple 芯片还是 Intel |
| Linux | **FlClash**、Clash Verge Rev、Clash Party、Clash Mi、Karing | Ubuntu、Debian 选 DEB，Fedora 选 RPM。需要 AppImage 可选 FlClash |

**下载 OneClash 一直很慢？** 在支持的 Windows Chrome 和 Edge 中，点「下载客户端」会显示进度和速度，线路慢时可同时下载两段。保持页面打开，下载完成并通过校验后再保存。断网时页面会尝试续传，也可以在 5 分钟内点「继续下载」。需要关掉页面时，展开「其他下载方式」并选「普通下载」。

其他支持的浏览器和安卓设备可在「其他下载方式」中点「分段下载」。若想节省 VPS 流量，可直接选「GitHub 备用下载」。切换入口会重新下载，请先取消原任务。三个入口都使用当前选择的架构。

点击「设备与客户端」查看完整列表，切换客户端后再选安装包。即使安卓默认显示通用 APK，也能直接选 FlClash。它提供 ARM64、ARMv7 和 x86_64 三种架构。Clash Mi、Karing 的 ARM 通用包只包含两种 ARM 架构。

[查看安卓客户端列表](docs/portal-android-apps.png) · [查看 Linux 客户端列表](docs/portal-linux-apps.png)

小火箭和其他客户端获取同一份 `clash.yaml`，保留已启用的协议和分流规则。不同应用实际可用的节点和功能取决于客户端版本。

Karing 主要导入节点，分流由应用管理。Mihomo 内核版本和客户端版本号是两回事，例如 [Clash Verge Rev v2.6.0](https://github.com/clash-verge-rev/clash-verge-rev/releases/tag/v2.6.0) 自带 1.19.35，需先更新内核或使用 OneClash。

装好后，**回到刚才的网页**，点「一键导入」，允许浏览器打开应用，再确认导入。已经装好应用的可以直接点「一键导入」。

### 方法二 把链接粘贴到已有的客户端

- 使用 **OneClash** 时，在订阅页中添加链接。切换订阅会切换对应的规则和手选节点。
- 使用 **FlClash、Clash Meta、Clash Verge Rev 或 Clash Mi** 时，打开「订阅」或「配置」，找到「添加」或「从链接导入」，粘贴订阅链接，保存并选中新配置。
- 使用**Mac 上的 Clash** 时，在「配置」里添加订阅链接，规则选择「原始配置」。
- 使用 **Shadowrocket（小火箭）** 时，打开「配置 → ＋」，粘贴订阅链接，下载并选用配置。只在首页添加节点不会启用分流和广告过滤。

## 第四步 打开连接

- 在**电脑上的 Clash 类客户端**里，选「规则」模式，在「OneVPN」组选择「稳定优先」，打开「系统代理」。如果没有「稳定优先」，直接选一个节点。
- 在**安卓**客户端选中刚导入的配置，点击连接。首次连接时按系统提示允许建立 VPN 连接。OneClash 在连接期间会自动在后台工作。
- 在 **iPhone 或 iPad** 上打开 **Shadowrocket**，确认「配置」里选中了 OneVPN，把「全局路由」设为「配置」，回到首页打开连接开关。首次使用时按系统提示允许添加 VPN 配置。

默认的「稳定优先」按 **Naive HTTPS → Naive QUIC → REALITY → AnyTLS → XHTTP → Hysteria 2** 尝试可用节点。如果订阅没有启用某个协议，或该协议未参加健康检查，就会自动跳过。「自动优选」仍按延迟选线。想固定节点，直接在 OneVPN 组手选即可，OneClash 的测速按钮不会替你改选。切换会影响新连接，正在进行的下载可能需要重试。

现在打开一个平时需要代理的网站试试。使用默认规则时，客户端会拦截部分广告。中国大陆网站和局域网通常直连，其他网站通过你的服务器访问。

**想在第二台设备上使用？** 建议先在服务器运行 `sudo onevpn device add phone`，用新链接从第三步开始。以后手机丢失，可单独运行 `sudo onevpn device remove phone` 撤销访问。添加和移除设备会短暂重启代理。如果这台设备用过主链接，它可能仍有主凭据，详见[独立设备订阅](docs/advanced.md#独立设备订阅)。

## 常见问题

**找不到订阅链接了怎么办？**

在服务器运行 `sudo onevpn url`，复制显示的完整网址。

**点击「一键导入」没反应怎么办？**

确认已安装应用，回到网页点「复制订阅链接」，按[方法二](#方法二-把链接粘贴到已有的客户端)手动导入。

**需要设置云服务器的安全组吗？**

看到「请确认云安全组已放行」时，如果网页和节点都能正常使用，就不用改。有些云服务商会在服务器外面再加一层防火墙，叫「安全组」。如果遇到下面的情况，可以登录云服务商网站，在这台服务器的「安全组」或「防火墙」里查看「入站规则」。

| 遇到的情况 | 怎么检查 |
| --- | --- |
| 申请证书失败 | 先核对公网 IP，再检查安装提示中用于验证的 TCP 端口（通常是 `80`，有时是 `443`）。放行后重新运行第一步的命令，并保留规则供自动续期使用；若提示限流，请按提示时间等待，勿反复重装 |
| 浏览器打不开订阅网页 | 先确认复制了完整的主链接。若网址中有 `:端口号`，检查对应的 TCP 端口。没有写端口号就检查 TCP `443` |
| 网页能打开，但全部或部分节点连不上 | 在服务器运行 `sudo onevpn ports`，对照清单检查缺少的 TCP 和 UDP 规则。如果看到「另需放行 UDP」或「额外放行 UDP 跳跃端口」，也要核对整段范围 |

添加规则时，逗号隔开的数字表示单独的端口，短横线连接的数字表示连续范围。例如 `TCP 443,18000` 只需要两个端口，`UDP 23000-23007` 则包含 8 个端口。**请按自己服务器的清单填写**，保留原来的远程登录规则。

如果还是连不上，运行 `sudo onevpn doctor`。本机通过后若客户端全部超时，可用 `sudo onevpn doctor --network` 检查服务器 DNS 和两种出口，再从手机流量或另一条网络测试。云安全组和设备到服务器的路径需单独确认。[诊断结果怎么看](docs/advanced.md#只读诊断)

**服务器只走 IPv4，本地还能用 IPv6 吗？**

可以。新装默认双栈出口，客户端策略为 `auto`。如果只想让服务器通过 IPv4 访问网站，安装时加 `--egress ipv4 --client-ipv6 auto`。需要代理的纯 IPv6 目标仍不可达。

升级保留原设置。先用 `sudo onevpn egress` 和 `sudo onevpn subscription` 记下两项原值。旧版 `legacy` 跟随 IPv4 出口时会关闭订阅的两处 IPv6。想放开时用 `sudo onevpn subscription --client-ipv6 auto --plan` 查看差异。DNS 引导也会切换到系统解析器。核对后去掉 `--plan` 执行，再刷新每台设备的订阅。此操作保留出口和代理进程。详见[地址族策略与回退](docs/advanced.md#客户端-ipv6)和[预览样例](docs/v2.7.1/ipv6.md)。

**网页下载占用多少服务器空间？**

首次点下载才取包，缓存默认上限 1 GiB。用 `sudo onevpn cache` 查看占用，用 `sudo onevpn cache clean --plan` 预览能清理的文件。服务器忙或上游暂时不可用时，分段下载会等待重试，也可以选官方备用入口。[管理缓存](docs/advanced.md#安装包缓存)

**Hysteria 2 能连上，但用一会儿就断怎么办？**

如果只有这个节点每隔约 30 秒断一次，先核对 UDP 放行范围。也可以在服务器运行 `sudo onevpn subscription --hy2-client fixed`，刷新订阅后用同一个节点试一两分钟。该设置对主订阅和独立设备都生效，不删除原来的端口转发。将 `fixed` 换成 `auto` 并再次刷新即可恢复。详见[端口跳跃](docs/advanced.md#hysteria-2-端口跳跃)。

**能自己决定哪些节点参加自动测速吗？**

可以。默认只测推荐协议中已启用且当前订阅包含的节点，其他节点仍可手选。执行 `sudo onevpn subscription --health-check off` 可改为仅手选，恢复时将 `off` 换成 `default`。修改后刷新订阅即可，代理核心无需重启。详见[自动测速设置](docs/advanced.md#自动测速设置)。

**网站被广告过滤误拦了怎么办？**

可用 `sudo onevpn subscription --allow-domain example.com` 把指定域名和子域名交给 OneVPN 组，请换成实际被拦的域名。也可用 `sudo onevpn subscription --ads off` 关闭过滤。修改后在客户端刷新订阅。详见[广告过滤](docs/advanced.md#广告过滤)。

## 升级现有服务器

在同一台服务器重新运行第一步的命令。看到「保留当前协议」时按回车，原有节点和凭据都会保留。程序和运行配置一致时，安装器会尽量保留现有连接。升级时，受管证书若剩余超过 72 小时会直接复用，不提交新的 ACME 申请；实际续期仍由每 6 小时的检查和 `sudo onevpn renew` 负责。涉及证书、端口或节点变化时，连接可能短暂中断。

**每个账号只提供 `clash.yaml`。** 旧版小火箭、兼容版、节点列表、广告版和实验版链接已停用。请按下表获取各自的通用链接。切勿把主账号链接分发给独立设备用户。

| 升级或调整后 | 各设备怎么做 |
| --- | --- |
| 已使用 `clash.yaml`，安装器提示地址未变 | 继续用原链接，在客户端手动刷新一次 |
| 只改规则、客户端策略或节点端口 | 刷新仍可用的订阅。单独导入的节点或原生文件按提示更新 |
| 域名、公网 IP 或网页端口变化，或原格式已停用 | 用 `sudo onevpn url` 获取主链接，独立设备用 `sudo onevpn device url 设备名` 获取各自的链接，重新导入 |

OneClash 安卓版在连接中更新时会先暂存新配置。看到「有新配置」后，点「立即应用」，或稍后主动断开再连接。Windows 版可能在更新时直接重载，连接会短暂中断。

选中只支持 TCP 的 HTTPS CONNECT 时，需要代理的 UDP 会被拒绝，避免意外直连。游戏或通话需要走代理时，请改选支持 UDP 的节点，例如 Hysteria 2。

旧用户的 IPv6 设置继续沿用原行为。升级前建议先看[预览、备份和故障恢复步骤](docs/v2.8.4.md)，尤其是已经启用 UFW 或使用自备证书的服务器。

推荐组合包含 VLESS XHTTP（v2.8.1 起）。**升级时直接回车会保留当前协议**。选择 `2` 会切换到新组合，并停用列表外的节点。新节点使用实际分配的 TCP 端口，记得放行云安全组并刷新所有设备的订阅。自定义组合请先[核对当前清单](docs/v2.8.4.md#升级)，避免停用其他线路。

**只想在现有协议上添加 NaiveProxy**，可以执行下面的命令。请在云安全组放行新端口的 TCP 和 UDP，随后刷新各设备的通用订阅。

```bash
curl -fsSL https://raw.githubusercontent.com/GuyueHermit/OneVPN/main/install.sh | bash -s -- --naive
```

从 Beta 升级时，已启用的 Naive 继续使用原有身份和可用端口。旧 Beta 的专用地址已停用。详见[启用、停用和回退](docs/advanced.md#naiveproxy)。

若从更早的纯 IP 版本升级，看到 REALITY 握手名称变更提示时，请在每台设备刷新订阅，单独导入的 REALITY 节点需要重新导入。

**小火箭提示 `cn.mrs` 无法连接，或「规则集 URL」显示 0/4 时**，先在「配置」中更新远程配置，再点「编译配置」。新版从自己的订阅服务器取规则。默认检查 4/4，关闭广告过滤时检查 3/3，最后将「全局路由」设为「配置」。如果仍看到 `raw.githubusercontent.com`，请用 Safari 重新导入原来的 `clash.yaml`。旧专用地址需要换为通用链接。

[进阶设置与技术说明](docs/advanced.md) · [性能与测速](PERFORMANCE.md) · [测试记录](TESTING.md) · [GitHub Releases](https://github.com/GuyueHermit/OneVPN/releases)
