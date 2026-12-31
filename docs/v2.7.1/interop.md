# OneVPN v2.7.1 客户端与升级实测

[安装和导入](../../README.md) · [升级与回退](release.md) · [验收记录](acceptance.md) · [Android 系统实测](android.md) · [新推荐组合实测](anytls.md) · [旧组合选线与应用恢复](selection.md)

**已用 `clash.yaml` 的设备请刷新一次。** 只更新服务器不会改写设备里已保存的规则。代理游戏或通话时，请使用支持 UDP 的节点。若只剩 HTTPS CONNECT，客户端可以代理 TCP，需要代理的 UDP 会被拒绝。主动选择 `DIRECT` 仍然有效。

## UDP 实际走了哪条路

在只含回环接口的独立 Linux 网络空间中，分别给直连端和代理端设置收包器。每个数据包都带唯一的随机标记，另用 SOCKS 源端口定位内核日志。需要拒绝时，必须同时满足两端都没有收到该标记、日志中只有一条该端口对应的规则记录且动作为 `REJECT`。只观察到超时不能判为通过。

[测试脚本](../../tests/udp_routing_vm.py)用 HTTPS CONNECT 搭配 Shadowsocks、Snell、OpenVPN 的全部 8 种子集，组合默认、全测、关闭测速和主账号、独立设备，共 48 份配置。每份都测首次选择、手动直连、选 HTTPS、重启后恢复 HTTPS，有 Shadowsocks 的主账号另测手选。目标覆盖 12 类域名和地址，包括普通国内域名、允许列表里的 `.cn`、Steam 下载与商店、广告、国内地址、普通外站。每个内核各跑一轮间隔 10 ms 和一轮连续发包。

| 内核 | 每轮正常配置批次 | 实际代理 | 预期直连 | 明确拒绝 | 应阻止意外直连 | 意外直连 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mihomo 1.19.36 | 204 | 198 | 1,308 | 942 | 936 | 0 |
| FlClash 0.9.7 所带 Concord | 204 | 198 | 1,308 | 942 | 936 | 0 |

两种节奏的结果相同。每行前三种实际结果合计 2,448 包，936 是其中需要代理且没有手选直连的子集。另有 2 批、6 个对照包，按旧规则能重现意外直连。只在最后加一条拒绝能挡住普通外站，挡不住先匹配代理再落入国内规则的域名。本版在每条指向 `OneVPN` 的规则后紧跟同条件的拒绝，保留原有匹配顺序。

测试开发期间有两次未取得完整规则日志，分别只观察到 0/12 和 10/12 条。没有把缺失的动作记成成功拒绝，也未据此确定根因。复测保留无间隔模式，区分来源端口，失败时报告内核 UDP 计数差、标签接收数和规则数。两套最终测试均逐包核对，不为缺少证据的包补发请求。

Concord 在解析带 HTTPS CONNECT 的订阅时可能报告一条 `rule_unreachable` 信息。它把首条 `MATCH` 当成绝对终点。本版保留最后的 `MATCH,REJECT` 防止前一个出口不能处理 UDP 时直连。配置检查只有在核对末尾两条规则、确认前面没有 `MATCH` 后才接受这一条精确的提示。实际发包检查独立执行。

## OneClash

### 含 AnyTLS 的新推荐组合

在 [2835b45](https://github.com/GuyueHermit/OneVPN/commit/2835b45f1122025fc3bd385998e683eb58049777) 上复测 [1.8.2](https://github.com/GuyueHermit/OneClash/tree/ebc9be880d99c25c87a9cf23e0d48b67b9e90265)、[1.8.1](https://github.com/GuyueHermit/OneClash/tree/61c8a5464a4461a7bdb32c5c87df3de9300ab30c) 和 [1.7.1](https://github.com/GuyueHermit/OneClash/tree/d0642c3a9dee7cf4ba64713e65ef68a6e6cc6b54)。每个版本分别用 Windows 的 C# 和 Android 的 Java 代码导入、更新订阅。三版均使用同一摘要的 Windows x64 Route4 执行两套代码生成的配置。六组各自结果如下。

| 核对内容 | 每组通过数 | 判定依据 |
| --- | ---: | --- |
| 主账号和独立设备 | 108 | 三种出口、三种客户端策略、三种本地网络、TUN 与本地代理。核对 DNS、线路顺序与两组候选 |
| 同一链接刷新 | 12 | 替换节点与规则，两种身份分别验证 |
| Mihomo、Concord、Route4 | 3 | 订阅、连接、选择及请求四项都通过 |
| Route4 的 UDP 收包和拒绝日志 | 576 | 代理 36、预期直连 264、拒绝 276 |

[切换测试](../../tests/failover.py)逐条停用前三条线路，用接收端确认流量转到 AnyTLS，再停用 AnyTLS，确认转到 Hysteria 2。恢复 REALITY、Naive QUIC 和 Naive HTTPS 时也分别核对实际出站。所有节点停用后，两个自动组都无法到达直连端，单独的直连对照仍可访问。故障切换共 18 组，另做的 UDP 测试共 3,456 包。默认周期的[选线实验](anytls.md)、[Android 系统 VPN](android.md)和[实际 DNS 应答](ipv6.md)单独记录。

### 含 Trojan 的早期组合

用 Git 归档分别导出 OneClash [1.7.1](https://github.com/GuyueHermit/OneClash/tree/d0642c3a9dee7cf4ba64713e65ef68a6e6cc6b54)、[1.7.0](https://github.com/GuyueHermit/OneClash/tree/d2d2630bacd89cd5efc12b38227b1c0992a163fe)、[1.6.0](https://github.com/GuyueHermit/OneClash/tree/b7cce22194b1294b4927ea4c87b1eb906375f170)、[1.5.0](https://github.com/GuyueHermit/OneClash/tree/786cfc86b8f5c2787080f50f6c57f5e3a9b1e965) 和 [1.3.6](https://github.com/GuyueHermit/OneClash/tree/ec873f7d20bbde8be757826a515ec4aecd7a498f)。Windows 调用 C# 实现，Android 用 JDK 21 执行 Java 配置代码。每次在临时目录构建，使用受信任的本地 HTTPS 源。Windows 还用 `ImportLink.Parse` 解析实际的一键导入链接。

| 1.7.1、1.7.0 与 1.6.0 各自的结果 | Windows 配置 | Android 配置 |
| --- | ---: | ---: |
| 3 种服务端出口 × 3 种客户端策略 × 3 种本地网络 × 主账号与设备 × TUN 与本地代理 | 108 | 108 |
| 在同一渲染进程内刷新两条链接，替换节点、广告规则和 DNS 配置 | 12 | 12 |
| 自带内核的 UDP 路由，每份配置 4 个阶段，各 6 个标记 | 576 | 576 |
| Mihomo、Concord 和 Windows 版自带内核经代理访问并验证故障切换 | 3 组 | 3 组 |

- 默认的五条路径、顺序、两个自动组和 DNS 设置均逐项核对。刷新后以 HY2 和 HTTPS 替代原来五条，核对设备各自的身份、去掉的规则和新增的拒绝规则。旧版 1.3.6 与 1.5.0 在两平台也跑了配置、更新和 Mihomo、Concord 的回环请求。
- 在使用旧推荐组合的批次中逐个停掉 Naive HTTPS、Naive QUIC、REALITY、Trojan TLS，再逐个恢复。用不同的响应端识别真正的出站。全部代理不可用时，两个自动组均不能直接到达目标，直连对照可达。这里验证的是行为。默认探测周期下的用时另见[独立实验](selection.md)。
- [UDP 检查](../../tests/oneclash_udp.py)用双方渲染后的配置，先核对目录版本和组成员，确认后再放行业务。覆盖默认自动选择、主动直连、固定 HTTPS、重启时在确认前恢复原固定选择。每平台 24 份配置中 12 份为双节点，12 份更新成只有 HTTPS。每平台收到代理 36 包、预期直连 264 包，日志证实拒绝 276 包。重启时由测试程序恢复选择，未检验图形客户端的持久化存储。
- 实际执行的是从 Windows x64 安装包提取的 Route4（1.7.1、1.7.0）和 Route3（1.6.0）。表中每个版本都用对应的 Windows 可执行文件验证两平台配置。Windows 测试没有改系统代理或真实网卡。合成 DNS、健康检查、内联规则和接收端留在回环地址。
- 另在 [Android-x86 的系统 VPN 服务](android.md)中，用正式 APK 复测授权、导入、刷新、重连、节点选择持久化、虚拟 Wi-Fi 断网和设备撤销。用同一个 HTTPS 地址先后发放 v2.7.0 和 v2.7.1 两版规则。原先选 HTTPS CONNECT 时意外直连的 UDP，在应用新规则后未再到达。需要在 OneClash 在线更新后点「立即应用」或主动重连。未测 ARM、节电休眠和真实蜂窝切换。

| 文件 | SHA-256 |
| --- | --- |
| 1.7.1 Windows x64 安装包 | `2aea50afbe27c2e6a5371b7389c3bfb784b2dd8928326ad448009f815f5ed6ba` |
| 1.7.0 Windows x64 安装包 | `2fa1cd668beefa168df8c833b0d371c81ece301c8ee1c22cbf5c72fa205077e7` |
| 1.7.1 与 1.7.0 安装包内压缩资源 | `fe5f69eab5d728074cad5b8c2804a4f46dc8e4bf687339ac4cfa7a70852ad1b7` |
| 展开的 Route4 | `d57f3db13d685e5998c75d48ab2eb9a0cee66247610e2a759d46c5b0dcaeec50` |
| 1.6.0 Windows x64 安装包 | `c63cae52a2f87dc656711628dd94a2e8354886380d938423f9e211b37d6e3ae5` |
| 1.6.0 安装包内压缩资源 | `a7795d796fc476ab9164d4dd18ed7cc339863817fcc145b0803181a08e8f69d8` |
| 展开的 Route3 | `34c0f94d17e4fd54a030bc0ec8396e1612b6d2c77be9d42f9af708d6351685bd` |

## 原始 AAAA 与按域名访问

[地址族测试](../../tests/address_engine.py)把原始 AAAA 查询、直接连接返回的地址、按域名发请求拆开检查。每个内核分别测试 3 种代理出口、3 种客户端可用网络、4 种原始地址策略和混合代理 / Linux TUN 两种入口，共 144 组。另用两个平台渲染出的 DNS 和地址池开关，各自结合两套内核和两个入口，执行 216 组。后一组只导入经过核对的地址策略字段。

- 在本次受控 Fake-IP 目标上，原始 `auto`、`legacy`、`ipv4` 的 AAAA 为空。按域名发送仍可走相应解析路径。不能从按域名访问成功推断应用拿到了可连接的 IPv6 地址。
- `dual` 开启 IPv6 地址池。本地有 IPv6 路径时，对合成 AAAA 发起连接后能到达本地 IPv6 响应端。本地只有 IPv4 时，Concord 仍可能返回合成地址，实际连接没有到达该 IPv6 响应端。
- OneClash 按本地网络调整。纯 IPv4 时关闭 IPv6，纯 IPv6 时开启，双栈时遵循客户端是否限定 IPv4。启用 IPv6 后，TUN 使用 IPv6 地址池，本地代理模式只在 `dual` 下使用。启动解析器采用系统设置。服务端出口单独控制代理端解析。

## 规则文件写完时，第一条连接能走对吗

有时还不能。监听端口开始接受连接、规则文件达到目标大小、控制器报告规则数量变化、实际按新规则转发是不同事件。**初次加载时请等客户端确认可用。** 已经更新的订阅还需要实际应用。对客户端开发者，更可靠的办法是在放行业务前核对已加载的规则和预期路径。

[cold_rules.py](../../tests/cold_rules.py)在只启用回环的网络空间启动客户端。模拟 DNS 与两台 HTTP 响应端，目标使用 `www.baidu.com`，不访问公网。新规则要求直连，旧规则故意不含目标。已有新缓存、缺少缓存且上游暂回 503、正在下载、收到无效文件、热更新旧缓存五种场景各 20 次。每个阶段只发一次不同标记的业务请求，在两端核对收包记录，不重试首个请求。

下表每格为**走直连的次数 / 该阶段发出的请求数**。已有新缓存的一组没有再次写入文件，因此该列少 20 次。Mihomo 其余请求均返回 HTTP 502，Concord 其余请求均走代理。这里的“变化”是观察到非零规则数，热更新时还要求数量和此前不同。

| 系统与内核 | 监听后第一次 | 文件达到目标大小 | 观察到变化 | 其后约 20 ms | 其后约 200 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Debian 12 · Mihomo | 0/100 | 44/80 | 86/100 | 100/100 | 100/100 |
| Debian 12 · Concord | 1/100 | 1/80 | 100/100 | 100/100 | 100/100 |
| Ubuntu 22.04 · Mihomo | 0/100 | 56/80 | 92/100 | 100/100 | 100/100 |
| Ubuntu 22.04 · Concord | 0/100 | 3/80 | 100/100 | 100/100 | 100/100 |
| Ubuntu 24.04 · Mihomo | 0/100 | 48/80 | 98/100 | 100/100 | 100/100 |
| Ubuntu 24.04 · Concord | 0/100 | 4/80 | 100/100 | 100/100 | 100/100 |

[600 轮逐次记录](rules.csv)中 `sent_ms` 和 `done_ms` 从内核启动前开始计，`active_ms` 记录控制器与更新文件都满足上述条件的观测时间。`first_direct_ms` 与 `last_other_ms` 取被采到的请求完成时间，不能推断两个采样点之间每条请求都走相同路径。20 ms 是一次观察位置，不能作为通用等待时长。热更新场景的旧规则本来就走代理，不能把表中所有非直连结果都解释为错误。

实验附件另存先做的 200 轮 `raw/checks/cold.jsonl.gz`。首个请求在 Mihomo 100 次均返回 502，在 Concord 100 次均走代理。文件达到目标大小时分别直连 49/80、4/80，观察到变化后为 82/100、100/100，再过约 20 ms 与 200 ms 均为 100/100。两个批次分开报告。复现时按 [内核测试环境](../../TESTING.md#浏览器与实际内核)设置二进制和四份固定 MRS，分别运行 `python3 -B tests/cold_rules.py --snapshot "$RULES" --repeat 20` 及其 `--concord` 版本。

## iPhone 和 iPad

页面默认推荐 Shadowrocket，打开 `shadowrocket://config/add/` 加原 HTTPS 通用地址。Shadowrocket、Mihomo 等请求得到相同身份的完整 YAML，不过滤协议。浏览器路径检查了 Safari 请求头、手动复制、禁用脚本以及旧文件名返回 404。没有恢复客户端专用文件。

### 导入时提示无法连接规则服务器

旧配置即使能显示代理分组，仍可能在访问 `raw.githubusercontent.com` 时停在「规则集 URL 0/4」。先更新远程配置，确认规则地址已改为订阅主机，再点「编译配置」。如果保留的只是本地副本，可从网页重新导入原来的 `clash.yaml`。开启广告过滤时应加载四份，关闭时三份。无需另找专用订阅。

请求头标识 Shadowrocket 时，服务器提供包含 `DOMAIN`、`DOMAIN-SUFFIX` 和 `IP-CIDR` 的文本。其余请求得到 MRS。服务端仍需能连接到固定规则上游。[下载和缓存方式](../advanced.md#国内外分流与规则更新)与订阅刷新分开。若请求头未能标识客户端，服务器会按 MRS 处理。

[隔离实验](../../tests/rule_host_vm.py)在 Debian 12、Ubuntu 22.04 和 24.04 中使用实际 HTTPS 站点和下载服务，另用本地 TLS 上游重放固定的规则快照。两个身份分别以两种请求头获取相同的 YAML，再并发取八个响应。核对摘要、缓存、条件请求、错误重试及拒绝跳转。[逐项记录](providers.csv)列出 48 个响应的大小与计时。四份文本共 3,170,974 字节，gzip 后 565,588 字节。四份 MRS 共 588,613 字节。上述数字只计响应正文。

本次快照的国内域名、国内 IP、代理域名和广告规则各有 108,686、5,404、4,515 和 858 条。把文本还原成域名及网段列表，再用 Mihomo `convert-ruleset` 编译，四份都与上游同批 MRS 逐字节一致。[内核测试](../../tests/rule_mirror.py)另用 Mihomo 和 Concord 启动并下载规则。

**仍需真机确认。** 测试环境没有运行 iOS 版 Shadowrocket。无法由 WebKit、客户端请求头或其他内核推断实际导入、可选与可连数量。真机复测请分别记录精简、推荐、完整和独立设备，测试新导入、从旧链接迁移、后台刷新、重启、切节点、Wi-Fi 与蜂窝切换、断网重连及 DNS / 分流。只记录版本、计数与结果，不分享链接或截图中的密钥。

## 从早期版本直接升级

另在两台 Debian 12 客机上分别全新安装经摘要核验的 v2.5.6 和 v2.6.7，沿用各版本的推荐模式。指定非标准网页与 Trojan 端口、八个 HY2 跳跃端口、IPv4 出口与独立设备。把主账号与设备当时的通用订阅保存为对照。两台各自有 5 + 5 条路径，实际协议组合由旧版决定。

用本版 `OneVPN.sh --no-bbr` 先预览再升级，三份运行程序均通过校验后复用。两台都保留了原始凭据和全部入口。设置里仅有一台增加了上一代公共网页资源的记录。升级后，Mihomo 和 Concord 分别用升级前保存的节点、新下载的节点逐一建连，均可用。重连 SSH 后再核实本机状态、服务和 HTTPS 样式文件的摘要。此处验证直接升级，与下文先退版再升级的结果分开。

## 回退与再升级

8a9fb78、3eefa73 和 33240af 都用独立的 Debian 12 客机复测了升级失败与主动回退。33240af 另从 v2.5.6 和 v2.6.7 分别注入升级失败，恢复后再正常升级、重复安装，核对主账号与设备入口、网页及系统设置。每个旧版各核验了 120 个 HTTP 响应。[迁移脚本](../../tests/migration_vm.py)从 v2.7.0 开始，保留一台独立设备、WireGuard、HY2 八端口跳跃和 HTTPS。先只读预览，再在发布受管文件后注入失败。服务、文件、资源、主机规则和订阅链接均恢复，原 WireGuard 与 HY2 节点仍可新建连接。正常升级后，主账号与设备都收到带拒绝保护的规则，身份、原生 `wg.conf` 和入口保持原值。两种方法、三种请求头和十个文件名合计 120 个响应符合预期。相同安装器再执行一次没有改变服务实例。

还做了 **v2.7.1 → v2.7.0 → v2.7.1** 的主动往返。主账号 6 条路径、两台保留设备各 5 条。三个阶段逐次验证了以下结果。

- 16 条原路径能新建连接，另一个已停用设备的 5 条旧路径都拒绝。主账号和保留设备各自的链接合计每阶段 180 个响应符合预期。
- 主机名、端口、UFW、HY2 跳跃、所有凭据、客户端双栈偏好和 128 MiB 缓存配额均保留。`wg.conf` 和 `client.ovpn` 的摘要与权限不变，缓存安装包的 HEAD 返回 200。
- v2.7.0 不再导出 UDP 拒绝规则，装回 v2.7.1 后规则恢复。旧配置文件与新配置文件可用的结论只针对本次测试组合。

2835b45 使用新的推荐组合另作复测。主账号和两台设备在 v2.7.1 有 15 条可用路径，已移除设备的 5 条路径都拒绝。退至 v2.6.7 后仍为 15 条可用、5 条拒绝。退至 v2.5.6 后 REALITY、AnyTLS 和 HY2 合计 9 条可用，另有 3 条旧设备路径拒绝。装回 v2.7.1 并重新启用 Naive 时，旧 Naive 身份无法再用。另一路 v2.7.1 → v2.7.0 → v2.7.1 在每阶段都通过 180 次订阅与页面响应检查，16 条原路径可用，5 条停用路径拒绝。

[主动回退实验](../../tests/downgrade_vm.py)用受控副本，分别从 v2.7.0 和 v2.7.1 候选版退回 v2.6.7、v2.5.6，再装回原版本。每条路线先实连一台即将被移除的设备，再停用。每一阶段都用仍可工作的节点作正对照，给原配置和被移除设备分别新建连接。所有旧设备链接继续返回 404。

| 检查 | v2.6.7 | v2.5.6 |
| --- | --- | --- |
| 当时的推荐节点（含 Trojan） | 五条都保留 | 保留 REALITY、Trojan TLS 和 HY2 |
| 已停用设备 | 五条旧路径都拒绝 | 三条仍有监听的旧路径都拒绝 |
| 原身份与端口 | 凭据保留 | Naive 凭据丢失。重新启用后用新身份，实测新身份能连，生效前保存的 Naive 凭据无法再用 |
| 客户端 `dual` 偏好 | 保留字段，按 IPv4 出口导出 `false` | 同样导出 `false` |
| 已缓存包的 HEAD | 502 | 502 |

这两版都保留网页资源和 128 MiB 配额文件，旧版不按新版方式提供资源。502 出现在缺少动态用户 NSS 查询支持的 Debian 副本。再升级后，客户端重新采用 `dual`，网页资源与配额生效，同一缓存包的 HEAD 恢复 200。

两个旧版本会重新提供它们自己的历史订阅地址。回到新版后只保留 `clash.yaml`。主机名、网页端口和共同协议的入口在这些测试中未改变。旧版的行为仅描述受测配置，不保证其他组合可逆。回退前先核对[升级说明](release.md)，尤其不要把移除设备之前的整份状态覆盖回来。

## 如何复查

环境准备和 QEMU 限制见[测试说明](../../TESTING.md)。以下命令分别从相应的隔离快照开始。`--burst` 与常规检查的唯一节奏差别是撤掉 10 ms 的应用层发包间隔。

```bash
python3 -B tests/udp_routing_vm.py --disposable-qemu
python3 -B tests/udp_routing_vm.py --disposable-qemu --burst
python3 -B tests/migration_vm.py --disposable-qemu
python3 -B tests/downgrade_vm.py --disposable-qemu v2.7.0 /root/v2.7.0.sh
python3 -B tests/downgrade_vm.py --disposable-qemu v2.6.7 /root/v2.6.7.sh
```

[OneClash 桥接脚本](../../tests/interop/run.py)默认固定 1.7.1。[IPv6 验证记录](ipv6.md)另列 1.8 系列的实测和指定版本方法。准备 .NET 10 SDK、JDK 21、锁定的 NuGet 包和所列 SHA-256 对应的资源。用前版[依赖说明](../v2.7.0/interop.md#重现-windows-和-android-配置联调)设置内核、资源和 Java 路径。1.7.1 与 1.7.0 的 Android 配置代码需要生成资源类。另需 PowerShell 7 和原始 Build Tools 36 Windows 压缩包（`aa1095cb14d83e483818a748a2c06faaeb8e601561b06a356a119a1b2ca280d3`）。测试只在临时目录生成资源和类文件，不读取签名材料。下面的 PowerShell 变量指向本地依赖，输出目录必须尚不存在。

```powershell
python -B tests/interop/run.py win --source $oc --resources $resources --nuget $feed --bundled $route4 --output "$out/win"
python -B tests/interop/run.py android --source $oc --jdk $jdkBin --json $jsonJar --yaml $yamlJar --sdk $sdkJar --build-tools $buildTools --bundled $route4 --output "$out/android"
```

复查 1.7.0 时指定 `--oneclash-version 1.7.0`，仍用 Route4。复查 1.6.0 时指定 `--oneclash-version 1.6.0`，换用对应的 Windows 资源与 Route3 内核，去掉 `--build-tools`。更早的 1.5.0 与 1.3.6 还要去掉 `--bundled`。`policies.json` 和 `policies.local.json` 用于两种模式的地址族复测。五个版本的两份策略文件在同一平台内逐字节相同。

1.8.2、1.8.1、1.7.1 与 1.7.0 的 `route4-udp.json` 记录动作计数。`mihomo.json`、`concord.json` 和 `route4.json` 为可交给 `onevpn doctor --client 文件名 --json` 的实验报告。1.6.0 对应的文件名使用 `route3`。`scope=lab` 不会证明公网入站。报告中只写数字格式的内核版本，无法取得可靠版本时省略。区分内核变体还要核对文件名与可执行文件摘要。
