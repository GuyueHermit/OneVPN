# 在 Android 系统里验证 OneClash

[升级步骤](release.md) · [其他客户端与内核检查](interop.md) · [1.7.1 的 10 组结果](android-1.7.1.csv) · [1.7.0 的 53 组结果](android.csv)

**在线更新后，请点「立即应用」并确认，或断开再连接。** OneClash 1.7.0、1.7.1、1.8.1 和 1.8.2 显示「有新配置」时，当前隧道仍可能使用旧规则。

## OneClash 1.8.1 和 1.8.2

在隔离的 Android-x86 客机上先装 [1.8.1](https://github.com/GuyueHermit/OneClash/releases/tag/v1.8.1)，再用 [1.8.2](https://github.com/GuyueHermit/OneClash/releases/tag/v1.8.2) 覆盖升级。两份 APK 的 SHA-256 均与发布附件一致。使用应用自己的 VPN 服务和 Mihomo，真实导入实验服务器提供的远程 HTTPS 订阅。每轮记录防止复用旧数据的独立标记，再与服务端的 TCP 和 UDP 接收记录逐一核对。没有使用生产订阅。

| 与接收端配对的记录 | 1.8.1 | 1.8.2 |
| --- | ---: | ---: |
| [1.8.1 逐次结果](android-1.8.1.csv)与[1.8.2 逐次结果](android-1.8.2.csv) | 23 | 18 |
| VPN 运行时的 DNS 检查 | 19 | 15 |
| 收到虚拟 AAAA | 6 | 11 |
| 运行中 IPv4 的 TCP、UDP 均从代理到达 | 19 | 15 |
| VPN 外直接到达 IPv6 观察点的完整对照 | 2 | 3 |
| VPN 内两种请求均未到达 IPv6 观察点 | 5 | 8 |

- **链路能力会影响解析。** 1.8.1 在底层 Wi-Fi 只有 IPv4 时，应用 `dual` 后也未返回 AAAA。为实验网补上 IPv6 默认路由后，`auto` 和 `dual` 可获得 `fdfe:dcba:9876::/64` 地址。`ipv4` 和跟随 IPv4 出口的 `legacy` 没有 AAAA，两者在这台设备上仍有 IPv6 隧道地址。仅看 `tun0` 地址不能判断当前 DNS 行为。
- **下载和应用分两步。** 1.8.2 覆盖升级保留了原订阅。记录中带 `pending` 的行表示远程配置已下载，当前连接尚未加载。比较第 3–4、7–8 行，点「立即应用」后，AAAA 的变化才与新策略一致。
- **协议迁移。** 1.8.2 第 11–15 行从旧推荐组合开始。先选 Trojan，在服务器增加 AnyTLS 后用旧配置访问。刷新并应用订阅，再选 AnyTLS。服务端切到新推荐组合后，先测原连接，再次刷新应用，节点由六条变为五条，原先选择的 AnyTLS 保留。最后新导入主账号订阅，选 AnyTLS 复查。每次 IPv4 TCP、UDP 都从代理抵达，整个过程服务端保持 IPv4 出口和客户端 `auto`。
- **直连对照和失败样本。** 1.8.1 第 12 行是首次尝试，实验机邻居发现不稳定，TCP 未到，接收端看见 UDP，应用未收到返回。为实验链路固定对应的邻居条目后重新验证，VPN 停止时两种请求均能到达。不把首次尝试计为有效对照。VPN 开启且出口仅允许 IPv4 时，测试的 IPv6 请求均未到观察点。`unexpected` 表示应用未拿到符合约定的 HTTP 正文，判定是否绕行同时核对 `rx_tcp6` 和 `rx_udp6` 列。

[DNS 探针](../../tests/interop/android/Query.java)读取 VPN 解析器的实际 A 和 AAAA 响应。[独立测试应用](../../tests/interop/android/Run.java)与[接收端](../../tests/interop/android/receiver.py)通过预先指定的测试地址判断走向。DNS 和测试地址是分开的观测，不能据此判断所有 Android 机型、蜂窝网络和其他应用一定同样处理 IPv6。另见[解析路径和 Windows 配置验证](ipv6.md)。

## OneClash 1.7.1 的同站规则下载

在独立的 Android-x86 环境中安装 [1.7.1 正式 APK](https://github.com/GuyueHermit/OneClash/releases/tag/v1.7.1)，使用更换门户字体之前的 OneVPN.sh（b97d460）。两条 `clash.yaml` 链接分别属于设备与主账号。每次只配置 Hysteria 2 和 HTTPS CONNECT，开启规则模式。用另一个应用发出请求，与独立接收端的来源记录配对。

| [逐次记录](android-1.7.1.csv) | 操作 | 应用里看到的规则集 | 实验上游新增请求 |
| --- | --- | ---: | ---: |
| 1–3 | 直连对照，首次导入设备订阅，切换到 HTTPS CONNECT | 7 | 4 |
| 4–6 | 关闭广告过滤，更新并应用，再选 DIRECT 和 Hysteria 2 | 6 | 0 |
| 7 | 清空实验应用的数据，首次导入关闭广告过滤的主账号 | 6 | 3 |
| 8–9 | 服务端打开广告过滤，客户端先不更新，再更新但不应用 | 6 | 0 |
| 10 | 确认「立即应用」 | 7 | 1 |

应用中显示的总数包括订阅内嵌的三个规则集。每次切换广告过滤后，重启实验机的下载服务以清空内存缓存。隔离的 HTTPS 上游重放已核验的原始文件。首次导入设备、首次导入主账号与最后应用更新后，分别读取应用存下的 4、3、4 份 MRS，逐个对照[文件摘要](providers.csv)，全部一致。

10 组测试的 TCP 均收到响应，UDP 收到 8 个响应。两次选用 HTTPS CONNECT 时 UDP 超时。接收端正好找到 18 条互不重复的对应记录。第一轮复测发现并发的 TCP 与 UDP 日志有一行交错，配对脚本拒绝了整轮结果。为接收端的日志加锁后，从头重跑这 10 组，表中只采用能完整核对的这一轮。

## OneClash 1.7.0 的规则切换

独立设备开启 Hysteria 2 与 HTTPS CONNECT，OneClash 保持「规则」模式。把同一份测试身份分别交给 v2.7.0 和 v2.7.1 早期候选 ce57fd7 生成配置。逐项解析后，唯一差异是 `rules` 由 51 条变成 83 条。通过同一个实验 HTTPS 地址先后返回两份文件，确认服务端确实已送出新版本。选择 HTTPS CONNECT，使用另一个 Android 应用向同一目的地址发送 TCP 和 UDP。

| CSV 行号 n | 当时的操作 | TCP 到达方式 | UDP 到达方式 |
| --- | --- | --- | --- |
| 30–31 | 使用旧规则 | 经代理 | **直连** |
| 32 | 已点「更新」，尚未应用 | 经代理 | **直连** |
| 33–34、37 | 确认「立即应用」，选 HTTPS CONNECT | 经代理 | 未收到 |
| 35 | 手动选 DIRECT | 直连 | 直连 |
| 36、39 | 手动选 Hysteria 2 | 经代理 | 经代理 |
| 38 | 强制停止应用后重开，恢复固定的 HTTPS CONNECT | 经代理 | 未收到 |

这里的「未收到」指应用等到超时，接收端也没有这个标记。不能单凭超时证明内核执行了哪一条规则。[Linux 内核日志和收包对照](interop.md#udp-实际走了哪条路)与 Windows 内核检查另行验证了匹配动作。

## 其他观察

- **主账号和设备**。原样导入 OneVPN 的 HTTPS 链接。REALITY、Trojan TLS 和 Hysteria 2 都能代理本次 TCP 和 UDP 请求（4–6、17–19）。主动选择 DIRECT、切回直连模式以及断开 VPN 后，接收端能看见 Android 自己的地址。
- **变更期间**。服务端从推荐配置改为只启用 Hysteria 2 与 HTTPS CONNECT。沿用原 Hysteria 2 身份时，两次请求没有成功。应用新文件前已有一次恢复，应用后也成功（22–26）。这里只能说明存在短时中断，不能从四次取样推算恢复时间。
- **撤销设备**。停用测试设备后旧订阅返回 404。手机上保留着旧配置，分别选择 Hysteria 2 和 HTTPS CONNECT，各发两组，两种传输均未到达。换回主账号，链接返回 200，两条路径继续按预期工作（40–45）。
- **只开 HTTPS CONNECT**。订阅更新至一条节点，界面只剩这条和 DIRECT。规则模式、全局模式下 TCP 走代理，UDP 没有到达。主动直连两种传输均到达（46–52）。全局模式只记录这个案例，未证明会执行订阅中的分流规则。
- **系统授权与断网**。第一次拒绝 VPN 授权时没有建立隧道，允许后可以看到 `tun0`。在系统设置中忘记 VPN 后，应用再次申请授权。关闭虚拟 Wi-Fi，网卡失去 IPv4，隧道接口仍在，业务请求失败。恢复 Wi-Fi 后，业务请求重新经代理到达（14–16）。另外用回环服务器送出从 Caddy 取得的配置，验证了五条节点变为两条、删除广告规则集、立即应用及手动重连两种刷新路径。

### 实验室私有证书的限制

系统信任实验根证书，HTTPS 订阅可以正常下载。使用推荐配置的「稳定优先」以及单选 Naive HTTPS、Naive QUIC 时，原配置均没有取得有效响应（2–3、7–8、20–21）。在第二个受控 HTTPS 来源做了对照，原样文件仍有相同现象。只在两条 Naive 节点显式提供同一个实验根证书，核对其余字段不变后，自动选择和两条手选路径都能代理 TCP 和 UDP（9–11、13）。没有关闭证书验证，也没有把测试证书写进正式订阅。

这与该版本所用 [Naive 客户端的根证书选择](https://github.com/MetaCubeX/naiveproxy-go/blob/b6ff08cb6b1f/client.go#L50-L53)和 [Mihomo 的节点 CA 选项](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/outbound/naive.go#L70-L100)有关。私有根证书的结果不能外推到公网受信任的证书链。

## 实验边界与复核

2026-12-30 使用 [Android-x86 9.0-r2](https://www.android-x86.org/releases/releasenote-9-0-r2.html)，API 28，Linux 4.19.110，3 个虚拟 CPU、4 GiB 内存。分别安装 1.7.1 和 [OneClash 1.7.0 正式 APK](https://github.com/GuyueHermit/OneClash/releases/tag/v1.7.0)，实际运行应用自带的 x86_64 内核与系统 VPN 服务。另一台 Debian 12 虚拟机运行 v2.7.1 安装器。只在这对虚拟机的隔离链路传输。未测 ARM 手机、省电休眠、真实蜂窝切换、iOS 或公网拥塞。

| 输入 | SHA-256 |
| --- | --- |
| Android-x86 64 位 ISO | `f7eb8fc56f29ad5432335dc054183acf086c539f3990f0b6e9ff58bd6df4604e` |
| 1.7.1 x86_64 APK | `6492c1fb7f47799beceb1c382fcbd520eb0f383d17c7a465edc0104f9f7a6e1f` |
| 1.7.0 x86_64 APK | `686b5173026d4362145df92bc81184fcceaf6400a926b7af1280eb1f876c7988` |
| 两版 APK 内的 libmihomo.so | `5e98b763b385268655ac85a922fe1409f64d0795c11a758f674f186d6e118b35` |
| OneVPN.sh（OneClash 1.7.1 复测用） | `a3b47b8f0ad2757705114ceb4ab04a3373568c97133ab53ae2d53726b4d5761d` |
| OneVPN.sh（早期候选 ce57fd7） | `7e5937025b6650b40a1dbe9b52bcef8cdeb6be99965c5c627dc8c53b6145f840` |

[测试源文件](../../tests/interop/android/)给出独立应用、实验接收端和配对脚本。没有发布测试身份、签名密钥或带密钥的配置。复现要点如下。

1. 只在隔离的临时 QEMU 网络内使用。Debian 主机名为 `onevpn-lab`，接口 `enp0s2` 的 MAC 为 `52:54:00:90:00:04`，静态地址 `172.23.71.1/24`，通过 DHCP 只分配 `172.23.71.15`。实验机的 dummy 接口持有 `192.0.2.18` 和 `198.51.100.55`。不能启用源地址转换，否则直连和代理无法区分。
2. 将 `onevpn.test` 指向 `192.0.2.18`，只在一次性 Android 系统镜像中加入实验根证书。启动 `python3 receiver.py --disposable-qemu`，保存标准输出。DNS 仅应答实验域名，TCP、UDP 接收端共用 `198.51.100.55:18088`。先从无 VPN 的 Android 单独做一次 TCP 直连对照。
3. 用 JDK 21、Android SDK 36 和 Build Tools 编译 `Run.java` 和 `AndroidManifest.xml`（Java 8 目标，D8 最低 API 28），用一次性测试密钥签名。独立测试应用与 OneClash 使用不同 UID。只向该虚拟机安装。每组生成一个 20 位随机十六进制标记，使用 `am start -W -n test.onevpn.probe/.Run --es label "$marker"`。应用发起一个 HTTP GET 和一个 UDP 数据报，连接与读取各限 7 秒。读取 `run-as test.onevpn.probe cat files/result`，核对标记后按 `[场景名, 标记, TCP结果, UDP结果]` 写为一行 JSON。
4. 用 `python3 receipts.py --preflight probes.jsonl receiver.log` 交叉核对。每个成功的应用结果必须对应唯一的同协议、同来源、同标记记录。缺少、多出、重复或来源异常都会失败。53 组中应用得到 40 个 TCP 和 28 个 UDP 有效响应，全部能在接收端逐一找到。首个独立 TCP 对照不计入这 53 组。1.7.1 用第 1 组作直连对照，复核时省略 `--preflight`。

CSV 中 `proxy`、`direct` 指实际观察到的来源，`none` 表示无对应收包记录。`unexpected` 表示没有收到有效的 HTTP 状态和回显，`SocketTimeoutException` 表示应用等待超时。保留失败和对照组，以免把网络中断、证书错误和预期拦截混在一起。
