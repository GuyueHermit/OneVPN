# OneVPN 测试说明

## 已验证的范围

| 层次 | 环境 | 结果 |
| --- | --- | --- |
| 配置生成与续期 | Python 3.14、PyYAML 6、OpenSSL | 87 项测试通过，覆盖网卡与源地址检测、BBR 检测、安装模式与菜单、UFW 放行参数、停用端口核验、分流配置、规则源、旧版升级保留地址和凭据、端口冲突、凭据隔离、节点裁剪、安装包校验、定时重试及续期等 |
| 分流与规则更新 | Mihomo 1.19.35、FlClash 0.9.7 内核、sing-box 1.14.10、MetaCubeX 中国规则集与本地 DoH 服务 | 验证节点域名解析、国内外 DNS 出口、局域网、GeoSite、IPv4 和 IPv6、未知域名解析到大陆地址、规则初次下载失败后恢复、更新失败沿用缓存、服务端主 DNS 返回 503 后切换到备用 DNS |
| 公网规则和 DNS | 本机临时 Shadowsocks 2022 节点、真实 HTTPS 端点 | 另行用全新缓存验证两个规则文件通过 OneVPN 下载。百度和 Google 的域名均返回 DNS 结果，日志显示国内 DNS 直连，1.1.1.1 和 8.8.8.8 通过代理连接 |
| 自动优选 | Mihomo 1.19.35、FlClash 0.9.7 内核、两个本地 HTTP 测试节点 | 首先选择低延迟节点 B，B 下线后切到 A，B 恢复后重新切回。每一步都发起新连接并核对实际响应来自哪个节点 |
| 配置加载 | sing-box 1.14.10、Caddy 2.11.9、Mihomo 1.19.35 | 服务端检查通过，完整和兼容订阅均通过 Mihomo 配置测试 |
| 端到端回环 | Windows x86_64，临时证书及随机端口 | 在 localhost 和 127.0.0.1 两种模式下，精简模式的 4 个节点均通过 HTTPS 和 UDP 回显测试。完整模式的 12 个节点都成功转发 HTTPS，11 个支持 UDP 的节点均通过 UDP 回显测试 |
| 订阅服务 | Caddy + 本地 TLS 客户端 | 六个订阅及配置路径与源文件一致，按 User-Agent 和 Accept 选择内容，检查 iOS 导入页和重置令牌，响应禁止缓存，错误令牌和未公开文件返回 404 |
| 证书流程 | lego 5.10.3、Pebble 2.10.3 测试 CA | IP 和域名通过 HTTP-01、TLS-ALPN-01 完成免邮箱首次签发、复用、强制续期。首次下载故意延迟 12 秒，10 秒时显示进度。8 个订单分别模拟一次备用证书链 404，均在原订单内恢复 |
| 单文件安装 | 隔离的 Debian 12 x86_64 虚拟机、systemd、官方 Linux 压缩包、自备测试证书 | 完整部署、自检、启用自启动、重复安装保留链接和密钥、证书不变时免重启、错误证书回滚、两种轮换、切换为两个节点并更换端口、卸载保留私有数据均通过 |

当前精简模式包含 Hysteria 2、VLESS REALITY Vision、Snell v6 和 Shadowsocks 2022。单元测试验证了新装和升级时菜单回车均选精简，升级时输入 `4` 或无交互升级保留原协议。旧版精简切换后，默认端口只移除 TCP 9443、新增 TCP 13443，订阅令牌和已有凭据保持不变。

在 Windows x86_64 上使用 sing-box 1.14.10、Caddy 2.11.9 和 Mihomo 1.19.35 验证新版精简模式。以 localhost 和 127.0.0.1 分别测试，主订阅与小火箭完整配置的 4 个节点、旧版分享链接的 3 个节点均通过 HTTPS 和 UDP 回环测试。兼容订阅通过配置检查。小火箭配置使用 Mihomo 验证，未在 iOS 真机测试。

### v2.0.1 的网卡与路由检测

覆盖双栈菜单、IPv4 或 IPv6 单栈问答、系统禁用 IPv6、地址存在但缺少路由、网卡关闭、源地址不匹配、待验证地址、NAT 私网地址和缺少 `ip` 工具的情况。仅检测本机选路，无法判定上游连通性或第三方地理定位。

### v2.0.0 的启动验证和出口策略

- 在隔离的 Debian 12 AMD64、QEMU、BIOS、GRUB、virtio 测试机上，使用预下载的 XanMod 仓库文件、签名和软件包验证 GPG 签名、索引、包摘要、模块及 initramfs。只用本地缓存替代测试机的下载传输，使用真实内核和系统引导程序。原内核为 6.1.0-59-cloud-amd64，目标为 6.18.69-x64v2-xanmod2。
- 通过 SSH 确认启动后再次正常重启，核对 BBRv3、新 TCP 套接字、4 个节点、订阅和续期定时器。手动回退后验证原内核及 BBRv1。再试启动一次，测试机把等待时间从 600 秒缩短到 90 秒，无人登录后自动重启并恢复原内核。单元测试按正式的 600 秒边界执行。
- 在独立测试机的回环接口上分别配置 IPv4 和 IPv6 文档地址。保留服务端实际的 DNS、路由和出站配置，使用仅监听回环的临时 HTTP 代理入口请求本机回显服务。逐一核对双栈、仅 IPv4 和仅 IPv6 对 IPv4、IPv6 和映射 IPv4 地址的允许与拒绝结果。三种设置下 12 个协议的服务端配置均用 sing-box 检查。
- 这些结果只覆盖上述环境。未对所有发行版和云厂商实机启动。早期启动故障仍可能需要控制台。上方既有客户端互通记录来自历史版本。

### v1.6.0 的 TCP 拥塞控制

BBR 自动化测试使用临时文件模拟内核参数和持久配置，模拟加载模块，不修改测试机网络。覆盖默认启用、跳过调整、安装自检失败、内核不支持、权限不足、重复执行、手工配置保护和卸载还原。预览安装计划不会尝试加载模块。

在可恢复的 Linux 测试机上，可先记录 `sysctl -n net.ipv4.tcp_congestion_control` 的输出。若初始值为 `cubic` 且内核支持 BBR，安装并通过自检后应显示 `bbr`。新建 TCP 下载连接，用 `ss -tin` 核对实际算法。卸载后应恢复先前的 CUBIC。已自行启用 BBR 的机器应保留原配置。

### 历史版本验证

v1.5.0 在两台有隔离网卡的 Debian 12 x86_64 虚拟机上使用自备测试证书，分别验证全新安装和从 v1.4.0 升级。通过伪终端操作模式菜单，核对服务进程持有的 TCP 和 UDP 监听、配置文件、订阅、原生配置和凭据。只计 OneVPN 常驻监听，包含 HTTPS 订阅。未接入虚拟网卡的预试中，完整模式未通过启动自检，切换失败时回滚到了原精简配置。

| 操作 | 实测结果 |
| --- | --- |
| 新装精简 → 完整 → 精简 | 6 → 14 → 6 个监听，保留原订阅令牌和已有协议凭据 |
| v1.4.0 完整安装 → 升级时按回车 → 指定精简 | 回车时状态文件保持不变，指定精简后释放 8 个监听 |
| 自定义选择 `1,2` | 只监听 TCP 443、8443 和 UDP 443 |
| Shadowsocks 单独使用 9443 → 再启用精简 | Shadowsocks 保留 TCP 和 UDP 9443，Trojan 自动改用空闲端口，续期检查无需重启 |

单元测试遍历 12 个协议的全部 4,095 种非空组合，核对监听清单、服务端、Clash、小火箭和原生配置。使用模拟命令验证 UFW 放行参数，未修改真实防火墙。

v1.4.0 在 Windows 上使用 Mihomo 1.19.35 和 FlClash 0.9.7 的 Concord 内核验证 Steam 分流，并用 Mihomo 验证小火箭 YAML。通过本地 DoH 模拟 10 个下载域名和 11 个服务域名，检查 DNS 查询和实际转发的出口。模拟登录、商店、社区域名解析到中国大陆公网 IP，核对它们仍走代理。同时检查了同一 CDN 上的无关域名、名称相似的第三方域名、规则源离线、下载优先于进程匹配、局域网直连和自动优选切换。进程测试用 curl 代替 Steam，未登录真实 Steam 账号，未测公网下载速度和 iOS 真机。

v1.3.0 在真实 Caddy 上模拟 iPhone 和 iPad 浏览器、小火箭以及 Clash 客户端的 HTTPS 请求，验证导入按钮指向带正确主机、端口和令牌的配置地址，并检查缓存、来源保护和无效令牌。使用 Mihomo 单独解析小火箭完整 YAML，在域名和 IP 两种模式分别验证 11 个节点的 HTTPS 以及 10 个节点的 UDP 回显，另测 GeoSite YAML、GeoIP、国内外 DNS 分流和优选切换。测试未在 iPhone 上执行，不能检验 iOS 唤起、配置转换或后台更新行为。

v1.2.0 在隔离的 Debian 12 虚拟机用自备测试证书完成安装、重复安装、自检及续期检查。预占 TCP 80 时验证计划改用 TLS-ALPN-01，同时占用 443 时自动签发按预期停止。预占 TCP 443、8443、20000 和 UDP 443、8388、51820 后，确认换端口、原进程保留、订阅端口同步、按客户端返回内容以及重装保留原配置。模拟 CA 测试使用本机专用端口，未向公网签发机构申请证书。

完整和兼容订阅通过 FlClash 0.9.7 自带的 Concord 桌面、Android 配置检查。Mihomo 和 Concord 在 Windows 上都通过了两种地址模式的 12 节点 HTTPS 和 11 节点 UDP 回环验证。将 Shadowrocket 订阅的 8 个 URI 交给 Mihomo 独立解析，各节点通过同样的 HTTPS 和 UDP 互通测试。未在 iOS、Android 真机运行，未验证 Shadowrocket 应用本身或其分流配置的实际行为。

v1.0.1 的改动通过单元测试及本地模拟 CA 验证。v1.0.0 入口在 Debian 12 验证。虚拟机通过本地镜像提供与发布版相同的脚本和压缩包，在伪终端通过 curl 管道启动，验证交互输入、12 个节点、默认自动优选组、启动续期服务、失败重试参数及订阅链接不变。OpenVPN 到期更新通过单元测试和临时 OpenSSL 证书验证，未等待真实证书过期。测试没有使用真实公网服务器、公开证书账户或生产凭据。未实测 ARM64、Ubuntu、云安全组、运营商网络、UFW 改动、原生 WireGuard 与 OpenVPN 客户端。原生配置和 Mihomo 节点共用对应身份。测试没有评估公网速度、封锁情况或长时间运行表现。

## 复现

在项目根目录运行。普通单元测试只需要 Python 3.9+ 和 PyYAML。

```bash
python3 -m unittest discover -s tests -v
python3 build.py OneVPN.sh
bash -n OneVPN.sh
bash OneVPN.sh --plan
bash OneVPN.sh --plan --mode full
bash OneVPN.sh --plan --only hy2,reality
bash OneVPN.sh --plan --no-bbr
```

检查真实内核互通时，需让 `sing-box`、`caddy`、`mihomo`、`openssl` 位于 PATH 中，也可以通过环境变量 `SB`、`CADDY`、`MIHOMO`、`OPENSSL` 提供可执行文件的绝对路径。建议在隔离的测试环境中运行。

```bash
python3 tests/smoke.py --uris --lite
python3 tests/smoke.py --uris --lite --ip
python3 tests/smoke.py --uris
python3 tests/smoke.py --uris --ip
python3 tests/selection.py
python3 tests/routing.py
```

小火箭完整配置的跨内核验证使用 Mihomo，执行以下命令。可设置 `SR_GEO` 指向预先准备好的规则目录，目录里放置 [country.mmdb](https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb) 和 [geo-geosite-cn.yaml](https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.yaml)。未提供时可能需要联网下载。

```bash
python3 tests/smoke.py --shadowrocket --lite
python3 tests/smoke.py --shadowrocket --lite --ip
python3 tests/smoke.py --shadowrocket
python3 tests/smoke.py --shadowrocket --ip
python3 tests/selection.py --shadowrocket
python3 tests/routing.py --shadowrocket
```

测试 FlClash 内核时，将环境变量 `CONCORD` 设为支持 `-t` 和 `run` 的 FlClashCore 可执行文件绝对路径，再执行以下命令。

```bash
python3 tests/smoke.py --concord --lite
python3 tests/smoke.py --concord --lite --ip
python3 tests/smoke.py --concord
python3 tests/smoke.py --concord --ip
python3 tests/routing.py --concord
python3 tests/selection.py --concord
```

自动优选测试在本地使用 1 秒探测间隔代替正式配置的 60 秒，检查常规流量和 Steam 商店新连接的实际路径。

桌面内核可选 `python3 tests/routing.py --process` 或 `python3 tests/routing.py --concord --process`。测试将临时配置里的 `steam.exe` 替换为系统 curl 的进程名，比较 Python 和 curl 访问同一目标的出口。需要内核支持本机进程识别。

分流测试先下载 GeoSite 和 GeoIP 的中国规则快照。离线测试时，可设置 `MRS_DIR` 指向包含 `geosite.mrs` 和 `geoip.mrs` 的目录。后续仅使用回环端口、临时证书和本地测试节点。测试保留 DNS 的出口选择，使用本地 DoH 服务器记录查询。GeoIP 命中后交给本地测试节点，以免向真实目标 IP 发起连接。规则更新间隔从正式配置的 86400 秒缩短到 2 秒，模拟首次下载和已有缓存时的 HTTP 503。单元测试另外验证正式配置的 24 小时间隔。

互通测试在临时目录生成专用凭据，先检查未修改的生产配置，再启动临时服务。Mihomo 使用测试证书或指纹来验证本地服务。测试路由仅将指定 TEST-NET 目的地址与端口映射到本地 HTTPS 和 UDP 回显服务。客户端的每个本地监听端口分别绑定一个节点，未匹配的连接拒绝转发。WireGuard 端点可能在所有接口短暂监听随机 UDP 端口。测试不会更改系统代理或系统证书库。

可选 ACME 集成测试需要 [Pebble](https://github.com/letsencrypt/pebble/releases/tag/v2.10.3) 和 lego。将可执行文件加入 PATH，或设置 `PEBBLE`、`LEGO` 的绝对路径。测试脚本使用本机临时 CA，不向公网申请真实证书。

```bash
python3 tests/acme.py
```

## 服务器验收

1. 在目标机器上运行 `sudo onevpn check`，确认命令返回成功。该命令用本机回环地址校验证书和订阅，无法确认公网端口是否放行。
2. 从另一台设备通过 `sudo onevpn url` 显示的完整 URL 导入。精简模式的主订阅和小火箭完整配置应显示 4 个节点，包含 Snell v6。兼容订阅和旧版小火箭纯节点订阅应显示 3 个节点。可选择 Snell v6 打开一个常用 HTTPS 页面，再换 Hysteria 2 重试。自定义模式请选已启用的协议。
3. 若 TCP 可用而 QUIC 不通，先检查 Hysteria 2 和 TUIC 实际 UDP 端口的云安全组、主机防火墙、NAT 转发和客户端所在网络。
4. 检查 `sudo onevpn status` 和 `sudo systemctl list-timers onevpn-renew.timer`。使用公网 IP 短期证书时，建议同时配置证书到期告警。
5. 客户端刷新完整或兼容订阅，选择「规则」和「自动优选」，确认 `onevpn-geosite-cn`、`onevpn-geoip-cn` 两个规则集均有内容。在连接记录中检查百度走 DIRECT，Google 走 OneVPN。
6. 在 iPhone 的 Safari 打开同一个主链接并点击导入，确认应用使用新配置，检查节点、OneVPN 测速组和国内外连接记录。不要把个人订阅链接粘贴到公开的在线测试工具。
7. 重新打开 Steam，浏览商店和社区并开始一次游戏下载。检查客户端连接记录，商店和社区应走 OneVPN，下载服务器应走 DIRECT。
8. 切换安装模式后，使用 `sudo onevpn ports` 查看新清单，并用 `sudo ss -lntup` 检查监听进程。确认停用端口不再由 OneVPN 占用。核对云安全组和 UFW 的放行规则。
