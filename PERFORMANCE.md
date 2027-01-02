# OneVPN 网络性能与恢复

## v2.7.1 的观测范围

连接中断时先运行 `sudo onevpn doctor`。它会核对当前服务、配置和实际加载的凭据，并说明哪些项目尚无法确认。没有客户端证据时，本机正常不能证明公网入站或手机端可达。需要复查出口时才显式使用 `sudo onevpn doctor --network`。这一步发起限时的 DNS 和 HTTPS 检查，不包含大文件测速。

| 想判断的问题 | 可以核对的证据 | 需要留意的边界 |
| --- | --- | --- |
| 为什么客户端切到了备用节点 | [AnyTLS 推荐组合](docs/v2.7.1/anytls.md)与[旧组合的对照实验](docs/v2.7.1/selection.md) | 第一次成功、连续三次成功、最终是否回到首选和原连接能否保留是四个不同结果。四个协议的五条线路共用同一台服务器。 |
| 变更是否会中断正在使用的连接 | [服务、换证与故障恢复记录](docs/v2.7.1/endurance.md) | 同一出口重复设置要先核实运行态。轮换节点身份或修复失败部署可能需要重载核心。 |
| 订阅页与安装包占多少空间 | [门户、缓存与浏览器占用](docs/v2.7.1/portal.md) 与 `sudo onevpn cache status` | 安装包缓存默认总额 1 GiB，计入预留及仍有读者的旧文件。门户静态资源、私有凭据和安装包分开计算。 |
| AAAA 域名能否直连 | [客户端 IPv6、DNS 和 OneClash 联调](docs/v2.7.1/ipv6.md) | 客户端解析与 VPS 的代理出口分开设置。VPS 仅用 IPv4 时，客户端仍可在本地通过 IPv6 直连。 |

稳定优先按顺序使用 Naive HTTPS、Naive QUIC、REALITY、AnyTLS、XHTTP 和 HY2，默认每 30 秒检测。自动优选默认每 60 秒检测，切换容差 15 毫秒。两组的检测超时都是 4 秒，启用惰性检测。更短的间隔通常会增加探测次数。公网丢包、客户端休眠和目标站可用性都会改变观察结果。

[新组合的 120 次实验](docs/v2.7.1/anytls.md)里，解除故障后的 15,055 个新请求都成功了。Mihomo 在 4 次稳定优先实验中回到首选后又离开。另有一次 Concord 在当前线路 50% 丢包时，68 秒内有 71 个请求失败，13 个成功请求仍走原线路。解除丢包后才观察到其他线路成功。若测速正常但应用一直卡顿，可在 OneVPN 组手选另一条能访问目标的线路。已提交的操作先核对结果，避免重复提交。

`onevpn performance` 将网页 HTTP/3、节点的 QUIC 配置和 Naive 的 TCP、UDP 监听分开显示。查看 UDP 时，对照 `ss -HulnmeO -4`、`ss -HulnmeO -6` 中的套接字编号与核心进程打开的文件。只有能核对归属的记录才标为核心监听。`rb`、`tb` 是缓冲上限，`r`、`t` 是当前占用，`drops` 是套接字累计丢弃。缺权限、工具或字段时会标为未确认。HY2 的跳跃端口由 nftables 转发，不会各自占用一个 UDP 套接字。增加观测端口不会自动调高内核参数。

## 卡顿时先观察

```bash
sudo onevpn performance
sudo onevpn diagnose --duration 10
sudo onevpn performance apply --plan
```

第一条命令查看 TCP、内核、Socket、QUIC 配置和出口网卡。第二条命令在使用应用时被动取两次样，默认间隔 5 秒，可指定 1 到 300 秒。第三条只预览。均不主动测速。看不到系统信息时会标记未确认。建议对同一个节点、同一下载方向分别记录卡顿和正常时段。

- `Udp`、`Udp6` 来自当前网络命名空间，包含其他应用。显示的 `InDatagrams`、`OutDatagrams` 是数据报计数。`RcvbufErrors` 或 `SndbufErrors` 持续增加时，检查同端口的 Socket 内存和丢弃数，并结合 CPU 与内存压力判断。数字没有增加只说明这段采样没有观察到对应错误。
- `InErrors` 与其他子项可能重叠，避免相加。`NoPorts` 增加说明存在发往无监听端口的数据报。重启、计数倒退、IPv6 被禁用或缺字段按未知处理。softnet 丢弃覆盖多种协议。端口可能被复用，`ss` 的端口统计不证明进程归属。以上都不能直接推算公网丢包率。
- 延迟测试只反映少量请求。下载还受路径拥塞、排队、丢包、服务器或客户端资源和拥塞控制影响。诊断没有观察到缓冲区错误时，优先比较固定节点的上下行和负载延迟。

在 Ubuntu 使用 `sudo onevpn performance` 还会读取 systemd 记录的网络启动时间，包括 systemd-networkd、NetworkManager 等待网络就绪的任务和 ifupdown 的 `networking.service`。时间指最近一次运行。失败或达到 30 秒时会给出日志查询命令。检查 Netplan 中的必需网卡、DHCP 与地址族配置，避免远程操作时直接停用网络服务。看不到计时数据时不推断启动耗时。

## 把服务器和设备的测速放在一起看

主动测速会消耗流量。先确认两端时间准确，在服务器上用与当前出口相符的 `ipv4`、`ipv6` 或 `dual`，运行一次直出基准。以下示例从空目录开始，分别在两端运行。

```bash
python3 -B /opt/onevpn/performance.py --baseline ipv4 --repeat 3 > baseline.json
```

把 `baseline.json` 安全传到自己的电脑。用本版[测速脚本](performance.py)和 Python 3.9 或更高版本，在同一轮基准开始后 15 分钟内完成下面的操作。先在客户端选好节点，确认测速站点走该节点、OneVPN 服务器地址走直连。下面用 OneClash Windows 1.7.0 默认的 `7897` 举例。端口冲突或使用其他客户端时，以界面显示的本机 HTTP 或混合代理端口为准。

```bash
python3 -B performance.py --proxy-port 7897 --compare baseline.json --mode manual --protocol hy2 > manual.json
```

按终端提示粘贴自己的 HTTPS 订阅链接。输入会隐藏，链接不会写进报告。使用 `stable` 或 `fast` 时，先在客户端切换到「稳定优先」或「自动优选」再重新运行命令，并更换输出文件名。`--mode` 和 `--protocol` 只做记录，不能改变客户端的选择。无法核对实际协议时省略 `--protocol`。

每轮服务器向目标下载 1 MiB。电脑依次向订阅页下载 2 MiB、经本地代理向同一测速目标下载 1 MiB。示例合计 12 MiB 有效负载，重用基准多比较一种模式再增加 9 MiB。服务器还要转发数据。报告记录每条路径的实际字节、首个正文到达时间、完成时间和缓存响应头。`unknown` 表示没有可靠的缓存信息。要对比三条路径，先检查 `within_window` 和各组失败数，再看成功请求的中位数和 P95。小样本 P95 可能就是最慢的一次。系统 VPN 或透明代理也可能接管原本想直连的请求。

### 同一台隔离客机的对照

[测试脚本](tests/measurement_vm.py)在 Ubuntu 24.04 使用本地可信 HTTPS 源、真实代理和订阅服务。直出和经代理都用 1 MiB，门户用 2 MiB。每格为 10 次成功请求的中位数 / P95，单位毫秒。固定选 Hysteria 2 主端口，两个自动组从 Hysteria 2 和 HTTPS CONNECT 选线。

| 客户端 | 路径或模式 | 直出或经代理首字节 | 直出或经代理完成 | 门户首字节 | 门户完成 |
| --- | --- | --- | --- | --- | --- |
| Mihomo | 服务器直出 | 12.57 / 14.15 | 19.91 / 22.12 | — | — |
| Mihomo | 固定 | 14.73 / 16.63 | 24.88 / 28.15 | 13.37 / 14.58 | 17.38 / 18.93 |
| Mihomo | 稳定优先 | 14.25 / 15.45 | 24.95 / 26.82 | 13.50 / 14.75 | 17.85 / 19.65 |
| Mihomo | 自动优选 | 14.25 / 16.83 | 23.86 / 26.59 | 13.18 / 13.85 | 17.00 / 19.58 |
| Concord | 服务器直出 | 12.00 / 12.93 | 19.39 / 20.54 | — | — |
| Concord | 固定 | 13.58 / 14.22 | 23.44 / 24.67 | 13.37 / 14.01 | 17.45 / 18.67 |
| Concord | 稳定优先 | 13.84 / 14.48 | 23.73 / 27.05 | 13.66 / 15.72 | 17.70 / 21.90 |
| Concord | 自动优选 | 13.70 / 16.84 | 23.03 / 26.53 | 13.13 / 14.86 | 17.44 / 18.40 |

20 次直出、60 次经代理、60 次门户下载均完成，共 200 MiB，失败 0 次。门户和代理样本均核对了 `no-store`。这组数据用来检查测量路径和报告口径，不能推算实际公网带宽、游戏延迟或手机体验。

## 可选的系统上限

已有高值保持不变。默认安装等同于 `--no-udp-tuning`。确认存在需求后，可在安装时加 `--udp-tuning` 或单独执行下列命令。

```bash
sudo onevpn performance apply --plan
sudo onevpn performance apply
sudo onevpn performance restore --plan
sudo onevpn performance restore
```

仅启用 Hysteria 2 或 TUIC 时考虑提高 `net.core.rmem_max` 和 `net.core.wmem_max` 中偏低的一项或两项。目标为每项 8 MiB（8,388,608 字节）。系统或内存 cgroup 可确认的上限低于 1 GiB、容器、只读、工具或权限不足时保守跳过。1 GiB 是本版保护阈值，没有实测最小内存的含义。显式指定相关参数的系统配置也会保留。不会调整默认缓冲、udp_mem、TCP 缓冲、netdev_max_backlog、全局队列规则或网卡开关。

- 更高的上限允许整机所有应用申请较大缓冲。实际占用随流量、套接字数量和应用请求变化。新上限不会自动调整全部现有套接字。需要重新创建节点监听时，在可以中断连接的时段运行 `sudo onevpn restart`。安装时选择调整会在重启节点前生效。
- 使用独立文件 `/etc/sysctl.d/90-onevpn-udp.conf`，原值保存在私有的 `/var/lib/onevpn/udp.json`。只写目标运行时参数，逐项读回，不重新加载系统全部 sysctl。重复应用保留原记录。失败会撤销已写入的值，安装事务失败还会回滚本次新增的调整。恢复和卸载只处理仍能确认归属、实时值未被改写的项目。文件内容被改动时保留并提示。外部程序恰好改成完全相同的数值时无法识别来源。普通恢复不涉及内核或 BBR。
- [Hysteria 性能指南](https://v2.hysteria.network/docs/advanced/Performance/) 的 16 MiB 可作为参考。对照 [quic-go 说明](https://quic-go.net/docs/quic/optimizations/)、[本版依赖参数](https://github.com/SagerNet/quic-go/blob/v0.61.0-sing-box-mod.16/internal/protocol/params.go)和[接收缓冲申请逻辑](https://github.com/SagerNet/quic-go/blob/v0.61.0-sing-box-mod.16/sys_conn_buffers.go)，该实现期望分别申请 8 MiB。Linux 对 SO_RCVBUF / SO_SNDBUF 使用双倍记账，详见 [socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html) 和[内核网络参数](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/net.html)。本次从 212,992 提到 8,388,608 后，真实 Hysteria 2 套接字的 rb、tb 均从 425,984 变成 16,777,216。继续提高系统上限无法使这个申请自动变大。

## 中断恢复

独立调整和恢复都使用安装锁。写入持久化配置前先原子保存原值，逐项记录即将写入的参数，读回核验后提交。安装期间的调整还与软件部署记录关联，软件回滚时一起撤销。

- `sudo onevpn status`、`performance`、`diagnose` 及 `--plan` 只读。看到未完成提示时，可先运行 `sudo onevpn performance restore --plan`。
- `sudo onevpn performance restore` 可重复执行。确认归属后只恢复仍为目标值的受管参数，保留其他实时值。即使上次在恢复中断电，也可再次运行。开机时系统可能已从配置文件加载全部参数，恢复会核对启动标识。
- 直接执行 `apply` 或再次安装，会先恢复可确认的未完成调整。当前命令跳过刚发现的外部改值。`--no-udp-tuning` 不会发起新的调优。独立调整没有常驻服务，重启后请检查状态。卸载也会尝试恢复。
- 管理文件和记录必须匹配。v2.1.0 的原值记录与原文件都完整时可以直接恢复。旧版缺失配置文件、文件被替换、记录损坏或存在软链接时，保留现场。先备份并核对 `/etc/sysctl.d/90-onevpn-udp.conf`、`/var/lib/onevpn/udp.json` 和两个实时值。确认后再处理冲突，切勿为清除提示直接删记录。若提示软件部署尚未提交，先按[联合回滚说明](TESTING.md#恢复中断的更新)处理。

## HY2 接收窗口与历史对照

Linux TCP BBR 影响内核 TCP 发送。HY2 和 TUIC 使用用户空间 QUIC。系统 Socket 上限限制本地收发队列，QUIC 流控窗口限制对端获准发送的数据量。三者可以分别影响体验。

v2.7.0 只提供通用订阅 `clash.yaml`，不改写 HY2 接收窗口。使用旧版大窗口地址的设备请重新导入各自的通用链接。主账号用 `sudo onevpn url`，独立设备用 `sudo onevpn device url 设备名`。

在 v2.1.1 候选版的独立下载实验中，把流和连接的最大窗口从 8 / 20 MiB 提高到 32 / 80 MiB 后，500 Mbps / 150 ms 的平均吞吐从 298.8 提至 453.9 Mbps，1 Gbps / 200 ms 从 244.4 提至 600.6 Mbps。对应的隧道内请求 P95 从 197 升至 231 ms、从 205 升至 380 ms。200 Mbps / 150 ms 的独立下载分别为 181.8 和 181.2 Mbps。以上为封闭链路上的 30 秒稳态均值，不能预测运营商线路。

- [v2.1.1 候选版长测汇总、顺序效应、UDP 与资源成本](docs/performance-v2.1.1.md)
- [v2.1.0 短测、协议配置和上游源码依据](docs/performance-v2.1.0.md)
