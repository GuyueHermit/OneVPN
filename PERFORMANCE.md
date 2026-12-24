# OneVPN 网络性能与恢复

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

## 怎样选择客户端窗口

Linux TCP BBR 影响内核 TCP 发送。HY2 和 TUIC 使用用户空间 QUIC。系统 Socket 上限限制本地收发队列，QUIC 流控窗口限制对端获准发送的数据量。三者可以分别影响体验。

默认使用 `clash.yaml`。HY2 采用 8 / 20 MiB 的流和连接窗口。高速、长 RTT 线路需要单流下载时，在 `sudo onevpn url` 中找到 `mihomo-bdp.yaml`。该订阅保留初始值，只把客户端最大值提高到 32 / 80 MiB。固定相同节点比较下载与负载时延，随时可以切回原订阅。

在 v2.1.1 候选版的独立下载实验中，500 Mbps / 150 ms 的平均吞吐从 298.8 提至 453.9 Mbps，1 Gbps / 200 ms 从 244.4 提至 600.6 Mbps。对应的隧道内请求 P95 从 197 升至 231 ms、从 205 升至 380 ms。200 Mbps / 150 ms 的独立下载分别为 181.8 和 181.2 Mbps。以上为封闭链路上的 30 秒稳态均值，不能预测运营商线路。

- [v2.1.1 候选版长测汇总、顺序效应、UDP 与资源成本](docs/performance-v2.1.1.md)
- [v2.1.0 短测、协议配置和上游源码依据](docs/performance-v2.1.0.md)
