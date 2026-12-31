# 客户端 IPv6 与代理出口

[升级指南](release.md) · [Android 设备实测](android.md) · [联调记录](interop.md) · [验收范围](acceptance.md)

**升级本身不会改变出口或客户端 IPv6 策略。** 先运行 `sudo onevpn subscription`。如果代理出口已经是 `ipv4`，客户端已经是 `auto`，可以直接在客户端检查已加载的配置。VPS 无需具备 IPv6 地址，客户端仍可就近直连允许直连的 IPv6 目标。需要代理的目标若只有 AAAA，IPv4 出口无法送达。

## 读懂订阅

| 客户端策略 | 顶层 `ipv6` 与 `dns.ipv6` | `dns.fake-ip-range6` | `dns.default-nameserver` |
| --- | --- | --- | --- |
| `legacy` | 跟随出口，IPv4 出口为 `false`，其余为 `true` | 不指定 | 两个指定的 DoH 地址 |
| `auto` | `true` | 由客户端决定 | `system` |
| `dual` | `true` | `fdfe:dcba:9876::1/64` | `system` |
| `ipv4` | `false` | 不指定 | `system` |

新装默认使用双栈出口和 `auto`。旧安装缺少客户端策略字段时继续按 `legacy` 生成。客户端仍能按网卡、路由和本地设置调整这些值。检查时分别核对[DNS 应答与虚拟池](https://wiki.metacubex.one/config/dns/)、[TUN 地址与路由](https://wiki.metacubex.one/config/inbound/tun/)，以及请求实际从哪里发出。仅看配置文件无法判断是否接管成功。

## 只调整客户端策略

下面的例子适用于原来以 `legacy` 跟随 IPv4 出口的主机。先预览，确定所有订阅都应改变后再应用。

~~~bash
sudo onevpn subscription --client-ipv6 auto --plan
sudo onevpn subscription --client-ipv6 auto
~~~

以下是[隔离升级测试](../../tests/ipv6_vm.py)录得的预览片段，省去了站点与身份信息。

~~~text
客户端 IPv6 策略  legacy → auto
  原策略跟随 IPv4 出口，两处 IPv6 均关闭。
  ipv6  false → true
  dns.ipv6  false → true
  dns.default-nameserver  [https://223.5.5.5/dns-query, https://223.6.6.6/dns-query] → [system]
DNS 引导切换为系统解析器。节点域名仍独立解析，请在客户端检查系统 DNS 和 TUN 路由。
仅回退客户端 IPv6 策略，先预览再执行并刷新订阅。
  sudo onevpn subscription --client-ipv6 legacy --plan
  sudo onevpn subscription --client-ipv6 legacy
代理出口、节点凭据、订阅链接及原生 WireGuard 和 OpenVPN 配置保持不变。
应用后请在使用主账号或独立设备链接的所有设备上刷新订阅。
需要加载新配置时只重启订阅服务，保留代理核心、密钥、端口和系统参数。
~~~

需要明确下发虚拟池时，将命令里的 `auto` 改为 `dual`。回退时按预览中记录的原策略操作，示例中的 `legacy` 只适用于原来跟随出口的主机。切换前后都不需要修改服务器出口。主账号和独立设备共用此策略，所有远程订阅都要刷新并应用，离线保存的副本不会随之变化。

在 OneClash 中检查原远程订阅的更新时间，在线时选择「立即应用」并确认，或断开再连接。保持同一节点，核对活动配置、严格路由、TUN 地址、DNS 的 A 与 AAAA 应答，最后从独立终点确认走向。仅排查一台电脑时，可先复制一份到客户端本地做对照，避免调整其他设备。

## 验证记录

### 服务端

Debian 12、Ubuntu 22.04 和 24.04 各用完整模式测试三个出口。每个出口依次运行五次策略迁移，每次都执行预览、变更和重复命令。共 45 次变更，主账号与设备的完整 YAML 均与预期一致，已撤销的链接持续返回 404。只改客户端策略时代理核心进程不变，WireGuard、OpenVPN、跳跃配置、代理配置与凭据不变。模拟空间不足以及切换后健康检查失败，均恢复到原状态。[逐项结果](gates.csv)

### DNS 和真实连接

[逐次记录](ipv6.csv)包含两个安装器。`final` 是 2835b45 的完整复测。`base` 和 `tag` 分别保留 33240af 的早期测量与 OneClash 1.8.2 正式版复核，包含中途失败及重测。域名、地址和解析服务都在隔离网络内。

| 最终批次 | 用例 | AAAA 有返回 | 按应答地址连接成功 | 代理目标出现在本地解析器 |
| --- | ---: | ---: | ---: | ---: |
| 原始配置 | 144 | 30 | 24 | 0 |
| OneClash 1.8.1 | 216 | 84 | 84 | 0 |
| OneClash 1.8.2 | 216 | 84 | 84 | 0 |

[地址族试验](../../tests/address_engine.py)组合了三种出口、三种客户端链路、两种内核及混合端口和 TUN。原始配置测四种策略。Windows 和 Android 分别通过[固定版本的渲染器](../../tests/interop/run.py)生成三种显式策略的有效参数，取出匿名的开关、虚拟池和引导设置，再交给 Linux 客机中的 Mihomo 和 Concord。试验使用固定的 Shadowsocks 测试节点与可控解析器，按域名访问 A、AAAA、双地址目标，并按返回的 AAAA 单独连接。TUN 试验为目标合成地址加单条路由。各协议传输另见[客户端实测](interop.md)。

- 原始 `dual` 在只提供 IPv4 的链路上，Concord 有 6 次返回虚拟 AAAA，但请求到不了 IPv6 目标。表格将有应答和能建立连接分别计数。客户端渲染后是否返回 AAAA 会随链路变化，不能从订阅中的一个开关推断。
- 早期并行试验中，Mihomo 在混合端口和 TUN 各有两次访问 `a.cn` 未拿到预期的本地 IPv4 正文，均发生在对应配置的第一条请求。正式版 TUN 复核中每个平台在此之前均已有 8 例通过。保留全部 4 条失败记录。两组额外冷启动分别复测 200 和 240 次，未复现。最终 576 例按顺序执行，全数符合预期。现有证据不足以确定之前的原因。
- 这些测量没有覆盖用户 Windows 真机、真实运营商链路或系统休眠后的恢复，未验证 Windows 上约 11 秒的等待是否改善。

### 解析请求去了哪里

[解析观察记录](resolver.csv)和[测试程序](../../tests/bootstrap_vm.py)使用独立网络与挂载空间。DNS 端点、HTTPS 上游、解析目标和假出口都在实验网内。将上游换成本地可观测端点，并让指定测试域名绕开 Fake-IP 直接返回，以便记录真实查询。TUN 场景启用自动路由、严格路由和 DNS 劫持。两种内核各测 8 个原始策略与模式组合，另各测 9 个 Windows 地址族覆盖组合。

最终批次 34 例中共记录 665 次解析和 60 次目标请求。系统解析器只看见命名 DoH 上游的引导名与 `printer.lan`。节点域名和国内测试名仅由独立的直连 DoH 端点解析。代理目标只出现在代理侧解析器或 VPS 对应的测试服务中。IPv4 出口没有向服务端解析器查询 AAAA。解析失败和目标仅有 IPv6 时，测试连接未改走直连。两轮实际查询次数不同，按观测次数分别保留。

切换 `legacy` 会改变引导解析路径。此次没有观察到 TUN 解析循环或代理域名交给系统解析器。系统 DNS、本地软件、自定义上游和客户端对策略的覆盖都会影响结果，不能把这次测试推广为所有环境都不会泄漏 DNS。
