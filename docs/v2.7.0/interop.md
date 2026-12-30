# 客户端联调与匿名诊断

本版只改动 OneVPN。联调使用 OneClash [v1.3.6](https://github.com/GuyueHermit/OneClash/tree/ec873f7d20bbde8be757826a515ec4aecd7a498f) 和 [v1.5.0](https://github.com/GuyueHermit/OneClash/tree/786cfc86b8f5c2787080f50f6c57f5e3a9b1e965) 的 Windows 和 Android 配置生成代码。所有输入都是临时身份，服务器和测试目标在本机或可销毁客机内。没有安装系统证书、替换设备 VPN 或修改正在使用的客户端。

## 结果与边界

| 路径 | 实际检查 | 结果 |
| --- | --- | --- |
| 原始订阅 → Mihomo 1.19.36、Concord（FlClash 0.9.7） | 每个内核 3 种服务端出口 × 3 种客户端 IPv6 策略 × 3 种本地网络 | 各 27 组符合预期 |
| HTTPS → OneClash 配置生成 | 每个平台 9 种策略组合 × 主账号或独立设备 × 3 种本地网络 × TUN 或本地代理 | 每个版本的 Windows、Android 各 108 组通过 |
| OneClash 的 TUN 地址族结果 → 两个实际内核 | 只传递 IPv6、AAAA、地址池及引导解析设置，保留测试网络的本地 DNS 和目标 | 每个版本的 2 个平台 × 2 个内核 × 27 组通过 |
| HTTPS → OneClash 完整解析 → 代理组与真实节点 | Windows 的 .NET 生成器、Android 的 Java 生成器各接两个内核。真实 Caddy、sing-box、五条推荐路径，默认周期故障切换与回切 | 每个版本各 4 条路径通过 |
| 匿名结果 → Debian 12 上已部署的 `onevpn doctor --client` | 两个版本、两端、两个内核的实际联调结果，比较文本与 JSON | 8 个文件共 16 次调用，退出码均为 0。客户端 4 项通过，公网入站和云安全组仍为未知 |
| 通用订阅 → 两个实际内核 | IP、域名、Naive 两种传输和 Shadowrocket 请求头 | 每个内核 6 组，依次实连 14、14、12、14、5、5 条线路。每组用户代理取得的 YAML 与该身份的通用订阅逐字节相同 |
| 原生 WireGuard 和 OpenVPN | 在 Ubuntu 24.04.5 中用真实内核模块、OpenVPN 2.6.19 和已部署的两份原生文件测试 IPv4、IPv6 | 每种隧道各测 3 种出口。仅允许的地址族可达 |
| 客户端界面、VPN 驱动和操作系统授权 | 未在桌面 UI 或 Android 真机启动 VPN | 未验证 |
| iOS、iPadOS 订阅页 | 默认推荐 Shadowrocket。三种浏览器核对唤起地址、复制及无脚本入口。Safari 与小火箭请求同一链接分别取得私密网页和通用 YAML | 未在 iOS 应用内实际导入，不能保证所有节点、规则和 DNS 设置在每个版本都可用 |

**只保留一份订阅。** 主账号和每台设备使用各自的 `clash.yaml`。Shadowrocket 收到该身份全部已启用的节点，不额外过滤 Naive、OpenVPN 等协议。设备订阅仍按独立身份能力限制协议。使用旧地址时请按[升级说明](release.md#各设备需要做什么)重新导入。

在命名空间中，独立的回显服务标识本地直连和代理出口。使用生成的 Shadowsocks 客户端与服务端，替换外部 DNS、规则提供方和回显目标。另用完整推荐组合验证五种传输。A、AAAA、双记录、IP 字面量和局域网分别测试。应经代理解析的测试域名没有出现在本地 DNS 请求中。双栈客户端可在 VPS 只允许 IPv4 时直连仅有 AAAA 的本地服务。服务端禁止的目标地址族不会改从本地直连。

通用内核按订阅关闭 IPv6 后，可能无法解析只有 AAAA 的节点。客户端也可能按实际网络调整设置。OneClash 1.3.6 和 1.5.0 在下表条件下的结果相同，Windows 和 Android 也一致。

| 本地网络 | 订阅 auto | 订阅 ipv4 | 订阅 dual |
| --- | --- | --- | --- |
| 仅 IPv4 | 关闭 | 关闭 | 关闭 |
| 仅 IPv6 | 启用 | 启用 | 启用 |
| 双栈 | 启用 | 关闭 | 启用 |

表内开关同时适用于全局 IPv6 和 DNS AAAA。IPv6 打开时，TUN 指定 IPv6 Fake-IP 池，本地代理模式仅在订阅显式选 dual 时指定。只有环回接口时，Mihomo 对是否合成 AAAA 还会检查可用 IPv6 源地址。地址族实测额外使用隔离的虚拟接口。原生配置和通用订阅各自使用的地址族策略见[进阶说明](../advanced.md#客户端-ipv6)。

## 重现完整订阅和原生客户端测试

采用[专用客机](../../TESTING.md#候选发布前)。[测试入口](../../tests/transports_vm.py)检查 QEMU 标识、客机名和测试证书。服务器使用测试域名 `onevpn.test`。以下命令仅用于本地实验，三种出口切换会改动这台测试机上的服务。

- `full` 使用[内核和离线规则](../../TESTING.md#浏览器与实际内核)。在只有回环、没有默认路由的 Linux 空间，sing-box 会暂停 WireGuard 的 UDP 监听。最初 4 组完整配置在该节点超时。仅添加本地地址、虚拟网卡都未恢复，给回环或虚拟网卡添加默认路由后分别通过。脚本只在新建的回环网络空间添加指向回环的默认路由，无外网出口。已安装实例上两种内核也分别实连了主账号和 1 台独立设备的全部可用节点。
- `native` 在无托管 UFW 的完整模式客机运行，预先准备虚拟测试地址 `192.0.2.18`、`2001:db8:ab::1` 和两族测试路由。安装 Ubuntu 的 `wireguard-tools`、`openvpn`，需支持 veth、WireGuard 和 TUN。本次为内核 6.8.0-155-generic、wireguard-tools 1.0.20210914、OpenVPN 2.6.19。双栈出口下两种地址均成功，单栈时被禁用地址的请求无法到达服务，前后对照请求均成功。

```bash
set -euo pipefail
python3 -B tests/verify.py vm --disposable-qemu --case transports -- full
# 从双栈出口测试快照开始
trap 'onevpn egress dual' EXIT
for family in dual ipv4 ipv6
do
    onevpn egress "$family"
    python3 -B tests/verify.py vm --disposable-qemu --case transports -- native
done
```

原生测试逐字核对服务器实际写入的配置和本版生成器输出，把节点名换成实验链路 IP。通过 `wg-quick strip` 和 `wg setconf` 加载 WireGuard，使用 OpenVPN 的 `--route-noexec` 并关闭 DCO。使用独立网络空间，仅为两处回显目标指向相应隧道。启动前和关闭后均检查没有直达路由。没有接管系统 DNS 或验证第三方 GUI 的路由接管行为。

## 重现 Windows 和 Android 配置联调

从 OneVPN 源码目录运行。准备 Python 3.12、PyYAML、OpenSSL、sing-box 1.14.10、Caddy 2.11.9、Mihomo 1.19.36 和 FlClash 0.9.7 的独立核心。用 `SB`、`CADDY`、`MIHOMO`、`CONCORD`、`OPENSSL` 指定可执行文件的绝对路径，使用独立的临时目录。若未安装这些依赖，应记录为受阻。

[联调脚本](../../tests/interop/run.py) 从只读的 OneClash 仓库提取固定提交，只在临时副本添加测试入口。它会检查依赖摘要，测试结束清除私密输入，只在新建的输出目录保留匿名 JSON。Windows 在 x64 上使用 .NET SDK 10.0.405 和锁定的 NuGet 依赖，需准备该版本的 `.cache/mihomo/win-x64.br` 及 `vendor/geodata` 中 4 个压缩资源。可加 `--nuget` 指定本地离线包目录。Android 使用 JDK 21.0.13.1+2、Android 36 SDK、SnakeYAML 2.7、`com.vaadin.external.google:android-json:0.0.20131108.vaadin1`，运行时把实际 JSON 库放在 SDK 桩之前。各文件 SHA-256 固定在同一脚本中。

```powershell
$env:PYTHONUTF8 = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
python tests/interop/run.py win --source ../OneClash --output "$env:TEMP/onevpn-win"
python tests/interop/run.py android --source ../OneClash --output "$env:TEMP/onevpn-android" `
  --jdk "$env:JAVA_HOME/bin" --sdk "$env:ANDROID_HOME/platforms/android-36/android.jar" `
  --json "$env:TEST_LIBS/android-json.jar" --yaml "$env:TEST_LIBS/snakeyaml-2.7.jar"
```

默认使用 `--oneclash-version 1.5.0`，也可以给两条命令分别加 `--oneclash-version 1.3.6` 并指定新的输出目录。每个平台输出 `policies.json`、`mihomo.json`、`concord.json`。不带 `--quick` 才使用正常探测周期。实际引擎测试使用生成的节点与代理组，测试入口、监听端口、信任链、探测目标和本地转发规则按隔离环境替换。仅读取有效的代理响应，不从端口是否开放推断连接成功。

将两个 `policies.json` 分别命名为 `win.json` 和 `android.json`，只复制这两份匿名策略到已经准备好的 Linux QEMU 客机。使用[客机环境](../../TESTING.md#v270-验证入口)。每次在新的网络命名空间中运行。以下命令仅供该客机使用。

```bash
set -euo pipefail
export PYTHONPATH="$PWD" PYTHONDONTWRITEBYTECODE=1
for client in raw win android
do
    options=()
    if [ "$client" != raw ]; then options=(--policies "/root/$client.json"); fi
    for engine in mihomo concord
    do
        flags=()
        if [ "$engine" = concord ]; then flags=(--concord); fi
        unshare --net -- bash -ec 'ip link set lo up; exec "$@"' bash \
            python3 tests/address_engine.py --disposable-qemu "${flags[@]}" "${options[@]}"
    done
done
```

### 将联调结果送入诊断命令

只有在上述联调全部完成后，再将各自输出目录里的 `mihomo.json` 和 `concord.json` 复制到已安装本版的专用客机，分目录保留版本和平台。对每个目录分别运行下面的命令。不需要传递配置、证书或原始订阅。

```bash
set -euo pipefail
for result in mihomo.json concord.json
do
    sudo onevpn doctor --client "$result"
    sudo onevpn doctor --client "$result" --json
done
```

本次在健康客机上还使用 [doctor_vm.py](../../tests/doctor_vm.py) 中的 `run` 检查两个输出的状态、退出码、摘要和敏感字段，前后对照部署快照。结果文件使用 `lab` 范围，诊断只显示本次的隔离联调证据。在其他环境中，返回码还取决于服务器自身检查结果。

## 客户端结果格式

在设备侧完成一次明确的测试后，才可由用户自行传递结果。下面是隔离联调的示例。不要把示例当作实际公网证据。

```json
{
  "schema": 1,
  "client": "oneclash-windows",
  "scope": "lab",
  "transport": "pass",
  "subscription": "pass",
  "request": "pass",
  "selection": "pass"
}
```

- `client` 只接受 `oneclash-windows`、`oneclash-android`、`other`。范围用 `lab` 或 `public`。
- 后四项分别表示设备连接服务器、导入订阅、实际代理请求、自动选线。各项只能为 `pass`、`warn`、`fail`、`unknown` 或 `na`。没有试过的项目填 `unknown`。
- 使用 UTF-8 普通文件，最多 4096 字节。缺字段、多字段、重复字段、错误类型和符号链接都会被拒绝。请勿加入链接、IP、设备名、账号、令牌、私钥或日志。
- 在服务器执行 `sudo onevpn doctor --client /path/to/result.json --json`。只有 `public` 中明确的连接成功或失败会影响公网入站一项，云安全组仍显示无法确认。该文件仅代表用户提供的那次测试，无签名、时效性或身份担保。
- 所测的两个版本未自动生成或上传这种格式的报告。若后续在 OneClash 增加导出功能，只需在用户主动触发测试后提供上述七个字段，默认预览并由用户决定是否保存。应以实际选择路径、HTTPS 和有效代理响应为依据，拒绝输出原始错误或设备信息。
