# 客户端联调与匿名诊断

本版只改动 OneVPN。联调使用 [OneClash v1.3.6](https://github.com/GuyueHermit/OneClash/tree/ec873f7d20bbde8be757826a515ec4aecd7a498f) 的 Windows 和 Android 配置生成代码。所有输入都是临时身份，服务器和测试目标在本机或可销毁客机内。没有安装系统证书、替换设备 VPN 或修改正在使用的客户端。

## 结果与边界

| 路径 | 实际检查 | 结果 |
| --- | --- | --- |
| 原始订阅 → Mihomo 1.19.36、Concord（FlClash 0.9.7） | 每个内核 3 种服务端出口 × 3 种客户端 IPv6 策略 × 3 种本地网络 | 各 27 组符合预期 |
| HTTPS → OneClash 配置生成 | 每个平台 9 种策略组合 × 主账号或独立设备 × 3 种本地网络 × TUN 或本地代理 | Windows、Android 各 108 组通过 |
| OneClash 的 TUN 地址族结果 → 两个实际内核 | 只传递 IPv6、AAAA、地址池及引导解析设置，保留测试网络的本地 DNS 和目标 | 2 个平台 × 2 个内核 × 27 组通过 |
| HTTPS → OneClash 完整解析 → 代理组与真实节点 | Windows 的 .NET 生成器、Android 的 Java 生成器各接两个内核。真实 Caddy、sing-box、五条推荐路径，默认周期故障切换与回切 | 4 条路径通过 |
| 客户端界面、VPN 驱动和操作系统授权 | 未在桌面 UI 或 Android 真机启动 VPN | 未验证 |
| 苹果端 Clash、Shadowrocket | 三种浏览器核对唤起地址、编码和无脚本入口，渲染并解析专用配置，检查规则及节点子集 | 未安装 iOS 应用，不能据此断言真机导入成功 |

在命名空间中，独立的回显服务标识本地直连和代理出口。使用生成的 Shadowsocks 客户端与服务端，替换外部 DNS、规则提供方和回显目标。另用完整推荐组合验证五种传输。A、AAAA、双记录、IP 字面量和局域网分别测试。应经代理解析的测试域名没有出现在本地 DNS 请求中。双栈客户端可在 VPS 只允许 IPv4 时直连仅有 AAAA 的本地服务。服务端禁止的目标地址族不会改从本地直连。

通用内核按订阅关闭 IPv6 后，可能无法解析只有 AAAA 的节点。客户端也可能按实际网络调整设置。OneClash 1.3.6 的结果如下，Windows 和 Android 一致。

| 本地网络 | 订阅 auto | 订阅 ipv4 | 订阅 dual |
| --- | --- | --- | --- |
| 仅 IPv4 | 关闭 | 关闭 | 关闭 |
| 仅 IPv6 | 启用 | 启用 | 启用 |
| 双栈 | 启用 | 关闭 | 启用 |

表内开关同时适用于全局 IPv6 和 DNS AAAA。IPv6 打开时，TUN 指定 IPv6 Fake-IP 池，本地代理模式仅在订阅显式选 dual 时指定。只有环回接口时，Mihomo 对是否合成 AAAA 还会检查可用 IPv6 源地址。地址族实测额外使用隔离的虚拟接口。原生配置和其他订阅格式的适用范围见[进阶说明](../advanced.md#客户端-ipv6)。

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

每个平台输出 `policies.json`、`mihomo.json`、`concord.json`。不带 `--quick` 才使用正常探测周期。实际引擎测试使用生成的节点与代理组，测试入口、监听端口、信任链、探测目标和本地转发规则按隔离环境替换。仅读取有效的代理响应，不从端口是否开放推断连接成功。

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
- 现有客户端不会自动生成或上传此报告。若后续在 OneClash 增加导出功能，只需在用户主动触发测试后提供上述七个字段，默认预览并由用户决定是否保存。应以实际选择路径、HTTPS 和有效代理响应为依据，拒绝输出原始错误或设备信息。
