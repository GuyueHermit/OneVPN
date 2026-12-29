# OneVPN 测试说明

## v2.7.0 验证入口

[逐项结果和限制](docs/v2.7.0/acceptance.md) · [升级与回退](docs/v2.7.0/release.md) · [OneClash 联调](docs/v2.7.0/interop.md) · [门户对照](docs/v2.7.0/portal.md) · [选线实测](docs/v2.7.0/selection.md) · [长稳记录](docs/v2.7.0/soak.md)

从源码根目录运行 [tests/verify.py](tests/verify.py)。正常退出为 0，断言失败为 1，缺少必要依赖或不符合隔离条件为 2。`--json` 输出用例标识、结果、耗时和计数，子进程原始输出留在本机内存中。排查失败时可在相同隔离环境中直接执行对应脚本。不要把含订阅、测试私钥、凭据、设备名或访问日志的工作目录上传到 CI。

### 每次改动

在 Linux 安装 Bash、Python 3、PyYAML、OpenSSL、Git 和常用命令行工具。以下检查不需要网络或 root 权限。

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1 PYTHONPATH="$PWD"
out="$(mktemp -d)"
python3 tests/verify.py fast --json "$out/fast.json"
```

`fast` 检查三个脚本语法、用 `build.py` 重建并逐字节对比单文件、核对启动器与 CLI 版本、模拟本地下载和摘要错误，最后运行 `python3 -m unittest discover -s tests -v`。Linux 跳过任何单测都算失败。Windows 需 Git Bash，测试使用临时的 Python 映射，POSIX 专用项另记。CI 在干净的 Git 检出中还会将四个发布文件独立构建两遍。手动复核发布文件时运行下一组命令。

```bash
python3 tools/distribution.py --output "$out/a"
python3 tools/distribution.py --output "$out/b"
diff -r "$out/a" "$out/b"
(cd "$out/a" && sha256sum -c SHA256SUMS)
```

修改源模块后运行 `python3 tools/distribution.py --refresh` 同步单文件、启动器和进阶文档中的摘要，再审查差异并提交。发布压缩包从提交中的 Git 原始字节构建。发布文件应存放在检出目录之外或被忽略的 `dist/` 中。已存在且内容不同的产物不会被覆盖。

复查离线隔离时，可在安装过测试实例的客机中把源码设为只读，使用只有回环的独立网络空间，以普通账号运行 `strace -f -qq -e trace=%file,connect -o "$out/access.log" python3 -Bm unittest discover -s tests -v`。核查没有读取 `/opt/onevpn`、`/var/lib/onevpn`、OneVPN 的系统服务、CLI、sysctl 配置或缓存，没有调用真实的 `nft`、`ufw`、`systemctl`，没有向回环以外的地址发起连接。跟踪文件可能包括命令参数和路径，检查后就地清除。

### 浏览器与实际内核

[工作流](.github/workflows/verify.yml) 在推送和拉取请求上先执行快检，再并行运行以下两组。Linux amd64、Python 3.12 依赖及 wheel 摘要见 [browser-requirements.txt](tests/browser-requirements.txt)。浏览器修订版由 Playwright 固定。Linux amd64 和 arm64 的内核、Caddy 及七份规则和地理数据的来源与校验值见 [dependencies.py](tests/dependencies.py)、[release.py](release.py) 和 [rules.sha256](tests/rules.sha256)。

```bash
python3 -m venv "$out/venv"
. "$out/venv/bin/activate"
python -m pip install --require-hashes --only-binary=:all: -r tests/browser-requirements.txt
python -m playwright install chromium firefox webkit
python tests/dependencies.py "$out/fixtures"
export SB="$out/fixtures/sing-box" CADDY="$out/fixtures/caddy"
export MIHOMO="$out/fixtures/mihomo" CONCORD="$out/fixtures/concord"
export RULES="$out/fixtures/rules"
python tests/verify.py browser --json "$out/browser.json"
```

若系统缺浏览器库，按工作流在一次性测试镜像内安装系统依赖。只跑浏览器时，依赖准备可加 `--browser-only`。离线时复用已校验的压缩包、规则、Python 环境和浏览器，改用 `python tests/dependencies.py "$out/fixtures" --offline`，任一必需文件缺失即停。三种浏览器分别测试页面、分段传输、HTTPS 缓存与升级，共 9 项。下载夹具只访问本地合成上游。

`engine` 必须在只有 `lo` 且 IPv4、IPv6 回环均可用的 Linux 网络空间内执行。使用上述工作流中的无网络、无额外权限容器，或在隔离客机内创建网络命名空间，开启回环后再由普通用户执行以下命令。不要在生产机上禁用接口。

```bash
python tests/verify.py engine --json "$out/engine.json"
```

Mihomo 和 Concord 分别加载真实订阅，执行 `smoke`、`selection`、`failover --quick` 和 `routing --snapshot`。另以 Mihomo 执行 `dns_failover`，共 9 项。`--quick` 只验证行为，不能用来报告默认探测周期下的恢复耗时。

### 候选发布前

**下列特权测试只在专用、可销毁的 QEMU 客机内运行。** 需要 Linux、systemd、主机名 `onevpn-lab`、QEMU DMI、root 和 `/root/lab.crt`。使用仅在客机受信任的临时 CA，`onevpn.test` 等实验域名解析回本机。准备独立控制台、快照、测试路由和 SSH 放行规则。`/root/cache` 预放 [release.py](release.py) 固定的三个工具归档，另需 UFW、nftables、iproute2、util-linux、OpenSSL、PyYAML 和客户端内核。签发测试另用隔离 Pebble，禁止把这些检查接到不受信任的 PR 或真实服务器。

运行时不要启用 Python 的 `-O` 优化。入口为 `python3 -B tests/verify.py vm --disposable-qemu --case 名称 -- 参数`，无额外参数时可省略末尾 `--`。各脚本的初始状态不同，逐项使用匹配快照。参数和操作顺序见[验收表](docs/v2.7.0/acceptance.md)。

| 客机起点 | `--case` | 主要检查 |
| --- | --- | --- |
| 全新或可重新安装 | `patch` | ACME、UFW 和卸载 |
| 已安装、无托管 UFW 和跳跃 | `capacity` | 32 台设备与超限拒绝 |
| 已安装、有测试双栈 | `upgrade` | 交互和非交互安装、调参和出口切换 |
| 已安装的推荐配置 | `deployment`、`recovery`、`doctor`、`identity`、`naive`、`ports` | 事务回滚、证书故障、凭据、诊断、旧身份和新连接 |
| 已启用 UFW、8 端口跳跃和独立设备 | `network`、`changes`、`removal` | 实际转发、受管规则偏移、跨重启恢复、卸载中断 |
| 装有完整模式、无托管 UFW 的双栈测试机 | `transports -- full`、`transports -- native` | 隔离回环测试全节点及分享链接，原生 WireGuard 和 OpenVPN 两种地址族实连 |
| 双栈或 UDP 专用快照 | `egress`、`udp` | 出口和内核调参事务 |
| 指定旧版或待测版 | `migration`、`downgrade` | 从旧版升级和主动降级分别观察 |
| 受控门户、有独立设备且空缓存 | `portal`、`portal -- --pressure` | 55 个包、配额、并发和慢读者 |
| 连续观察，不同故障分别计时 | `soak` | 默认 86400 秒，`--output` 指向新的 JSONL 文件 |

要在两种内核上逐一核对主账号与独立设备的新连接，可先运行 `python3 -B tests/verify.py vm --disposable-qemu --case identity`，再追加 `-- --concord` 运行一次。两种客户端用各自的命令和本地证书校验参数，不会跳过 TLS 验证。

例如，`python3 -B tests/verify.py vm --disposable-qemu --case deployment` 不带子参数时运行整套回滚、重复安装、轮换及命令检查。只验证某项故障时，在命令末尾添加 `-- subscription` 或 `-- kill`。重复安装随整套测试运行。

跨重启示例使用测试机内的已安装实例。第一次命令结束后通过控制台只重启该客机，确认启动 ID 已改变，再运行第二条。替换 `policy` 为 `link` 或 `challenge`、替换 `hop-first` 为 `recover-first` 可以覆盖另外五种顺序。

```bash
python3 -B tests/verify.py vm --disposable-qemu --case changes -- stage policy hop-first
# 在该客机下一次启动后运行
python3 -B tests/verify.py vm --disposable-qemu --case changes -- verify
```

### 手动长测与上游复核

```bash
python3 tests/experiment.py manifest --output "$out/manifest.jsonl.gz"
python3 tests/verify.py upstream -- --rules --output "$out/upstream.json"
```

第一条生成完整实验清单，不进行实测。用 `tests/verify.py long -- --disposable-qemu …` 在独立客机中运行，分片、续跑、统计和缺口见[自动选线实验](docs/v2.7.0/selection.md)。第二条读取当前上游发布元数据并检查在线规则，不会批量下载客户端。可追加 `--directory` 复用已有安装包。需要取包核验时逐个平台显式指定，例如 `--platform windows --fetch`。避免在有流量费用的服务器上运行。

以下章节保留历史版本的环境、样本与命令，适用版本以各章节标题为准。

## v2.6.7 · 减少规则模式下新网页的 DNS 等待

- `tests/routing.py` 让本机提供可控 DNS 与规则源。首次下载规则失败时，验证 YouTube、Fast.com、Pinterest 主站和图片域名等仍可走代理，且匹配过程没有向上游请求地址。
- 载入 `tests/rules.sha256` 固定的 MRS 测试数据后，检查远程域名、相似后缀、未知域名的国内 IP 直连、局域网、Steam、广告过滤与例外。模拟 503 后验证缓存继续工作。
- 在 Windows 本地分别运行 Mihomo v1.19.36 和 FlClash 0.9.7 的 Concord 内核，通过 Fake-IP 验证路由。另用不回包的临时 DNS 对照冷启动 HTTPS 请求。只对比路由等待，不把实验时延视为用户实际网速。全局模式和 UDP 地址解析另行验证。

## v2.6.6 · OneClash 网页下载与完整性校验

- `python3 tests/portal_transfer.py chromium firefox webkit` 用回环地址提供合成文件。测试首段断流、连续失败后的继续下载、用户取消、架构切换、换版、字节范围、文件名、损坏内容、超大文件和低内存回退。下载结果按字节对比。不会向线上 VPS 或 GitHub 请求安装包。
- `python3 tests/portal_browser.py chromium firefox webkit` 使用本地页面检查其他客户端、设备切换、导入与备用地址。两套浏览器测试都需要 Playwright 及对应浏览器。
- 复测下载调度时可在本地 HTTP/2 测试端分别限制两条连接，交换快慢顺序并模拟一条连接停滞。对照普通下载耗时，核对最终 SHA-256。测速优先使用本地测试环境，避免在按流量计费的服务器上重复拉取大文件。

## v2.6.5 · 同步 OneClash 图标

- OneVPN 页面左上角和 OneClash 推荐卡共用同一张透明 PNG，标签页直接使用桌面图标中的 64 像素版本。水彩插画保持不变。
- 回归测试校验两张图片的 SHA-256，在 Chromium、Firefox、WebKit 中检查图标可见性、尺寸和图片解码，覆盖桌面及移动布局。

## v2.6.4 · OneClash 下载与续传

- Chromium、Firefox 和 WebKit 使用本地 HTTPS 测试页，覆盖 55 个主下载选项、六个 OneClash 备用入口、架构切换、订阅导入、复制和测速。
- 测试下载服务的 HTTP 响应。模拟版本变化、上游中断、非法版本、预取和并发访问，检查续传内容、缓存复用、重定向目标及来源信息。第三方地址不能通过查询参数指定。
- 这些测试使用本地模拟的文件和网络响应。实际下载速度还取决于客户端网络、时段和路由。

## v2.6.3 · OneClash 离线安装包

- Windows x64 和 ARM64 的 OneClash 下载入口分别匹配对应的 `setup.exe`。模拟上游暂时不可用，确认拒绝将 1.2.4 及更早的单文件缓存当成安装包提供。
- 在 Chromium、Firefox 和 WebKit 上检查客户端切换、安装提示、下载、一键导入和复制订阅。安卓继续提供通用 APK 及分架构选项。
- 上线时用临时请求验证下载文件名、HTTP 范围响应、SHA-256 和无效订阅拒绝行为。测试日志不记录订阅地址。

## v2.6.2 · 客户端选择与安装包

- 安卓浏览器未提供架构时仍显示全部五个客户端。在 OneClash、FlClash 和 Clash Mi 之间切换，检查通用 APK、分架构 APK 和 ARM 通用包。指定 x86_64 后选择只提供 ARM 的应用时，下载按钮必须等待用户重选。
- Linux 默认推荐 FlClash，另有 Clash Verge Rev、Clash Party、Clash Mi 和 Karing。按客户端匹配安装包，测试从 AppImage 切换到只有 DEB、RPM 的应用，再切回原选项。
- `python3 tests/portal_browser.py chromium firefox webkit` 在隔离站点逐项验证 55 个下载选项和所有导入链接，覆盖桌面、手机、平板和禁用脚本的页面。不会唤起外部应用。
- `tests/test_portal.py` 校验包名、版本格式、文件格式和大小限制，检查各套订阅的资源隔离与内容安全策略。

## v2.6.1 · OneClash 导入与 Naive 优先

- 主账号、独立设备和 BDP 配置中的「稳定优先」先尝试 Naive HTTPS，再尝试 Naive QUIC。未启用的协议和健康检查排除项会跳过。手动组、按延迟选线和小火箭专用配置保持各自顺序。
- `tests/test_beta2.py` 检查推荐、完整、自选和关闭健康检查几种模式，并核对独立设备。用合成配置估算完整模式、主账号加 32 个独立设备的凭据体积。
- `python3 tests/portal_browser.py chromium firefox webkit` 在本地拦截所有请求，检查 31 个安装包选项、设备和客户端切换、剪贴板降级、键盘、测速、无脚本导入，以及 Windows 与安卓默认指向 OneClash。浏览器测试只检查链接，不会打开外部应用。
- 插图随脚本分发，打开页面不会向第三方图床请求资源。Windows 独立版和安卓 APK 仍通过同一套按需下载、大小和 SHA-256 校验机制提供。

## v2.6.0 正式版 · 单一主订阅、NaiveProxy 和五平台导入页

新装推荐模式包含 4 个协议、5 个节点。升级默认保留原有协议，已启用的非推荐节点仍可手选。下表使用临时凭据，网络故障只在本机回环或一次性 QEMU 虚拟机中模拟。

| 测试 | 结果 |
| --- | --- |
| 订阅 | 主账号和独立设备各显示一条链接。开启 Naive 时，主 YAML 包含 HTTPS 与 QUIC，Beta 的旧导入路径返回同一内容。Mihomo 1.19.35 拒绝含 Naive 的配置，1.19.36 可用。小火箭格式排除 Naive 和 OpenVPN |
| 传输 | FlClash 0.9.7 的 Concord 核心和 Mihomo 1.19.36 分别验证 IP、域名及两种 Naive 传输。另将两种传输拆到只允许 TCP 或 UDP 的监听，防止两条配置实际都走 HTTPS。完整模式的 14 个节点均通过两种内核的回环检查 |
| 自动切换 | 在同一端口分别启动 HTTPS 与 QUIC，按需停掉各个监听。两个客户端内核均能在 UDP 不通时使用 TCP，依次经过 REALITY、Naive HTTPS、Trojan TLS、Hysteria 2、Naive QUIC，然后切回恢复的 REALITY。由各自的 HTTP 测试服务标记实际到达的路径 |
| 浏览器 | Chrome、WebKit、Firefox 验证 Windows、Android、iPhone、iPad、macOS 和 Linux 识别，覆盖明暗配色、窄屏、键盘、剪贴板失败、测速、关闭脚本及 7 个导入协议。仅拦截并核对导入 URL，未在手机或 Mac 真机中启动应用 |
| 安装包 | 核对 25 个 GitHub 构建的名称、SHA-256、长度和文件特征。另用模拟上游、真实 Caddy 和 systemd 下载服务验证路径、缓存、断点续传、拒绝预取和无效令牌。仅点击下载时才从上游取包 |
| 升级与回退 | Ubuntu 26.04 模拟从 v2.5.6 添加 Naive、重复安装、回退和续期检查。核对旧凭据、HY2 固定主端口与跳跃范围、出口、依赖、原节点和分流规则。Debian 12 从 Beta 2 升级保留设备身份和端口 |
| 设备与故障 | Ubuntu 26.04 新装后主账号和独立设备合计 10 个节点均通过代理请求。检查 UFW 和 nftables 回滚、策略修改不重启核心及连接保持。Ubuntu 22.04 检查 12 类安装故障、进程中断、身份轮换及重复安装 |
| 容量 | Debian 12 的精简、推荐、完整模式各装载主账号和 32 台独立设备。样本 `web.json` 分别为 418,682、460,777、690,507 字节。验证的是配置装载和各设备订阅，并发容量另计 |

**检测间隔选择。** 在持续发起请求的回环实验中，两种内核从 Hysteria 2 失效到首次收到 Naive QUIC 响应，45 秒、30 秒、20 秒三个设置各有一次观测，约为 38、23、12 秒。故障发生相对探测周期的时点会影响结果。正式版的「稳定优先」采用 30 秒，5 个候选每分钟约 10 次定时探测，低于 20 秒方案的 15 次。两组都设置 `lazy: true`，启动和失败时客户端可能另行探测。以上结果不保证公网切换时间，也不代表现有会话能无缝迁移。

### 复现正式版检查

单元测试只需 Python 3、PyYAML 及系统命令。回环测试需另指定 `SB`、`CADDY`、`MIHOMO`、`CONCORD`，分别指向 sing-box、Caddy、Mihomo 和 FlClash 的核心可执行文件，可用 `OPENSSL` 指定 OpenSSL。测试使用独立目录、临时 CA 和回环端口，不改系统信任库、系统代理或日常客户端配置。

```bash
python3 -B -m unittest discover -s tests
python3 -B tests/smoke.py --ip --recommended --naive --split-naive
python3 -B tests/smoke.py --ip --recommended --naive --split-naive --concord
python3 -B tests/failover.py
python3 -B tests/failover.py --concord
# 可选，需要 Playwright 及对应浏览器，已安装 Chrome 的系统也可以用 chrome
python3 -B tests/portal_browser.py chromium webkit firefox
```

**仅限一次性 QEMU 测试机。** `tests/portal_vm.py --disposable-qemu` 需要已安装的测试域名 `onevpn.test`、实验室 CA、至少一台独立设备和空下载缓存。脚本会在 `/run` 临时替换下载服务的上游访问，退出时还原并清理本次测试缓存。其余虚拟机测试也会改动机内服务、监听或凭据，请阅读各脚本的准备条件。不要在实际服务器上运行。

以下各节保留历史版本的测试结果。旧版的协议数、订阅路径和客户端要求仅适用于相应版本。

## v2.6.0 Beta 2 · NaiveProxy 默认推荐与跨版本升级

基于 [v2.5.6](https://github.com/GuyueHermit/OneVPN/releases/tag/v2.5.6)，沿用 sing-box 1.14.10、Caddy 2.11.9 和 lego 5.10.3。新增的 Naive 订阅在客户端使用 Mihomo v1.19.36。Linux 安装、回退和中断测试均在隔离的 x86_64 QEMU 虚拟机执行。Debian 12、Ubuntu 22.04 和 Ubuntu 26.04 各通过 268 项单元测试。Windows 通过 266 项，跳过 2 项 POSIX 专用测试。

| 场景 | 验收结果 |
| --- | --- |
| Ubuntu 22.04 最小镜像 | 使用 Python 3.10、systemd 249。没有 nftables 时，HY2 自动使用固定主端口，主账号和独立设备的两个 Naive 节点均可传输 TCP 和 UDP |
| Ubuntu 26.04 纯 IPv4 新装 | 使用带 IP SAN 的测试证书，默认推荐模式创建 6 个协议、7 个节点。预览给出的端口号、双传输监听和 8 个 HY2 跳跃端口与安装一致 |
| v2.5.6 与 Beta 2 往返 | 保留协议升级时，原设置、身份、活动文件、核心和 HTTPS 进程 PID 均不变。明确选择推荐模式后只新增 Naive 身份和监听。保留仅手选、Cloudflare 检测、过滤例外和 HY2 固定端口策略。降级时移除 Naive 规则、监听、密码及专用链接，原订阅仍可用 |
| Beta 1 升级 | Debian 12 保留原有 7 个常规协议、Naive 端口和主账号、独立设备的身份。Ubuntu 上另测未开启 Naive 的 Beta 1，升级保留原选择，原网页 HTTP/3 监听移除。网页继续使用 HTTPS |
| 客户端版本 | 先用 Mihomo 1.19.35 和 1.19.36 读取原样导出的文件。两版都接受 `clash.yaml`，仅新版接受 `mihomo-naive.yaml`。Windows 纯 IP 和域名回环覆盖 7 个推荐节点，纯 IP 完整模式覆盖 14 个节点。小火箭格式仍只导出 5 个推荐节点 |
| 实际传输和策略变更 | 隔离网络命名空间中，主账号和独立设备共 14 个节点通过实际代理请求，HY2 经过两个跳跃间隔。保持一条连接，更改并还原测速、广告过滤及 HY2 端口策略时，核心 PID 与连接不变。另对每个身份的 Naive HTTPS 和 QUIC 各校验 64 KiB TCP 及 10 个 512 字节 UDP 回显 |
| 身份与端口 | 添加、轮换和移除独立设备，单独轮换 Naive 密码、主链接及全部凭据。核对旧链接返回 404。真实占用 TCP 或 UDP 时指定冲突端口会停止，实际改端口同步更新 UFW。停用后再开启会生成新的专用密码 |
| 容量 | Debian 12 的精简、推荐、完整模式分别加载主账号和 32 台独立设备，校验每份 HTTPS 订阅及实际配置大小。样本 `web.json` 分别为 345,880、511,083、696,449 字节。这里验证配置容量，未测 32 台设备并发 |
| 中断与恢复 | 覆盖下载和摘要失败、服务异常、磁盘故障模拟、进程终止、安装中断后重启、UFW 及 nftables 回滚。重启后恢复测试域名的本地解析，再次核对两个身份的 HTTPS 与 QUIC |
| 证书故障 | 完整模式的旧证书过期时，外部文件变更和主机名不符均会阻止操作。换证时中断后可继续恢复，主账号和设备订阅保持原值。另验续期失败、下载套接字停用及恢复 |

常规 12 个协议的 4,095 种非空组合分别验证开启和关闭 Naive。用同一套临时身份对照 v2.5.6，核对四种测速策略下的配置内容。另对 35 组配置比较实际渲染的文件，关闭 Naive 时无变化，开启时保留普通订阅和原生配置字节。

### 复现新增测试

只运行单元测试时使用 `python3 -B -m unittest discover -s tests`。本机回环需指定 `SB`、`CADDY`、`MIHOMO`，可选 `OPENSSL`。使用临时证书，保持操作系统信任库和代理设置不变。

```bash
python3 -B tests/smoke.py --recommended --naive
python3 -B tests/smoke.py --ip --recommended --naive
python3 -B tests/smoke.py --ip --naive
```

**下列命令仅供已准备的一次性 QEMU 测试机使用。** `onevpn.test` 在机内解析到 `127.0.0.1`，使用 `/root/lab.crt`、`/root/lab.key` 和仅虚拟机信任的 `/root/ca.crt`。运行 `mihomo35` 与 `mihomo` 分别对应 1.19.35、1.19.36。连接测试仅在临时客户端中指定实验室 CA，保留证书验证。`rotate` 会更换测试机的全部身份，测试前请保留一个空设备槽位和设备名 `spare`。

```bash
python3 -Bu tests/naive_vm.py --disposable-qemu
python3 -Bu tests/naive_vm.py --disposable-qemu rotate
# 推荐模式、默认订阅策略、IPv4 出口、8 个跳跃端口及独立设备 phone
python3 -Bu tests/network_vm.py --disposable-qemu policy
```

上述结果不代表公网吞吐、移动设备实测或 ARM64 兼容性。

## v2.5.6 订阅端口和续期服务启动限制

本版在 Debian 12、Ubuntu 22.04 和 Ubuntu 26.04 上运行 256 项单元测试。Windows 通过 254 项，跳过两项 POSIX 专用测试。下面的安装、服务和故障测试均在隔离的 QEMU 虚拟机上进行。

| 场景 | 结果 |
| --- | --- |
| Ubuntu 22.04 最小镜像，Python 3.10，systemd 249 | 从 v2.5.4 直接升级，核心和 HTTPS 进程 PID、服务配置和订阅不变。未安装 nftables 时，切换 `fixed` 和 `auto` 不创建跳跃规则，两个服务 PID 均不变。精简、推荐和完整模式都验证了主链接和 32 个独立设备 |
| Debian 12 和 Ubuntu 26.04 | 从 v2.5.5 原地升级，包含完整模式和启用跳跃的推荐模式。默认升级保留原 PID、订阅、服务配置和身份。测试机域名暂时无法解析时，预检停止，原服务继续工作 |
| `tests/network_vm.py --disposable-qemu policy` | 主链接和独立设备改用固定端口时，Clash 只去掉 HY2 的 `ports` 和 `hop-interval`。保留一条已有 TCP 连接，核对核心 PID、服务配置、`hop.json` 和 nftables 转发规则。重复提交后 HTTPS 进程 PID 不变，切回 `auto` 还原原订阅 |
| 续期服务达到启动限制 | Ubuntu 26.04 实际触发 `start-limit-hit`。自检返回非零，明确说明本次未执行，近期成功记录未变。仅在测试机清除失败状态并重新启动续期服务，自检恢复正常 |

**公网复测建议。** 在同一客户端、同一网络分别选用 `auto` 和 `fixed`，每次刷新订阅并手动选择 Hysteria 2，保持已有连接至少 70 秒，另做新建连接对照。端口逐一可达并不能证明在切换端口时长连接一定能保持。测试结果受客户端、网络和路由影响。

## v2.5.5 续期恢复、订阅策略与升级

在 Debian 12 和 Ubuntu 26.04 的隔离 QEMU 虚拟机上运行 248 项单元测试，全部通过。Debian 另用普通用户测试，避免依赖 root 才能读取的安装数据。Windows 测试通过 246 项，跳过两项 POSIX 专用测试。三份 Bash 脚本通过语法检查，单文件重建结果与安装入口、进阶文档中的 SHA-256 一致。GitHub Actions 会在主分支、发布分支、版本标签和指向主分支的拉取请求上运行 Linux 单测和分发包检查。

| 场景 | 核验结果 |
| --- | --- |
| v2.5.4 原地升级 | 使用原版单文件安装器和本地证书。无独立设备的推荐配置升级后，服务端和订阅文件逐字节一致，核心和 HTTPS 进程 PID 未变。另测已有独立设备的升级，保留设置、端口和凭据 |
| 证书过期且回滚未完成 | Debian 复现 v2.5.4 续期受阻，由新安装器恢复。Ubuntu 在原文件被改动或替换证书主机名不符时保留事务。在正确证书切换后发送 SIGKILL，下一次续期完成校验并清理 |
| 续期服务与下载套接字 | 破坏自备证书源文件，确认服务中的证书仍能通过 TLS，但 `onevpn check` 返回非零。修复后失败计数归零。停用下载套接字也触发自检失败 |
| 订阅策略 | 用 Mihomo 保持一条 TCP 隧道，切换测速、备用目标与过滤，再恢复原设置。代理 PID、原连接和核心配置未变。重复提交相同策略时 HTTPS 进程也未重启 |
| 32 个独立设备和一个主链接 | Debian 的精简、推荐、完整模式均通过 systemd 启动、逐设备 HTTPS 正文与无效令牌检查。该样本的 `web.json` 分别为 344,144、467,412、651,791 字节。上限仍按实际配置校验，样本不表示并发性能 |
| 故障恢复 | 覆盖下载与摘要、部分写入失败、systemd、核心和订阅启动失败、正文不一致、SIGKILL、UDP 调整、UFW 和 nftables 回滚。Ubuntu 在未提交事务下重启，恢复原配置、身份和系统参数 |
| 客户端与证书 | 在 Linux 用 sing-box 1.14.10、Caddy 2.11.9、Mihomo 1.19.36 验证 IP、域名、完整 12 节点、移动配置和分享链接。独立设备 HY2 的同一 TCP 流跨过两次跳跃。Windows 本地 Pebble CA 验证 8 次签发，备用链临时 404 后恢复且未重复下单 |

移动配置通过 Mihomo 验证，未使用 iOS 或 Android 真机。本轮未测试 ARM64、第三方内核安装或真实掉电。故障注入只在可丢弃的本地环境进行。单元测试不需要生产凭据或外部规则。

```bash
for script in bootstrap.sh install.sh OneVPN.sh; do bash -n "$script" || exit 1; done
python3 -B -m unittest discover -s tests
```

**分流测试分两组执行。** `--snapshot` 要求同一目录中七份文件与 [rules.sha256](tests/rules.sha256) 匹配，缺失或变化即停止。固定样本取自 [MetaCubeX 规则仓库](https://github.com/MetaCubeX/meta-rules-dat/tree/a8dc064e04882da27e3fd19c22c4f9498b235c66/geo) 的 `geosite/cn.mrs`、`geosite/gfw.mrs`、`geoip/cn.mrs`、`geosite/cn.yaml`、`geosite/category-ads.mrs` 和 `geosite/category-ads.yaml`，另含当时的 `country.mmdb`，以摘要为准。仓库不附带第三方规则原件，请保留匹配的快照。`--upstream` 忽略本地缓存环境变量，从上游重新获取规则。两组都验证了桌面和移动配置，实时下载遇到临时 HTTP 503 后重试成功。关闭广告过滤、设置域名例外及保留其他域名拦截的测试使用固定快照。

```bash
python3 tests/routing.py --snapshot /path/to/rules
python3 tests/routing.py --snapshot /path/to/rules --shadowrocket
python3 tests/routing.py --snapshot /path/to/rules --exception
python3 tests/routing.py --snapshot /path/to/rules --ads-off
python3 tests/routing.py --upstream
python3 tests/routing.py --upstream --shadowrocket
```

**下列测试会改动系统配置，仅可在已准备好 `onevpn.test` 的一次性 QEMU 测试机上运行。** [证书故障测试](tests/recovery_vm.py) 使用 `/root/ca.crt`、`/root/ca.key`、`/root/lab.crt` 和 `/root/lab.key`，测试 CA 仅在虚拟机内受信任。`--upgrade` 需要先安装 v2.5.4，`--status` 与 `--interrupt` 使用新版。旧证书过期时刻需在测试 CA 的有效期内。网络测试使用启用 UFW、8 端口跳跃和 `phone` 独立设备的推荐模式，容量测试使用另一台未管理 UFW 且关闭跳跃的机器。

```bash
python3 -B tests/recovery_vm.py --disposable-qemu --upgrade
python3 -B tests/recovery_vm.py --disposable-qemu --status
python3 -B tests/recovery_vm.py --disposable-qemu --interrupt
python3 -B tests/network_vm.py --disposable-qemu policy
python3 -B tests/capacity_vm.py --disposable-qemu
```

在另两台全新 Ubuntu 虚拟机中，Pebble 位于单独的网络命名空间，分别通过 UFW 验证 TCP 80 和 TCP 443。两台都测试了申请失败、申请时终止进程、管理员改动临时规则三种情况。另测卸载、重新安装、保持外部防火墙改动，以及 32 台设备时降低测试进程的凭据预算。超预算操作被拒绝，原进程和配置未变。

## v2.5.4 安装模式与自动测速

在禁用外部网络的 Alpine Linux 3.22 x86_64 虚拟机上，使用 Python 3.12.16 和 PyYAML 6.0.2 分组运行了全部 217 项单元测试，全部通过。两份安装脚本通过 Bash 语法检查，单文件重建结果与安装入口、进阶文档中的 SHA-256 一致。

- 遍历 4,095 种非空协议组合，核对服务端、手选节点和自动组成员。检查旧版 7 节点用户升级后保留节点与凭据，默认仅 5 种协议进入自动组。覆盖独立设备、仅手选、自选范围和无候选节点的情况。
- 在 Windows 上使用 sing-box 1.14.10、Caddy 2.11.9、Mihomo v1.19.36 做本机回环测试。纯 IP 模式分别检查 2、5、12 个节点，域名模式检查推荐的 5 个节点。核对 HTTPS 订阅、无效链接返回 404、REALITY 连接及推荐配置的分享链接。
- 使用本地 HTTP 服务模拟延迟和故障。桌面和移动 YAML 的两种自动策略均能切换和恢复，两个仅供手选的模拟端点未收到连接。三客户端测试共完成 240 次成功检测，并识别 24 次预设断开。

移动 YAML 和分享链接通过 Mihomo 验证。本轮未使用 iOS 真机，也未在公网 VPS 上执行就地升级。以上测试不衡量外部网络的识别率或封锁概率。

```bash
bash -n OneVPN.sh && bash -n install.sh
python3 -B -m unittest discover -s tests
python3 tests/smoke.py --ip --lite --uris
python3 tests/smoke.py --ip --recommended
python3 tests/smoke.py --ip
python3 tests/smoke.py --recommended --uris
python3 tests/smoke.py --shadowrocket --ip --recommended --uris
python3 tests/selection.py
python3 tests/selection.py --shadowrocket
python3 tests/device_health.py
```

## v2.5.3 单链接与广告过滤

Ubuntu 26.04.1 x86_64 QEMU 通过 211 项，Windows Python 3.14 通过 209 项、跳过两项 POSIX 专属测试。单文件重建一致。全新安装、重装以及 HY2 与网页分别使用 UDP 443 和 TCP 443 的检查通过。从 v2.5.2 和 v2.5.3-beta.1 分别升级，核对原端口、跳跃规则、身份、链接和服务端配置不变。各完整 YAML 与旧版相比只增加广告域名表及拒绝规则。旧测试版地址和主链接返回相同的过滤配置。使用 tests/network_vm.py 验证七个主节点、五个设备节点及 HY2 跨两个跳跃周期的连接。

在 tests/routing.py 的本地服务上验证首次获取失败、恢复下载、再次更新失败，核对实际命中 REJECT 的日志、域名边界、微信和 Steam 例外。下载 [MetaCubeX 域名表](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/geo/geosite) 中的 category-ads.mrs、category-ads.yaml 到 ADS_DIR，沿用原有中国规则和 Country 数据缓存。规则会随上游变化，若命中断言变化，请先核对样本是否仍在列表。

```bash
python3 tests/routing.py
python3 tests/routing.py --shadowrocket
python3 tests/smoke.py --shadowrocket
```

Windows 还使用 FlClash 的 Concord 运行 `tests/routing.py --concord`。浏览器用本地模拟数据核对 Windows、Android、Linux、iPhone 布局、单链接导入和复制操作。小火箭 YAML 在 Mihomo 中验证，Safari 与 Shadowrocket 真机的规则加载、拦截和更新仍需验证。

## v2.5.2 验收

在 Ubuntu 26.04.1 LTS x86_64 隔离 QEMU 中执行 `unshare -n python3 -Bm unittest discover -s tests -v`，205 项通过。Windows Python 3.14 通过 203 项，跳过 2 项 POSIX 专属测试。独立临时目录隔离出口测试的部署日志，并单独验证存在未提交事务时阻止预览。

- 使用真实 Caddy、sing-box、Mihomo 执行 `tests/smoke.py`。检查双脚本语法、单文件重建一致性、版本和预览。
- v2.5.1 使用自备证书、UFW、七协议和 phone 独立设备，升级前确认响应含 h3 Alt-Svc。升级后验证只停用网页 UDP 443，其他受管规则不变。移除旧 web_h3 字段后完整状态一致，逐字节核对服务配置、跳跃记录和各订阅。执行 `python3 tests/network_vm.py --disposable-qemu`，7 个主节点和 5 个独立节点连通，设备 HY2 仅使用跳跃端口跨两个周期。
- 卸载并隔离旧数据后全新安装，固定 HY2 为 UDP 443，网页仍用 TCP 443。使用旧参数 `--no-http3` 重装，确认状态和 HY2 的 UFW 规则保持不变。
- 用 curl 验证 HTTP/2 导入页面、Clash 与 Shadowrocket 分流、2 MiB 下载、HTTP/1.1 兼容，无 Alt-Svc 和 Caddy UDP 监听。下方 HTTP/3 测试仅适用于历史版本。

## v2.5.1 验收

Ubuntu 26.04.1 LTS x86_64 隔离 QEMU 中，`unshare -n python3 -Bm unittest discover -s tests` 通过 203 项。Windows Python 3.9、3.14 各通过 201 项，另跳过两项 POSIX 专属测试。Windows 运行推荐模式、Shadowrocket、Concord、独立设备和两种路由测试。重复构建单文件并比较摘要，检查两个脚本的语法、版本及安装计划。

- 全新安装七协议，使用本地测试证书，HTTP/3 与 HTTPS 共用 443。使用 aioquic 校验页面、2 MiB 下载。添加 phone 独立设备后执行 `python3 tests/network_vm.py --disposable-qemu`，验证 7 个主节点和 5 个独立节点。设备 HY2 去掉固定端口后仅用自动生成的 8 个 UDP 端口，保持同一业务连接跨越两个跳跃周期。
- 重装后对比配置与凭据的 JSON 内容及各订阅的 SHA-256。在另一轮全新安装中，预先占用 UDP 443，检查网页自动选用同号 TCP/UDP 高位端口，并以 aioquic 再次验证。
- 从 v2.5.0 升级两种配置。一组 HY2 占用 UDP 443 且无跳跃，另一组 HY2 使用自定义主端口、8 个指定跳跃端口，网页启用 HTTP/3。两组都无端口变化，原凭据、设置、订阅摘要均保持一致。
- 核心测试使用隔离网络和自备证书。云安全组、客户端是否优先选择 HTTP/3、第三方 NAT 转发规则须在实际环境另行检查。

## v2.5.0 验收

Ubuntu 26.04.1 LTS x86_64 隔离 QEMU，从 v2.4.0 七协议、HY2 跳跃及独立设备升级。对比完整凭据和配置，允许新增 `web_h3`。单文件重建一致，`unshare -n python3 -Bm unittest discover -s tests` 通过 198 项。Windows Python 3.9、3.14 各通过 196 项，另跳过两项 POSIX 测试。运行推荐模式、Shadowrocket、Concord、设备健康检查和两种路由测试。

在一次性虚拟机中用独立 UDP 进程占用网页同号端口，以及显式传入 `--no-http3`，分别验证 TCP 下载正常且无 Alt-Svc，释放端口重新安装后确认恢复。下载服务使用模拟上游验证正常更新、断流、离线、缓存回退、Range、越界、无效令牌和预取拒绝。另核对 FlClash v0.9.7 的六个 Linux 包及对应发布摘要。未测试各发行版桌面安装与协议注册。

可选 HTTP/3 端到端复测需要 aioquic。在可信终端执行以下命令，输入隔离环境的主订阅 URL。测试检查 ALPN、页面、2 MiB 测速与 DEB 前 32 字节。首次获取可能在服务器缓存完整安装包。公网受信任证书可省略 CA 路径。

```bash
read -rs url
printf '%s\n' "$url" | python3 tests/http3_client.py /path/to/lab-ca.crt --range
unset url
```

## v2.4.0 验收

在 Ubuntu 26.04.1 LTS x86_64 的隔离 QEMU 中，从 v2.3.0 七协议、独立设备和 HY2 跳跃配置升级，比较升级前后 `settings` 和 `credentials`。重建后安装包逐字节相同。运行 `unshare -n python3 -Bm unittest discover -s tests`，194 项全部通过。Windows Python 3.9 和 3.14 各通过 192 项，跳过两项 POSIX 专属测试。

- 用 `python3 -B -m unittest discover -s tests -p test_downloads.py` 重放缓存、并发、下载校验与 Range 用例，不需要外网。推荐模式、Shadowrocket、Concord、设备健康和两组分流集成测试均通过。
- 隔离机通过临时 systemd 覆盖，仅替换下载服务的 `fetch` 函数。依次返回旧包、截断新版、断网、完整新版。实际 Caddy 和 Unix 套接字返回正确的 200、206、416，更新中断时旧版仍可用。错误令牌和 POST 返回 404，预取被拒绝。卸载后缓存、套接字均已清理。勿在生产环境注入测试包。
- 浏览器检查包括 Windows Chrome 和 Edge 实际加载、390 px 手机布局预览。点击下载前，订阅访问不触发上游请求。核对安装包 SHA-256，并对相同 ETag 请求 256 至 1023 字节，确认 206 响应逐字节一致。未在 Android 或 iOS 真机安装客户端。

## v2.3.0 验收

- 通过 `python3 -B -m unittest discover -s tests` 检查 186 项。Windows 跳过一项 POSIX SIGKILL 测试。
- `python3 tests/smoke.py --recommended --uris`、`python3 tests/smoke.py --shadowrocket` 及 `python3 tests/device_health.py` 使用本地服务校验 HTTPS 路由、个人链接、下载响应、复制脚本完整性和导入地址。运行环境变量见下文。
- `python3 tests/routing.py` 与 `python3 tests/routing.py --shadowrocket` 验证远程规则不可用时的国内直连、DNS 选择及相似域名的边界。
- 浏览器和客户端注册协议属于不同环节。真实导入仍受系统权限及应用版本影响。多目标测速只在显式请求时访问公网，自动化单测使用模拟响应。

## v2.2.1 验收

本次从 v2.2.0 升级。保留原 158 项单元测试，新增 24 项，检查端口历史迁移、跳跃范围冲突、服务凭据容量、防火墙状态、预检结果和轮换失败提示。三个原本依赖真实路由的测试改用明确的双栈输入。出口检测及策略矩阵仍独立执行。

| 平台 | 验证结果 |
| --- | --- |
| Ubuntu 26.04.1 LTS x86_64 | 两台隔离的 WHPX/QEMU 虚拟机，Linux 7.0.0-48-generic、systemd 259.9、Python 3.14.4。两台均在常规和 `unshare -n` 无路由环境各通过 182 项。验证 UFW、systemd、端口恢复、v2.2.0 升级、设备容量和本地证书签发 |
| Debian 12 x86_64 | Linux 6.1.0-59-cloud-amd64、systemd 252。常规和无路由环境各通过 182 项。另测五组模式的交互与非交互升级、出口限制、DNS 故障切换、UDP 调整和联合回滚 |
| Windows x86_64 | Python 3.9.25 和 3.14.8 各执行 182 项，各通过 181 项，跳过 1 项 POSIX SIGKILL 测试。另有 24 组集成命令通过，覆盖 Mihomo、Concord、分流、选线、Shadowrocket YAML、分享链接、设备和 Pebble |

三台 Linux 测试机从源码构建的单文件与发布候选包逐字节一致。Ubuntu 上的 UFW 默认拒绝入站。独立命名空间中的 Pebble 通过 veth 向 lego 发起 HTTP-01 和 TLS-ALPN-01 验证。签发失败和 SIGKILL 后恢复进程清理本次新增的验证规则，保留手工改动。卸载后使用原配置重装，伪终端收到放行询问。删除受管规则后只读预检失败，显式授权可恢复。改写注释或改成拒绝规则后，安装停止，卸载也保留手工规则。

升级测试比较七个节点、订阅端口、全部身份及令牌、IPv4 出口、UFW 记录与实际规则、HY2 跳跃文件与 nftables 表。另用隔离网络验证主订阅 7 个节点和独立设备 5 个节点的实际请求、跳跃期间的连接、设备轮换及撤销。容量测试使用双栈推荐模式和临时证书。分别生成两套含 19 台额外设备的订阅配置，按旧版缩进输出为 1,063,565 和 1,063,569 字节，新版紧凑输出为 923,188 和 923,192 字节。两个样本添加第 22 台时均被拒绝，服务 PID 与当前配置保持不变。实际可用数量取决于各自的配置。

### 复现本版补丁测试

常规测试使用下文的 Python 依赖。无路由测试在一次性 Linux 虚拟机中以 root 运行 `unshare -n python3 -Bm unittest discover -s tests -v`。

`tests/patch_vm.py` 只用于可销毁的 QEMU 虚拟机。它会启用 UFW、修改防火墙、安装及卸载测试实例。准备快照，主机名设为 `onevpn-lab`，配置测试路由、TCP 22 管理口和控制台。按下文准备 `/root/cache`、`/root/lab.crt`、`/root/lab.key` 和指向本机的 `onevpn.test`。安装 UFW、nftables、util-linux、iproute2、OpenSSL 和 Pebble，确保 root 能直接调用 `pebble`。以下命令从 v2.2.1 源码目录运行。

```bash
# 全新快照，UFW 初始未启用，测试脚本放行管理口后设置默认拒绝入站
python3 -Bu tests/patch_vm.py --disposable-qemu interruption
python3 -Bu tests/patch_vm.py --disposable-qemu http
python3 -Bu tests/patch_vm.py --disposable-qemu cycle

# 另一个全新快照，脚本临时占用 TCP 80，验证 TLS-ALPN-01
python3 -Bu tests/patch_vm.py --disposable-qemu tls
```

另外两项各用独立快照。先放行管理口并启用 UFW，按下例安装各自的前置版本。用 `/root/old/OneVPN.sh` 存放已校验的 v2.2.0 单文件。

```bash
opts=(--cache /root/cache --host onevpn.test --cert /root/lab.crt --key /root/lab.key
      --no-bbr --no-udp-tuning --mode recommended --ufw)

# 升级快照
bash /root/old/OneVPN.sh "${opts[@]}" --egress ipv4 --hy2-hop 23000-23007 \
  --port hy2=19115 --port ss=17888 --port snell=17889 --port reality=18000 \
  --port tuic=17001 --port trojan=18002 --port anytls=18003
python3 -Bu tests/patch_vm.py --disposable-qemu upgrade

# 容量快照，预先配置双栈测试网卡
bash OneVPN.sh "${opts[@]}" --egress dual
python3 -Bu tests/patch_vm.py --disposable-qemu capacity
```

证书测试使用隔离 CA，未向公网 Let's Encrypt 发起测试签发。未复测 arm64、手机真机、云安全组或长时性能。本版重点复测 Ubuntu 26.04，其他 Ubuntu 版本的既有记录见下节。

## v2.2.0 验收

本版从 v2.1.0 升级，包含原计划在 v2.1.1 修复的两项可靠性问题。v2.1.1 没有单独发布。测试使用一次性 QEMU 虚拟机和本地服务，不需要生产订阅。

| 平台 | 实际检查 |
| --- | --- |
| Ubuntu 22.04.5、24.04.5、26.04.1 LTS 和 26.10 | x86_64、WHPX。四套系统分别通过 158 项测试。各自从源码重新生成的安装包与发布包逐字节相同。使用真实 systemd、自备测试证书、离线校验包及自定义订阅端口，验证 v2.1.0 升级保留协议、凭据和端口。验证单栈冲突与无可用出口的终端交互 |
| Ubuntu 26.04.1 | Linux 7.0.0-48-generic、Python 3.14.4。另验全新安装的 7 节点默认值、端口预览、独立设备的 5 条线路、UFW 规则、端口跳跃、失败回滚、卸载和再次新装。真实 UDP 调整覆盖 16 个强制中断点及跨重启恢复 |
| Ubuntu 24.04.5 | 完整模式 12 个主节点和 9 个独立设备节点分别通过真实隧道请求，包括不同的 WireGuard 身份。另验开机恢复跳跃规则、切换模式、关闭跳跃与保留手工规则 |
| Ubuntu 22.04.5 与 26.10 | 前者额外验证升级菜单、回车、预览和非交互的一致性。后者额外验证双栈 DNS 容错、服务替换故障和跨重启的联合恢复 |
| Windows x86_64 | Python 3.9.25、3.14.8 各执行 158 项，157 项通过，跳过 1 项仅适用于 POSIX 的 SIGKILL 测试。另有 24 组命令全部通过，覆盖 Mihomo、FlClash 的 Concord 核心、分流、两种自动选线的故障切换、Shadowrocket YAML、分享链接、多客户端和本地 Pebble 证书流程 |

在隔离虚拟机使用测试网卡和本机域名映射，外部 DNS 与公网不可用。部分 Ubuntu 云镜像启动时等待网络就绪，计时不用于评估实际云服务器。证书测试使用测试 CA。没有在 iOS、Android 真机或 arm64 上验证本版本，没有在主机上测试换核。端口跳跃测试验证本机转发和连接连续性，不能保证特定运营商或云安全组放行。未追加长时间性能实验，历史结果仅保留[汇总与图表](docs/performance-v2.1.1.md)。

### 端口和设备隔离

在下方准备好的可丢弃 Ubuntu 虚拟机中，以 root 运行。需要 iproute2、UFW、nftables 和 Mihomo。先确认测试机使用 TCP 22 管理，有本地控制台且没有其他防火墙策略。以下命令会启用测试机的防火墙并改变节点，仅用于 `onevpn.test` 测试实例。

```bash
ufw allow 22/tcp comment lab-ssh
ufw allow 443/tcp comment lab-manual
ufw --force enable
bash OneVPN.sh --mode recommended --cache /root/cache --egress ipv4 --no-bbr --ufw --hy2-hop 23000-23007
onevpn device add laptop >/dev/null
onevpn device add phone >/dev/null
python3 -B tests/network_vm.py --disposable-qemu
python3 -B tests/network_vm.py --disposable-qemu rollback
python3 -B tests/network_vm.py --disposable-qemu devices
onevpn check
```

把 `recommended` 换成 `full` 可复验完整模式。客户端运行在无默认路由的命名空间中，使用真实导出的两套订阅，目标是本地 HTTP 服务。主订阅核对默认的 30 秒跳跃间隔，测试设备移除固定端口并把间隔缩短到 5 秒，同一条连接每秒发一次请求，持续 12 秒。回滚用例在防火墙规则已变化后触发失败，核对旧服务与 UFW、nftables 内容。设备用例轮换手机后验证旧链接返回 404、笔记本的配置保持一致，随后单独轮换 SS，撤销两个临时设备。

### 修复基线

基线为 v2.1.0 的 `853eb097a778649f98f21bda9b1d9f9b49df5d3b`。修改前 114 项单元测试全部通过，另行复现了两个缺陷。原脚本在严格单栈与网卡能力相反时回车返回 `dual`。旧调整只写入原始参数后中断时，后续操作无法确认记录归属。

### Ubuntu 云镜像与依赖

依赖齐全的系统直接运行安装器，缺少依赖时只向 APT 指定缺失的软件包。APT 索引锁最多重试 12 次，每次等待 5 秒，dpkg 的锁等待另设 60 秒。仓库签名等其他错误直接返回。通过临时 Bash 函数模拟锁占用、等待后成功、持续占用、非锁错误和无需安装的情况。使用 [needrestart 的列表模式](https://manpages.ubuntu.com/manpages/noble/man1/needrestart.1.html) 作为这次包管理操作的环境默认值，保留已有的显式设置。软件包自身的维护脚本和系统策略仍由发行版管理。

网络诊断只读取 systemd 提供的单元状态与单调时钟时间。覆盖 Ubuntu 常用的两种网络管理后端、ifupdown、任务超时、单元缺失和空时间戳。VPN 安装与内核试启动的适用范围不同。22.04 可用系统内核的 BBR，自动另装内核仍受[平台与引导检查](docs/advanced.md#tcp-拥塞控制)限制。

### 升级前的出口检查

当前策略、覆盖选项、检测到的能力、未确认的能力、实际可用交集、阻止原因和重新选择要求都来自 `egress_plan`。覆盖三种已有策略、新装、旧版缺失字段、双栈、两种单栈、无路由、工具缺失与权限不足。自动证书、自备证书、自定义协议、预览、显式覆盖和非交互均有测试。

真实伪终端使用 `script`。在临时网络命名空间中分别只配置相反地址族或不配置出口，测试默认回车、主动取消、非交互、预览、指定协议与不满足条件的显式覆盖。对比配置指针、服务文件、节点和订阅身份、证书、核心与 Web 服务 PID、UFW 文件、TCP 算法、两项 UDP 实时值。核验无暂存目录和待恢复事务。UFW 未启用时，放行命令另由单元测试核对。

### UDP 调整与回滚

- 使用临时 proc 目录及独立进程注入 16 个中断点。包括原值写入前后、持久化文件发布前后、两项参数分别写入前后、整体核验后、提交前后、恢复每个参数后、移除配置前后和清理记录前。提交记录直接成为长期状态，提交后没有独立的临时日志要删除。
- 临时目录测试还包括再次中断恢复、模拟换启动标识、磁盘不足、只读、权限不足、手工修改实时值、文件被改动或删除、记录损坏、v2.1.0 格式以及同名文件在发布瞬间出现。匹配事务标识可避免软件回滚误撤销其他调整。
- Debian 测试机对真实内核参数分别执行 16 次 SIGKILL。独立测试锁竞争、六种只读查询、重复应用与恢复、未完成调整后两种安装参数、卸载和重装。只写完配置时强杀后重启该测试机，确认系统加载了两项上限，再恢复到原值。另在软件升级只改完第一项参数时强杀并核验联合恢复。
- 完整的服务替换故障套件沿用下方 v2.1.0 场景。注入异常是对候选进程和临时路径的受控操作。未在宿主机或生产服务器调整 sysctl、网卡或内核。

### 多设备与测速

设置 `SB`、`CADDY`、`MIHOMO`、`OPENSSL`，运行 `python3 -B tests/device_health.py`。在环回上生成临时密钥和 IPv4 出口精简订阅，用三个独立 Mihomo 1.19.35 实例共享节点，开启统一延迟，分别测试订阅原值和同时开启全局及 DNS IPv6。替换测速网址和 DoH 端点为本地服务，不启用 TUN。每种模式 3 个客户端 × 4 个协议 × 10 轮成功，各在中间插入 1 轮由测试站主动关闭 HTTPS 请求，12 次都写入零延迟历史，恢复后继续通过。两种模式只观察到服务端 DoH 收到测速域名查询。测试覆盖新连接的 URLTest，不代表常驻隧道、不同运营商、真实手机或目标网站。

[Mihomo 的 URLTest](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/adapter.go#L166-L282) 会检查 HTTPS 请求，统一延迟模式下第二次请求成功时只计其耗时。零值无法指出在哪个阶段失败。`max-failed-times` 是[代理组拨号失败后触发健康检查的阈值](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outboundgroup/groupbase.go#L265-L304)，不保证两个测速周期后才切换。

### 复现实验

按下方[隔离机说明](#隔离机复现)准备一次性 Ubuntu 或 Debian 客户机，以 v2.1.0 安装 `onevpn.test` 完整模式。只在该客户机进入本版源码目录，使用 root 执行。下列操作包括中断服务、修改内核参数和卸载测试实例。

```bash
python3 -B -m unittest discover -s tests -v
python3 -B build.py OneVPN.sh
bash -n OneVPN.sh
bash -n install.sh
bash OneVPN.sh --version
bash OneVPN.sh --plan
python3 -B tests/egress_vm.py --disposable-qemu
bash OneVPN.sh --cache /root/cache --no-bbr
python3 -B tests/udp_vm.py --disposable-qemu
python3 -B tests/upgrade_vm.py --disposable-qemu
python3 -B tests/deployment_vm.py --disposable-qemu
```

跨重启场景分别使用 `udp_vm.py` 与 `deployment_vm.py`。每次只选一个脚本，在 `--disposable-qemu` 后加 `stage-boot`。重启这台测试机，恢复临时网卡和本地域名映射，待 systemd 完成启动后对同一脚本执行 `verify-boot`。关闭隔离机前恢复上限。网络实验环境、运行器、统计方法与[长时间实验报告](docs/performance-v2.1.1.md)单独记录。

## v2.1.0 验收

以 v2.0.1 的 `efe0502` 为基线。Windows 原有 87 项通过。Linux 开启 BBR 后复现 UFW 用例多收到一次 `modinfo` 的错误，86 项通过、1 项失败。隔离内核建议、系统观察和候选目录后继续逐条比对 UFW 命令和端口。另复现了以下行为。

- 双栈配置只生成两个 IPv4 DoH 服务器。
- Debian 上完整安装预览 12 个节点，同参数交互升级回车实际只剩 4 个。
- 在临时目录给第二个包注入失败，旧安装器已覆盖第一个程序。

| 本次验证 | 环境与结果 |
| --- | --- |
| 单元与本地组件 | 原有 87 项，新增 27 项。Windows Python 3.9.25、3.14 和 Debian 12 Python 3.11.2 各通过 114 项。覆盖启动保护、BBR 版本证据缺失、双栈生成、默认保留、权限不足、容器、只读、配置冲突、半途写入失败、重复恢复和计数重置 |
| Windows 回环 | sing-box 1.14.10、Caddy 2.11.9、Mihomo 1.19.35、FlClash 0.9.7 的 Concord 核心。最终 21 组命令通过，含可选窗口订阅与原始订阅的真实互通。曾遇到一次 Windows 回环监听启动超时，调整端口选择以避开常用临时端口范围后重跑。运行 smoke、routing、selection、URI、兼容订阅、小火箭 YAML 和本地 Pebble / lego 证书测试。路由使用缓存的规则快照，涵盖 Steam、LAN、国内外 DNS、规则更新失败和节点域名启动解析 |
| DoH 故障 | 在仅有环回的网络命名空间中，让真实 sing-box 和 Mihomo 访问四个 IPv4 / IPv6 测试 HTTPS 端点。双侧可用、单侧全部报错、主服务商 503、超时、备用仅一侧可用、全失败和恢复均符合预期。服务端双主超时后约 2 秒恢复，单栈另验证域名、字面 IP、映射 IPv4 和内网拒绝。客户端只替换上游端点及本地代理目标 |
| 升级 | Debian 12.15、systemd 252、QEMU / WHPX，使用临时证书、自定义订阅端口和本地校验包。v2.0.1 完整模式升级保留 12 个节点。全量、旧精简、新精简、自定义均比对 `--plan`、真实伪终端回车和非交互升级，核验凭据、证书来源、端口和出口不变 |
| 事务 | 真实 systemd、Caddy、sing-box 和 HTTPS。覆盖下载中断、错误摘要、无效配置、不兼容程序、两个服务分别启动失败、systemd 操作失败、订阅正文错误、ENOSPC、SIGKILL、回滚自检失败、连续升级、成功后再失败、链接和全部凭据轮换后再失败。每次比对文件摘要、权限、配置指针、UDP 参数和真实服务检查 |
| 重启恢复 | 在隔离机阻止即时恢复，切换后强制终止安装器，保留未提交记录，重启该虚拟机。开机恢复完成后重新比对文件、上限和旧服务自检 |
| 性能 | 另一个独立 Debian 虚拟机运行 [封闭网络对照实验](docs/performance-v2.1.0.md)。使用真实代理核心与本地流量，所有限速和丢包只加在隔离 veth 上 |

**边界。** 下载中断和 ENOSPC 由候选进程中的测试钩子注入，分别写入部分文件、在实际替换部分文件后抛出系统错误。未填满宿主磁盘。启动失败由测试版程序包装器返回非零，订阅错误通过不匹配的预期正文触发真实 TLS 自检。回滚自检异常显式报错并保留事务，恢复程序重试后再次独立核验。强制终止测试会等待回滚持有的锁释放后再核对完整状态。未模拟磁盘损坏、真实掉电、外部 ACME 机构、生产网络、iOS / Android 真机、arm64 或真实 BBRv3 换核。内核保护用例使用临时文件及模拟系统调用。

### 恢复中断的更新

程序和校验戳、Python 模块、CLI、受管 unit、当前配置目录及本次申请的 UDP 调整共同提交。安装器在替换前用候选程序校验配置，在各目标文件系统准备私有备份和临时文件，用同一把锁和持久化记录控制逐文件原子替换。服务、端口归属、TLS、订阅正文、无效令牌、定时器和启用状态通过后才删除未提交记录。回滚用恢复后的程序重新加载、启动并自检。平时只保留当前配置，凭据撤销后没有可供下一次普通更新回滚的旧身份。续期只切换配置。待确认的内核试启动阻止软件升级。

v2.1.0 的恢复服务只在事务期间启用，等待安装锁，进程中断后或下次启动时检查待恢复记录。系统依赖包、已签发证书、ACME 账户、UFW 和云安全组及独立的内核事务均在范围外。v2.2.0 额外纳入本次安装管理的 UFW 与 HY2 转发规则。普通升级失败不换核，不重启主机。

若提示联合回滚失败，保留 `/var/lib/onevpn/.transaction`、`set-*` 及各目录里的 `.onevpn-swap-*`。先核对空间、服务、占用端口和外部文件变动。排除故障后可按以下顺序重试。不要公开配置、私钥或原始错误日志。

如果明确提示回滚目标证书已过期，请按[证书恢复步骤](docs/advanced.md#证书常见问题)修复验证条件，再用 `sudo onevpn renew` 或新版安装器处理。普通恢复服务不会主动向签发机构申请证书。

```bash
sudo journalctl -u onevpn-recover.service -u onevpn-core -u onevpn-web -n 80
sudo systemctl restart onevpn-recover.service
sudo journalctl -u onevpn-recover.service -n 15
sudo onevpn check
```

若自动恢复已完成，临时服务会被清理。遇到备份损坏或外部修改冲突，请核对私有备份，避免手动将 current 指向已撤销的凭据。

### 隔离机复现

仅在可丢弃的 QEMU Debian 或 Ubuntu 虚拟机中运行以下测试。准备 `onevpn.test` 的临时证书和私钥，加入虚拟机信任库并将该名称解析到环回。准备 `/root/cache` 中对应架构的三个校验包。启用测试用的双栈虚拟出口，禁止外网。通过 v2.0.1 的 `OneVPN.sh --mode full --port web=7443 --host onevpn.test --cert /root/lab.crt --key /root/lab.key --cache /root/cache --bbr system` 安装。切到本版源码目录，重新运行安装包后执行下列命令。故障测试会替换虚拟机内受管文件并轮换测试凭据。

```bash
sudo bash OneVPN.sh --cache /root/cache --no-bbr
sudo unshare -n sh -c 'ip link set lo up && SB=/opt/onevpn/bin/sing-box python3 -B tests/dns_failover.py'
sudo python3 -B tests/upgrade_vm.py --disposable-qemu
sudo python3 -B tests/deployment_vm.py --disposable-qemu
```

重启恢复单独验证。在同一隔离机执行 `tests/deployment_vm.py --disposable-qemu stage-boot` 后只重启测试机，等恢复服务退出后使用 `verify-boot` 代替 `stage-boot`。本测试需要以 root 通过 Python 运行。

## 历史测试记录

下表和后续历史版本小节记录 v2.0.1 及更早版本的验证，包含以前的外网和内核试验。当前版本重新执行的项目以上面的验收记录为准。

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

分流测试先下载 GeoSite 和 GeoIP 的中国规则快照。离线测试时，可设置 `MRS_DIR` 指向包含 `geosite.mrs`、`gfw.mrs` 和 `geoip.mrs` 的目录。后续仅使用回环端口、临时证书和本地测试节点。测试保留 DNS 的出口选择，使用本地 DoH 服务器记录查询。GeoIP 命中后交给本地测试节点，以免向真实目标 IP 发起连接。规则更新间隔从正式配置的 86400 秒缩短到 2 秒，模拟首次下载和已有缓存时的 HTTP 503。单元测试另外验证正式配置的 24 小时间隔。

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
5. 客户端刷新完整或兼容订阅，选择「规则」和「稳定优先」，确认 `onevpn-ads`、`onevpn-geosite-cn`、`onevpn-geoip-cn` 三个规则集均有内容。在连接记录中检查百度走 DIRECT，Google 走 OneVPN。
6. 在 iPhone 的 Safari 打开同一个主链接并点击导入，确认应用使用新配置，检查节点、OneVPN 测速组和国内外连接记录。不要把个人订阅链接粘贴到公开的在线测试工具。
7. 重新打开 Steam，浏览商店和社区并开始一次游戏下载。检查客户端连接记录，商店和社区应走 OneVPN，下载服务器应走 DIRECT。
8. 切换安装模式后，使用 `sudo onevpn ports` 查看新清单，并用 `sudo ss -lntup` 检查监听进程。确认停用端口不再由 OneVPN 占用。核对云安全组和 UFW 的放行规则。
