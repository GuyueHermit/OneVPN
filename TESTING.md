# OneVPN 测试说明

## v2.8.4 验证入口

[本版修复、升级与验证范围](docs/v2.8.4.md)。**本版验证范围为 Windows 离线单元测试与本地发布文件校验；lego 的真实 ARI 查询、限流响应与 160 小时 IP 证书续期，以及真实 Linux 的普通账户权限位验收，未在本轮执行；Linux 服务端、QEMU 客机和真机端到端测试也未在本轮执行，发布前仍需确认。** 运行 engine 时，hysteria 和 xray 与 sing-box 放在同一目录，使用下方依赖准备命令会自动下载、校验并解包。两套内核分别用主订阅和独立设备订阅测试推荐线路的 TCP、UDP、证书校验、分流和故障切换。

### v2.7.1 历史记录

[逐项结果和限制](docs/v2.7.1/acceptance.md) · [升级与回退](docs/v2.7.1/release.md) · [OneClash 联调](docs/v2.7.1/interop.md) · [Android 系统 VPN](docs/v2.7.1/android.md) · [IPv6 迁移和 DNS 测试](docs/v2.7.1/ipv6.md) · [门户对照](docs/v2.7.1/portal.md) · [选线和应用实测](docs/v2.7.1/selection.md) · [长稳记录](docs/v2.7.1/endurance.md)

GitHub Actions 覆盖快检、浏览器和回环内核。**发布前另查 11 个高优先级回归、真实服务和防火墙、跨版本迁移、换证与停用、异常重启以及长测数据。** 需要特权、重启、专用客户端或固定网络的测试独立报告。只通过 CI 不能证明这些项目已验证。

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

[工作流](.github/workflows/verify.yml) 在推送和拉取请求上先执行快检，再并行运行以下两组。Linux amd64、Python 3.12 依赖及 wheel 摘要见 [browser-requirements.txt](tests/browser-requirements.txt)。浏览器修订版由 Playwright 固定。Linux amd64 和 arm64 的内核、Caddy 及四份 MRS 规则的来源与校验值见 [dependencies.py](tests/dependencies.py)、[release.py](release.py) 和 [rules.sha256](tests/rules.sha256)。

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

还可运行 `python tests/portal_wait.py`，三种浏览器同时向同一个缓存请求相同构建，使用真实的 95、105、175 秒准备时间。内存检查需在隔离环境另装 psutil，再运行 `python tests/portal_memory.py`。对照方法、内存边界与数据见[门户实测](docs/v2.7.1/portal.md)。

`engine` 必须在只有 `lo` 且 IPv4、IPv6 回环均可用的 Linux 网络空间内执行。使用上述工作流中的无网络、无额外权限容器，或在隔离客机内创建网络命名空间，开启回环后再由普通用户执行以下命令。不要在生产机上禁用接口。

```bash
python tests/verify.py engine --json "$out/engine.json"
```

Mihomo 和 Concord 分别加载真实订阅，执行 `smoke --wildcard`、`smoke --device`、`selection`、`failover --quick`、`routing --snapshot`、`rule_mirror` 和 `cold_rules --snapshot`。另以 Mihomo 执行 `dns_failover`，共 15 项。`--quick` 只验证行为，不能用来报告默认探测周期下的恢复耗时。

每个身份只有 `clash.yaml`。在同一隔离环境中，可用 `python tests/smoke.py --shadowrocket --ip --recommended --naive` 检查 Shadowrocket 请求头收到的订阅。脚本逐字节核对通用 YAML，再交给实际代理内核。浏览器检查唤起链接、复制和无脚本交互。以上均不能代替 iPhone 或 iPad 真机导入。9 个退役地址见[反向测试清单](tests/subscription_paths.py)。升级测试要求主账号及独立设备请求这些地址均为 404。

用 [rule_mirror.py](tests/rule_mirror.py) 分别检查两套内核读取订阅域名下的规则。装好推荐模式、自备证书和独立测试设备后，可用 [rule_host_vm.py](tests/rule_host_vm.py) 复测实际 Caddy、systemd 套接字和下载工作进程。用 `--disposable-qemu --snapshot 目录` 指定离线样本。目录包含 `geoip-cn`、`geosite-cn`、`geosite-gfw`、`geosite-category-ads` 各自的 `.mrs` 和 `.list`。只对上游地址作测试替换，分别检查主账号、设备、两种响应格式、并发、条件请求、失败重试与跳转拒绝。

分流测试先让本地规则源返回 503，验证冷启动行为，再恢复下载。文件校验通过后，还需在回环控制接口核对各规则集已装载。每条策略请求只发一次。广告拦截还须取得该次请求对应的规则名与 REJECT 日志。测试使用临时密钥，生产配置不开放此测试接口。

### 候选发布前

**下列特权测试只在专用、可销毁的 QEMU 客机内运行。** 需要 Linux、systemd、主机名 `onevpn-lab`、QEMU DMI、root 和 `/root/lab.crt`。使用仅在客机受信任的临时 CA，`onevpn.test` 等实验域名解析回本机。准备独立控制台、快照、测试路由和 SSH 放行规则。`/root/cache` 预放 [release.py](release.py) 固定的三个工具归档，另需 UFW、nftables、iproute2、util-linux、OpenSSL、PyYAML 和客户端内核。签发测试另用隔离 Pebble，禁止把这些检查接到不受信任的 PR 或真实服务器。

客机装好新版并添加至少一台独立设备后，还能单独运行 `python3 -B tests/subscription_paths.py --disposable-qemu`。脚本核对每个身份的 CLI 只返回一条订阅地址，检查各身份的配置彼此不同、导入页和配置都没有泄露其他设备的令牌。每个身份发出 60 个请求，覆盖 10 个文件名、3 种请求头以及 GET 和 HEAD。

运行时不要启用 Python 的 `-O` 优化。入口为 `python3 -B tests/verify.py vm --disposable-qemu --case 名称 -- 参数`，无额外参数时可省略末尾 `--`。各脚本的初始状态不同，逐项使用匹配快照。参数和操作顺序见[本版验收表](docs/v2.7.1/acceptance.md)和[原有客机流程](docs/v2.7.0/acceptance.md)。

| 客机起点 | `--case` | 主要检查 |
| --- | --- | --- |
| 全新或可重新安装 | `patch` | ACME、UFW 和卸载 |
| 完整模式，已启用和托管 UFW | `transports -- native-ufw` | 核对两种原生 UDP 放行归属，再实连 WireGuard 和 OpenVPN |
| 已安装、无托管 UFW 和跳跃 | `capacity` | 32 台设备与超限拒绝 |
| 已安装、有测试双栈 | `upgrade` | 交互和非交互安装、调参和出口切换 |
| 已安装的推荐配置 | `deployment`、`recovery`、`doctor`、`identity`、`naive`、`ports` | 事务回滚、证书故障、凭据、诊断、旧身份和新连接 |
| 已启用 UFW、8 端口跳跃和独立设备 | `network`、`changes`、`removal` | 实际转发、受管规则偏移、跨重启恢复、卸载中断 |
| 装有完整模式、无托管 UFW 的双栈测试机 | `transports -- full`、`transports -- native` | 隔离回环测试通用配置的全部节点和不同客户端请求头，原生 WireGuard 和 OpenVPN 两种地址族实连 |
| 双栈或 UDP 专用快照 | `egress`、`udp` | 出口和内核调参事务 |
| 指定旧版或待测版 | `migration`、`downgrade` | 从旧版升级和主动降级分别观察 |
| 受控门户、有独立设备且空缓存 | `portal`、`portal -- --pressure`、`portal -- --slow` | 55 个包、配额、并发、慢读和慢上游 |
| 已启用 WG、HY2、OpenVPN 和 HTTPS，无独立设备 | `priority`、`integrity`、`integrity -- --burst` | P1 对照、只读查询、文件和快速重启 |
| 已启用 WG 和 HY2 跳跃，实验 CA 和私钥在本机 | `revocation` | TLS 过期、续签失败、旧设备拒绝和保留设备连接 |
| 推荐模式、有独立设备和本地规则样本 | `rule_host -- --snapshot 目录` | 同一身份的两种规则格式和跨身份隔离 |
| 无 OneVPN 安装、有双栈防火墙和独立测试网卡 | `firewall` | UFW 规则缺失与端口交接 |
| UFW 未启用、允许独立 SSH 登录的专用测试机 | `firewall_activation` | 启用、回退及卸载。每个阶段须从新的 SSH 连接单独运行 |
| 具备实验 CA 和两个内核 | `udp_routing`、`udp_routing -- --burst` | 独立网络空间内按标签和规则日志核对路径 |
| 启用 Naive，无独立设备 | `health -- --repeat 20` | 分设备数统计激活、回滚耗时和连接数 |
| 已安装、无托管 UFW 和跳跃，UDP 未调优，带 `/root/.onevpn-lab` 标记 | `retry` | 切换配置后强制中断，连续两次恢复失败，解除故障后再核对配置及系统参数 |
| 启用 OpenVPN，已有独立设备，实验 HTTPS 证书覆盖 `onevpn.test` 和 `alt.onevpn.test` | `openvpn` | 分别缩短 CA、服务端和客户端证书，叠加模拟签发失败、恢复、改名 |
| 同时启用 HY2、HTTPS，有实验地址和证书 | `measurement` | 检查直出、门户下载和代理下载对照 |
| 专用 GRUB 快照，离线固定签名包与控制台 | `kernel` | 仅在可丢弃的内核测试机上检查试启动和回退 |
| 内核、tc、wsproto 和 h11 固定版本 | `application` | 单次应用会话实验，参数见[脚本](tests/application_vm.py) |
| 推荐配置、IPv4 出口、HY2 跳跃、无独立设备 | `endurance` | 持续请求以及单独发起的维护事件 |
| 连续观察，不同故障分别计时 | `soak` | 默认 86400 秒，`--output` 指向新的 JSONL 文件 |

`firewall_activation` 只在可丢弃且使用独立 SSH 连接的虚拟机内运行。每次从新 SSH 会话运行 `python3 -B tests/firewall_activation_vm.py --disposable-qemu 阶段名`，依次执行 `start`、`suspend`、`interrupt`、`timeout`、`open`、`confirm`、`filter`、`remove`。`start` 用伪终端实测回车跳过、同意开启和手动回退，`suspend` 挂起终端进程，检查独立服务仍能完成设置。`interrupt` 在 UFW 开启后立即强制终止进程，`timeout` 用 pidfd 锁定实验设置服务并挂起，等待 systemd 超时回收。测试真实超时或重启另用一轮 `open`，随后执行 `expired`，再从 `open` 继续。最后一阶段会卸载实验环境中的 OneVPN，请再用新连接核对 SSH 仍可登录。

在实验客机上复测 `identity` 前，先核对推荐模式、测试证书和本机接收端 `192.0.2.18/32`。IPv6 收包测试还需要 `2001:db8:ab::1/128`。仅在这台隔离客机内准备虚拟地址和测试路由。重启后要重新核对，缺少地址会导致接收端无法绑定。测试 WireGuard 还要确认客机有默认路由，独立实验网无需连接公网。

要在两种内核上逐一核对主账号与独立设备的新连接，可先运行 `python3 -B tests/verify.py vm --disposable-qemu --case identity`，再追加 `-- --concord` 运行一次。两种客户端用各自的命令和本地证书校验参数，不会跳过 TLS 验证。

例如，`python3 -B tests/verify.py vm --disposable-qemu --case deployment` 不带子参数时运行整套回滚、重复安装、轮换及命令检查。只验证某项故障时，在命令末尾添加 `-- subscription` 或 `-- kill`。重复安装随整套测试运行。

跨重启示例使用测试机内的已安装实例。第一次命令结束后通过控制台只重启该客机，确认启动 ID 已改变，再运行第二条。替换 `policy` 为 `link` 或 `challenge`、替换 `hop-first` 为 `recover-first` 可以覆盖另外五种顺序。

```bash
python3 -B tests/verify.py vm --disposable-qemu --case changes -- stage policy hop-first
# 在该客机下一次启动后运行
python3 -B tests/verify.py vm --disposable-qemu --case changes -- verify
```

### 高优先级回归

准备互相独立的旧版与待测版快照，用同一份 [priority_vm.py](tests/priority_vm.py) 分别运行。旧版目录只复制这份脚本，使用该目录内的模块和已安装的旧版服务。测试 CA 文件名为 `/root/ca.key` 和 `/root/ca.crt`，叶证书为 `/root/lab.crt` 和 `/root/lab.key`，UFW 这一项用固定的命令响应复现。实际开启 UFW 的验证另在 `firewall` 中运行，保留测试 SSH 和人工规则。检查逐项 PASS 或 FAIL、最后的 COMPLETE 计数及退出码。缺少前置条件或异常退出不能计入旧版复现。

```bash
python3 -B tests/priority_vm.py --disposable-qemu
```

继续跑真实路径测试。在相应的新快照单独执行 `udp_routing`、`firewall` 和 `revocation`。停用设备的重启顺序如下，另开一份相同快照，在第一条末尾加 `--after` 复查切换后的中断。

```bash
python3 -B tests/revocation_vm.py --disposable-qemu --stage-boot
# 只重启测试客机，恢复实验路由
python3 -B tests/revocation_vm.py --disposable-qemu --verify-boot
```

### 手动长测与上游复核

```bash
python3 tests/experiment.py manifest --output "$out/manifest.jsonl.gz"
python3 tests/verify.py upstream -- --rules --output "$out/upstream.json"
```

第一条生成完整实验清单，不进行实测。用 `tests/verify.py long -- --disposable-qemu …` 在独立客机中运行，分片、续跑、统计和缺口见[自动选线实验](docs/v2.7.0/selection.md)。第二条读取当前上游发布元数据并检查在线规则，不会批量下载客户端。可追加 `--directory` 复用已有安装包。需要取包核验时逐个平台显式指定，例如 `--platform windows --fetch`。避免在有流量费用的服务器上运行。

### 重建 v2.7.1 实验附件

下载 [OneVPN-v2.7.1-lab.zip](https://github.com/GuyueHermit/OneVPN/releases/download/v2.7.1/OneVPN-v2.7.1-lab.zip)，核对发布页的 SHA-256。在空目录解压，从源码根目录运行。附件内有 `raw`、`results`、工作脚本摘要和内部清单。重建需要完整数据，不能用已筛选的成功行替代。

```bash
(cd "$out/unpacked" && sha256sum -c SHA256SUMS)
python3 -B tests/evidence271.py --input "$out/unpacked/raw" --output "$out/rebuilt.zip"
python3 -B tests/report_figures.py --input "$out/unpacked/results" --output "$out/charts"
cmp "$out/charts/selection.svg" docs/v2.7.1/selection.svg
cmp "$out/charts/endurance.svg" docs/v2.7.1/endurance.svg
```

[图表生成器](tests/report_figures.py)使用附件内的汇总与逐次结果。输出目录须尚不存在。优先比较解压后的报告和数据。相同 Python 和压缩库版本可再逐字节对照 ZIP。长测最短时间和安装器摘要按组固定在 [evidence271.py](tests/evidence271.py)。十二组对照中，`preliminary-8` 是更换字体前的 13 小时观察，`preliminary-9` 和 `preliminary-10` 分别对应大字号换行修正前后的 4 小时复测。`preliminary-11` 对应引入 IPv6 迁移预览的版本，`endurance` 使用将 AnyTLS 纳入推荐组合的发行安装器。九批设备容量数据也各自记录了对应的安装器摘要。附件中的 `workers.json` 对应包含 Trojan 的早期选线与应用恢复实验，10 份文件摘要均可用 `git show b6b6d9d:文件路径 | sha256sum` 在 Linux 上核对。`application_series.py` 与 `experiment.py` 后续改过断点续跑，`smoke.py` 补充了对 Concord 静态提示的检查。打包时按[实验启动时的摘要](tests/workers271.py)核对。单独运行 `focused_report.py` 或 `application_report.py` 分析发布附件时加 `--release`，分析刚用本地脚本运行的新实验时省略此选项。两种模式都拒绝来源不一致的记录。

[新推荐组合的实验](docs/v2.7.1/anytls.md)单独保存在 `raw/anytls-selection` 和 `raw/anytls-applications` 中，摘要见 `results/anytls-workers.json`。九个脚本的摘要可在 [8a97e2e](https://github.com/GuyueHermit/OneVPN/commit/8a97e2e6d96ec17e28056203ccd9585d748c278f) 核对。复核这两组时同时传入 `--recommended --release`。用本地脚本重测时只传 `--recommended`。每个内核按 `--study recommended-fallback` 和 `--study recommended-url-test` 各做 30 次，另用 `application_series.py --repeats 3` 各做 18 次。每组使用单独的 QEMU 客机、`--disposable-qemu`、`--engine MIHOMO` 或 `--engine CONCORD` 以及独立的 `--output` 文件。保留未能启动的尝试。

本次补测分别用 [focused_trials.py](tests/focused_trials.py)、[application_series.py](tests/application_series.py) 和 [endurance_vm.py](tests/endurance_vm.py)。原始选线大矩阵及 v2.7.0 的数据另见[前版记录](docs/v2.7.0/selection.md)。

### 恢复中断的更新

程序和校验戳、Python 模块、CLI、受管 unit、当前配置目录及本次申请的 UDP 调整共同提交。安装器在替换前用候选程序校验配置，在各目标文件系统准备私有备份和临时文件，用同一把锁和持久化记录控制逐文件原子替换。服务、端口归属、TLS、订阅正文、无效令牌、定时器和启用状态通过后才删除未提交记录。回滚用恢复后的程序重新加载、启动并自检。平时只保留当前配置，凭据撤销后没有可供下一次普通更新回滚的旧身份。续期只切换配置。待确认的内核试启动阻止软件升级。

恢复服务在事务期间启用，等待安装锁，进程中断后或下次启动时检查待恢复记录。受管 UFW 和 HY2 转发规则纳入恢复范围。系统依赖包、已签发证书、ACME 账户、云安全组和单独的内核事务由各自的工具管理。普通升级失败不换核，不重启主机。

若提示联合回滚失败，保留 `/var/lib/onevpn/.transaction`、`set-*` 及各目录里的 `.onevpn-swap-*`。先核对空间、服务、占用端口和外部文件变动。排除故障后可按以下顺序重试。不要公开配置、私钥或原始错误日志。

如果明确提示回滚目标证书已过期，请按[证书恢复步骤](docs/advanced.md#证书常见问题)修复验证条件，再用 `sudo onevpn renew` 或新版安装器处理。普通恢复服务不会主动向签发机构申请证书。

```bash
sudo journalctl -u onevpn-recover.service -u onevpn-core -u onevpn-web -n 80
sudo systemctl restart onevpn-recover.service
sudo journalctl -u onevpn-recover.service -n 15
sudo onevpn check
```

若自动恢复已完成，临时服务会被清理。遇到备份损坏或外部修改冲突，请核对私有备份，避免手动将 current 指向已撤销的凭据。

### 旧版本记录

[v2.6.7 及更早版本的测试记录和命令](https://github.com/GuyueHermit/OneVPN/blob/9577742312f5f60db1a6e1b738c7f38d8d02a863/TESTING.md)与相应版本的源码配套。复测本版请使用上方入口。
