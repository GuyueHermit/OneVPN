# OneVPN 测试说明

## 已验证的范围

| 层次 | 环境 | 结果 |
| --- | --- | --- |
| 配置生成与续期 | Python 3.14、PyYAML 6、OpenSSL | 22 项测试通过，覆盖端口冲突、凭据隔离、节点裁剪、重复部署、安装包校验、定时重试设置、续期后客户端凭据稳定性及独立证书更新等 |
| 自动优选 | Mihomo 1.19.35、两个本地 HTTP 测试节点 | 首先选择低延迟节点 B，B 下线后切到 A，B 恢复后重新切回。每一步都发起新连接并核对实际响应来自哪个节点 |
| 配置加载 | sing-box 1.14.10、Caddy 2.11.9、Mihomo 1.19.35 | 服务端检查通过，完整和兼容订阅均通过 Mihomo 配置测试 |
| 端到端回环 | Windows x86_64，临时证书及随机端口 | 在 localhost 和 127.0.0.1 两种模式下，12 个节点都成功转发 HTTPS，11 个支持 UDP 的节点均通过 UDP 回显测试 |
| 订阅服务 | Caddy + 本地 TLS 客户端 | 三种订阅内容与源文件一致，响应禁止缓存，错误令牌和未公开文件返回 404 |
| 证书流程 | lego 5.10.3、Pebble 2.10.3 测试 CA | 免邮箱模式下，DNS 名称和 IP 均完成 HTTP-01 首次签发、复用和强制续期。4 次签发分别模拟一次备用证书链 404，均在原订单内恢复，主证书链每次仅抓取一次 |
| 单文件安装 | 隔离的 Debian 12 x86_64 虚拟机、systemd、官方 Linux 压缩包、自备测试证书 | 完整部署、自检、启用自启动、重复安装保留链接和密钥、证书不变时免重启、错误证书回滚、两种轮换、切换为两个节点并更换端口、卸载保留私有数据均通过 |

v1.0.1 的改动通过单元测试及本地模拟 CA 验证。v1.0.0 入口在 Debian 12 验证。虚拟机通过本地镜像提供与发布版相同的脚本和压缩包，在伪终端通过 curl 管道启动，验证交互输入、12 个节点、默认自动优选组、启动续期服务、失败重试参数及订阅链接不变。OpenVPN 到期更新通过单元测试和临时 OpenSSL 证书验证，未等待真实证书过期。测试没有使用真实公网服务器、公开证书账户或生产凭据。未实测 ARM64、Ubuntu、云安全组、运营商网络、UFW 改动、原生 WireGuard 与 OpenVPN 客户端。原生配置和 Mihomo 节点共用对应身份。测试没有评估公网速度、封锁情况或长时间运行表现。

## 复现

在项目根目录运行。普通单元测试只需要 Python 3.9+ 和 PyYAML。

```bash
python3 -m unittest discover -s tests -v
python3 build.py OneVPN.sh
bash -n OneVPN.sh
bash OneVPN.sh --plan
```

检查真实内核互通时，需让 `sing-box`、`caddy`、`mihomo`、`openssl` 位于 PATH 中，也可以通过环境变量 `SB`、`CADDY`、`MIHOMO`、`OPENSSL` 提供可执行文件的绝对路径。建议在隔离的测试环境中运行。

```bash
python3 tests/smoke.py
python3 tests/smoke.py --ip
python3 tests/selection.py
```

自动优选测试在本地使用 1 秒探测间隔代替正式配置的 60 秒，测试新连接的实际路径。

互通测试在临时目录生成专用凭据，先检查未修改的生产配置，再启动临时服务。Mihomo 使用测试证书或指纹来验证本地服务。测试路由仅将指定 TEST-NET 目的地址与端口映射到本地 HTTPS 和 UDP 回显服务。客户端的每个本地监听端口分别绑定一个节点，未匹配的连接拒绝转发。WireGuard 端点可能在所有接口短暂监听随机 UDP 端口。测试不会更改系统代理或系统证书库。

可选 ACME 集成测试需要 [Pebble](https://github.com/letsencrypt/pebble/releases/tag/v2.10.3) 和 lego。将可执行文件加入 PATH，或设置 `PEBBLE`、`LEGO` 的绝对路径。测试脚本使用本机临时 CA，不向公网申请真实证书。

```bash
python3 tests/acme.py
```

## 服务器验收

1. 在目标机器上运行 `sudo onevpn check`，确认命令返回成功。该命令用本机回环地址校验证书和订阅，无法确认公网端口是否放行。
2. 从另一台设备通过 `sudo onevpn url` 显示的完整 URL 导入。确认节点数量与安装选项一致。先手动选择 VLESS REALITY，打开一个常用 HTTPS 页面，再换 Hysteria 2 重试。
3. 若 TCP 可用而 QUIC 不通，先检查 UDP 443 和 8443 的云安全组、主机防火墙、NAT 转发和客户端所在网络。
4. 检查 `sudo onevpn status` 和 `sudo systemctl list-timers onevpn-renew.timer`。使用公网 IP 短期证书时，建议同时配置证书到期告警。
