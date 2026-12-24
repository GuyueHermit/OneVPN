**OneVPN 是一个帮你在自己的 VPS 上一键搭建个人代理的脚本。** 登录 Ubuntu 或 Debian 服务器，粘贴一条命令，按提示确认地址和证书。脚本会安装代理服务、生成密钥和私密订阅链接。把链接导入手机或电脑上的 Clash Verge Rev、FlClash 或 Shadowrocket 就能用，无需手写配置文件。

## 安装或升级

准备有公网 IPv4 或域名的 VPS，确保可以管理服务器和云安全组。在服务器 SSH 终端执行以下命令。

```bash
curl -fsSL https://raw.githubusercontent.com/GuyueHermit/OneVPN/v2.2.0/install.sh | bash
```

**第一次安装**可回车选推荐模式。按提示放行实际端口，导入私密链接，在客户端选「规则」和「稳定优先」。订阅中有访问凭据，请勿公开分享。详见[五步安装说明](https://github.com/GuyueHermit/OneVPN/blob/v2.2.0/README.md#安装)。

**已有服务器**回车保留原来的协议、可用端口和身份。代理和订阅服务会短暂重启。完成后刷新原订阅即可。如果客户端记住了旧选项，请在 OneVPN 组中手动选择「稳定优先」。希望改用七协议时运行 `sudo onevpn install --mode recommended`，再核对新增端口。

## 新功能

- **推荐模式**提供 VLESS REALITY Vision、Hysteria 2、Trojan TLS、AnyTLS、TUIC v5、Snell v6 和 Shadowsocks 2022。精简和自定义仍可选，原完整模式可用 `--mode full` 启用。
- **稳定优先**按顺序选取可用节点，优先 REALITY 和 Hysteria 2。各设备独立判断，保留按延迟自动优选和手动固定。切换后已有连接可能需要重连。
- **端口管理**为新节点随机分配端口，订阅和 HY2 优先各自使用 TCP、UDP 443。端口保存后重启沿用。可选的 [HY2 端口跳跃](https://github.com/GuyueHermit/OneVPN/blob/v2.2.0/README.md#可选的-hysteria-2-端口跳跃)默认关闭，需要 nftables 和云安全组配合。兼容与小火箭配置继续使用固定端口。
- **独立设备订阅**用 `sudo onevpn device add phone` 单独发放，以后可以只撤销这台设备。推荐模式下独立订阅支持 5 个节点。Snell、SS 2022 和 OpenVPN 只随主订阅提供。支持单节点凭据轮换。

## 可靠性与兼容性

合入原计划的 v2.1.1 修复，无单独的 v2.1.1 版本。升级预览和执行共用出口判断。原单栈不可用时，回车保留原限制并停止升级。独立 UDP 调整中断后可识别并恢复，遇到无法核对的外部修改会保留现场。Ubuntu 安装按需补齐依赖，增加 APT 锁等待和开机网络等待诊断。

Ubuntu 22.04、24.04、26.04 和 26.10 的 x86_64 隔离系统分别通过 158 项测试。另验实际升级、全新安装、设备撤销、端口跳跃、失败回滚和 24 组 Windows 客户端及证书命令。小火箭验证覆盖 YAML 兼容性，未在 iOS 真机测试。详见[验收记录](https://github.com/GuyueHermit/OneVPN/blob/v2.2.0/TESTING.md#v220-验收)。网络性能建议沿用[此前的实验汇总](https://github.com/GuyueHermit/OneVPN/blob/v2.2.0/PERFORMANCE.md)，本版没有追加长测。

## 下载和校验

[OneVPN.sh](https://github.com/GuyueHermit/OneVPN/releases/download/v2.2.0/OneVPN.sh) 为单文件安装包，入口自动校验。手动下载可用 [SHA256SUMS](https://github.com/GuyueHermit/OneVPN/releases/download/v2.2.0/SHA256SUMS) 核对。

```text
57f322ded7a8a482d79c7f6a9190cd7ecd0f1dea2f8f5e57f0ea7ea2fbf6df67  OneVPN.sh
```
