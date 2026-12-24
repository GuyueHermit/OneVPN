#!/usr/bin/env bash
# OneVPN · Debian 12+ / Ubuntu 22.04+ · x86_64 / arm64
# The standalone installer is built from this local bootstrap and the Python modules.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
preview=0
for opt in "$@"; do
    case "$opt" in --version|--plan|--help|-h) preview=1 ;; esac
done
if (( ! preview )); then
    if (( EUID != 0 )); then
        echo "请使用 sudo bash OneVPN.sh，或在 root 终端执行。" >&2
        exit 1
    fi
    if [[ ! -d /run/systemd/system ]] || ! command -v apt-get >/dev/null; then
        echo "需要使用 systemd 的 Debian 12+ 或 Ubuntu 22.04+ 服务器。" >&2
        exit 1
    fi
    if [[ ! -x /usr/bin/python3 ]] || ! /usr/bin/python3 -EsB -c 'import yaml' 2>/dev/null ||
        [[ ! -x /usr/bin/curl || ! -x /usr/bin/openssl || ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        echo "正在通过系统软件源安装依赖…"
        (umask 022
         export DEBIAN_FRONTEND=noninteractive
         apt-get update
         apt-get install -y --no-install-recommends python3 python3-yaml curl openssl ca-certificates)
    fi
fi
if ! /usr/bin/python3 -EsB -c 'import sys; assert sys.version_info >= (3, 9)' 2>/dev/null; then
    echo "需要 Python 3.9 或更高版本。" >&2
    exit 1
fi
src=$(cd -- "$(dirname -- "$0")" && pwd -P)
# BUNDLE_MODULES
/usr/bin/python3 -EsB "$src/onevpn.py" install "$@"
