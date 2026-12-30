#!/usr/bin/env bash
# OneVPN · Debian 12+ / Ubuntu 22.04+ · x86_64 / arm64
# The standalone installer is built from this local bootstrap and the Python modules.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

# Ubuntu cloud-init and unattended upgrades can still hold APT locks on first login.
# Retry only a busy index lock. Keep the administrator's locks and service policy intact.
onevpn_dependencies() (
    local -a missing=()
    if [[ ! -x /usr/bin/python3 ]]; then
        missing+=(python3 python3-yaml)
    elif ! /usr/bin/python3 -EsB -c 'import yaml' 2>/dev/null; then
        missing+=(python3-yaml)
    fi
    [[ -x /usr/bin/curl ]] || missing+=(curl)
    [[ -x /usr/bin/openssl ]] || missing+=(openssl)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || missing+=(ca-certificates)
    (( ${#missing[@]} )) || return 0

    echo "正在通过系统软件源补齐依赖：${missing[*]}"
    local err attempt
    err=$(mktemp /tmp/onevpn-apt.XXXXXXXX)
    trap 'rm -f -- "$err"' EXIT
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    export NEEDRESTART_MODE="${NEEDRESTART_MODE:-l}"
    umask 022
    for ((attempt=0; ; attempt++)); do
        if apt-get update 2>"$err"; then
            cat "$err" >&2
            break
        fi
        if (( attempt >= 12 )) || ! grep -Eq '(Could not get lock|Unable to lock directory) /var/lib/apt/lists' "$err"; then
            cat "$err" >&2
            return 1
        fi
        if (( attempt == 0 )); then echo "系统正在更新软件索引，最多等待 60 秒。"; fi
        sleep 5
    done
    apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends "${missing[@]}"
)

preview=0
# Keep the pre-elevation grammar in sync with the install subparser.
onevpn_options() {
    while (( $# )); do
        case "$1" in
            --version|--plan|--help|-h) preview=1 ;;
            --accept-tos|--acme|--naive|--no-naive|--clear-allowlist|--no-hy2-hop|--no-http3|--ufw|--enable-ufw|--no-ufw|--no-bbr|--udp-tuning|--no-udp-tuning) ;;
            --host|--email|--cert|--key|--mode|--health-check|--probe|--client-ipv6|--hy2-client|--ads|--allow-domain|--remove-domain|--only|--port|--hy2-hop|--egress|--bbr|--cache)
                if (( $# < 2 )) || [[ "$2" == -* || -z "$2" ]]; then
                    echo "安装选项缺少参数，请运行 --help。" >&2
                    return 2
                fi
                shift ;;
            --host=?*|--email=?*|--cert=?*|--key=?*|--mode=?*|--health-check=?*|--probe=?*|--client-ipv6=?*|--hy2-client=?*|--ads=?*|--allow-domain=?*|--remove-domain=?*|--only=?*|--port=?*|--hy2-hop=?*|--egress=?*|--bbr=?*|--cache=?*) ;;
            *) echo "安装参数无效，请使用完整选项名并核对 --help。" >&2; return 2 ;;
        esac
        shift
    done
}
onevpn_options "$@"
if (( ! preview )); then
    if (( EUID != 0 )); then
        echo "请使用 sudo bash OneVPN.sh，或在 root 终端执行。" >&2
        exit 1
    fi
    if [[ ! -d /run/systemd/system ]] || ! command -v apt-get >/dev/null; then
        echo "需要使用 systemd 的 Debian 12+ 或 Ubuntu 22.04+ 服务器。" >&2
        exit 1
    fi
    onevpn_dependencies
fi
if ! /usr/bin/python3 -EsB -c 'import sys; assert sys.version_info >= (3, 9)' 2>/dev/null; then
    echo "需要 Python 3.9 或更高版本。" >&2
    exit 1
fi
src=$(cd -- "$(dirname -- "$0")" && pwd -P)
# BUNDLE_MODULES
/usr/bin/python3 -EsB "$src/onevpn.py" install "$@"
