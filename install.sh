#!/usr/bin/env bash
# OneVPN | Run this file locally or stream it into Bash. Keep the terminal for setup.
set -euo pipefail
umask 077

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

onevpn_start() {
    local wanted='958e98bfff4e50d0aae0554e4f4a0221a10f9e7cb7c3b49a2b54efbf4ea0f5d1'
    local url='https://github.com/GuyueHermit/OneVPN/releases/download/v2.7.1/OneVPN.sh'
    local mirror='https://raw.githubusercontent.com/GuyueHermit/OneVPN/v2.7.1/OneVPN.sh'
    local file='' script_dir='' preview=0
    local -a run=(bash)
    onevpn_options "$@" || return $?
    if (( EUID != 0 && ! preview )); then
        if ! command -v sudo >/dev/null; then
            echo '请用 root 账号登录服务器，再运行同一条命令。' >&2
            return 1
        fi
        run=(sudo -- bash)
    fi
    if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
        script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
        if [[ -f "$script_dir/OneVPN.sh" ]]; then
            file="$script_dir/OneVPN.sh"
        fi
    fi
    if [[ -z "$file" ]]; then
        echo '正在下载 OneVPN 安装程序…'
        ONEVPN_TMP=$(mktemp /tmp/onevpn-install.XXXXXXXX)
        trap 'rm -f -- "$ONEVPN_TMP"' EXIT
        file="$ONEVPN_TMP"
        local -a fetch=(curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 90)
        if ! "${fetch[@]}" "$url" -o "$file" && ! "${fetch[@]}" "$mirror" -o "$file"; then
            echo '无法从 GitHub 下载安装程序，请检查服务器网络后重试。' >&2
            return 1
        fi
    fi
    if ! printf '%s  %s\n' "$wanted" "$file" | sha256sum --check --status -; then
        echo '安装文件不完整或版本不匹配，已安全停止。请重新下载。' >&2
        return 1
    fi
    if [[ -t 0 ]] || (( preview )); then
        "${run[@]}" "$file" "$@"
    elif ( : </dev/tty ) 2>/dev/null; then
        "${run[@]}" "$file" "$@" </dev/tty
    else
        "${run[@]}" "$file" "$@" </dev/null
    fi
}

onevpn_start "$@"
