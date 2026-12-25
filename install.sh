#!/usr/bin/env bash
# OneVPN | Run this file locally or stream it into Bash. Keep the terminal for setup.
set -euo pipefail
umask 077

onevpn_start() {
    local wanted='c86e830d986768759830c776dfad9bf44064b7d18952a60e7afd32ab5f2e884a'
    local url='https://github.com/GuyueHermit/OneVPN/releases/download/v2.2.1/OneVPN.sh'
    local mirror='https://raw.githubusercontent.com/GuyueHermit/OneVPN/v2.2.1/OneVPN.sh'
    local file='' script_dir='' option preview=0
    local -a run=(bash)
    for option in "$@"; do
        case "$option" in --version|--plan|--help|-h) preview=1 ;; esac
    done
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
            # Local beta checkout only. Remote installs still require the stable digest.
            wanted='32039134290abdb07e66276f4327bfe7a8726a5b916503d241e0ea40b837e87e'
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
