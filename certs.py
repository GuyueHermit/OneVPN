"""ACME with Lego v5 or customer-managed certificate files."""
import os
import ssl
import subprocess
from pathlib import Path

from profiles import is_ip


def ovpn_due(identity, openssl="openssl"):
    """Renew this independent identity in its last day of validity."""
    for name in ("ca.crt", "server.crt", "client.crt"):
        probe = subprocess.run([str(openssl), "x509", "-noout", "-checkend", "86400"],
                               input=identity[name], text=True, capture_output=True)
        if probe.returncode:
            # Avoid rotating working credentials just because OpenSSL failed to parse input.
            subprocess.run([str(openssl), "x509", "-noout", "-enddate"],
                           input=identity[name], text=True, capture_output=True, check=True)
            return True
    return False


def acme_args(settings, binary, folder):
    host = settings["host"]
    cmd = [str(binary), "--log.level", "error", "run", "--accept-tos", "--server", "letsencrypt",
           "--domains", host, "--cert.name", host, "--key-type", "EC256", "--http",
           "--path", str(folder), "--no-random-sleep"]
    if settings.get("email"):
        cmd.extend(["--email", settings["email"]])
    else:
        cmd.extend(["--account-id", "onevpn"])
    if is_ip(host):
        cmd.extend(["--profile", "shortlived"])
    return cmd


def acme_env():
    # Never import shell hooks. Ask lego to retry the same ACME resource if
    # an issuer's replica does not yet have a newly issued certificate.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LEGO_")}
    env["LEGO_EXPERIMENTAL_NOT_FOUND_RETRY"] = "true"
    return env


def acme_error(output):
    msg = output.lower()
    if "ratelimited" in msg or "too many certificates" in msg or "error: 429" in msg:
        return "签发机构已限流。请按上方 retry after 指定的时间再试，勿反复重装。"
    if "certificate not found" in msg or ("/acme/cert/" in msg and "404" in msg):
        return ("证书下载暂时失败，已尝试重新获取。此时证书可能已签发，请勿连续重新申请。"
                "如尚未安装成功，请稍后再运行一次安装命令。")
    if "404" in msg:
        return "证书服务返回了 404。请稍后重试，勿反复重装。"
    if any(item in msg for item in ("http-01", "invalid authorization", "invalid response from", "unauthorized")):
        return "地址验证失败。请检查域名或公网 IP、云安全组和 TCP 80 入站。"
    return "签发过程未完成。请根据上面的证书服务错误检查网络和配置。"


def obtain(settings, binary, folder):
    if settings.get("cert"):
        crt = Path(settings["cert"])
        key = Path(settings["key"])
    else:
        try:
            proc = subprocess.run(acme_args(settings, binary, folder), env=acme_env(), timeout=450,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("证书服务超时。请稍后再试，勿连续重新申请。") from exc
        if proc.returncode:
            raise RuntimeError(proc.stdout.strip()[-1600:] + "\n" + acme_error(proc.stdout))
        base = folder / "certificates"
        crt, key = (base / (settings["host"] + ext) for ext in (".crt", ".key"))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(crt), str(key), password="")
    return crt.read_text(encoding="ascii"), key.read_text(encoding="ascii")
