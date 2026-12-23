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


def obtain(settings, binary, folder):
    if settings.get("cert"):
        crt = Path(settings["cert"])
        key = Path(settings["key"])
    else:
        # Do not inherit ACME hook variables from the invoking shell.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LEGO_")}
        try:
            subprocess.run(acme_args(settings, binary, folder), env=env, check=True, timeout=450)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError("证书申请失败。请确认地址指向本机、云安全组允许 TCP 80 入站、"
                               "服务器能访问 Let's Encrypt，再重新运行。") from exc
        base = folder / "certificates"
        crt, key = (base / (settings["host"] + ext) for ext in (".crt", ".key"))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(crt), str(key), password="")
    return crt.read_text(encoding="ascii"), key.read_text(encoding="ascii")
