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
    cmd = [str(binary), "run", "--accept-tos", "--server", "letsencrypt", "--email", settings["email"],
           "--domains", host, "--cert.name", host, "--key-type", "EC256", "--http",
           "--path", str(folder), "--no-random-sleep"]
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
        subprocess.run(acme_args(settings, binary, folder), env=env, check=True, timeout=450)
        base = folder / "certificates"
        crt, key = (base / (settings["host"] + ext) for ext in (".crt", ".key"))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(crt), str(key), password="")
    return crt.read_text(encoding="ascii"), key.read_text(encoding="ascii")
