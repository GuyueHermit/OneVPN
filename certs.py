"""ACME with Lego v5 or customer-managed certificate files."""
from collections import deque
import ipaddress
import os
import queue
import ssl
import subprocess
import threading
import time
from pathlib import Path

from profiles import is_ip

ACME_LIMIT = 240
PROGRESS_INTERVAL = 10
SHORTLIVED_RENEW_DAYS = 3
REUSE_HOURS = 72
REUSE_SECONDS = REUSE_HOURS * 3600


def _certificate_host_matches(host, info):
    """Use the decoded SAN/CN to check the managed certificate identity."""
    names = info.get("subjectAltName", ())
    if is_ip(host):
        wanted = ipaddress.ip_address(host)
        return any(kind in ("IP Address", "IP") and ipaddress.ip_address(value) == wanted
                   for kind, value in names)
    allowed = [value for kind, value in names if kind == "DNS"]
    if not allowed:
        allowed = [value for rdn in info.get("subject", ())
                   for key, value in rdn if key == "commonName"]
    host = host.rstrip(".").lower()
    for name in allowed:
        name = name.rstrip(".").lower()
        if name == host or (name.startswith("*.") and host.count(".") == name.count(".")
                            and host.endswith(name[1:])):
            return True
    return False


def reuse_managed(settings, folder):
    """Return the managed certificate pair when an install can safely keep it."""
    host = settings["host"]
    base = folder / "certificates"
    crt, key = base / (host + ".crt"), base / (host + ".key")
    try:
        if crt.is_symlink() or key.is_symlink() or not crt.is_file() or not key.is_file():
            return None
        # Reuse the same pairing check used after every ACME run. Python's
        # bundled OpenSSL stays available on Windows where the CLI is absent.
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(crt), str(key), password="")
        certificate = crt.read_text(encoding="ascii")
        private = key.read_text(encoding="ascii")
        decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if decode is None:
            return None
        info = decode(str(crt))
        now = time.time()
        if ssl.cert_time_to_seconds(info["notBefore"]) > now:
            return None
        remaining = ssl.cert_time_to_seconds(info["notAfter"]) - now
        if remaining <= REUSE_SECONDS or not _certificate_host_matches(host, info):
            return None
        # Keep the production issuer/purpose/hostname check authoritative.
        import deployment
        deployment.verify_chain(host, certificate)
        return certificate, private
    except (OSError, ValueError, KeyError, RuntimeError, ssl.SSLError, subprocess.SubprocessError):
        return None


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
    method = "--tls" if settings.get("challenge") == "tls" else "--http"
    cmd = [str(binary), "--log.level", "info", "run", "--accept-tos", "--server", "letsencrypt",
           "--domains", host, "--cert.name", host, "--key-type", "EC256", method,
           "--cert.timeout", "120", "--http-timeout", "30",
           "--path", str(folder), "--no-random-sleep"]
    if settings.get("email"):
        cmd.extend(["--email", settings["email"]])
    else:
        cmd.extend(["--account-id", "onevpn"])
    if is_ip(host):
        cmd.extend(["--profile", "shortlived", "--renew-days", str(SHORTLIVED_RENEW_DAYS)])
    return cmd


def acme_env():
    # Never import shell hooks. Ask lego to retry the same ACME resource if
    # an issuer's replica does not yet have a newly issued certificate.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LEGO_")}
    env["LEGO_EXPERIMENTAL_NOT_FOUND_RETRY"] = "true"
    return env


def acme_error(output, port=80):
    msg = output.lower()
    if "ratelimited" in msg or "too many certificates" in msg or "error: 429" in msg:
        return "签发机构已限流。请按上方 retry after 指定的时间再试，勿反复重装。"
    if "certificate not found" in msg or ("/acme/cert/" in msg and "404" in msg):
        return ("证书下载暂时失败，已尝试重新获取。此时证书可能已签发，请勿连续重新申请。"
                "如尚未安装成功，请稍后再运行一次安装命令。")
    if "404" in msg:
        return "证书服务返回了 404。请稍后重试，勿反复重装。"
    if "address already in use" in msg:
        return f"证书验证端口 TCP {port} 已被占用，请检查占用该端口的服务。"
    if any(item in msg for item in ("http-01", "tls-alpn-01", "invalid authorization",
                                    "invalid response from", "unauthorized")):
        return f"地址验证失败。请检查域名或公网 IP、云安全组和 TCP {port} 入站。"
    if "timeout" in msg or "deadline exceeded" in msg:
        return "证书服务响应超时。请检查服务器的 DNS 和 HTTPS 出站连接，勿连续申请。"
    return "签发过程未完成。请根据上面的证书服务错误检查网络和配置。"


def run_lego(cmd, deadline, port):
    """Report only recognized stages. Keep one lego process throughout validation and issuance."""
    start = time.monotonic()
    next_report = start + PROGRESS_INTERVAL
    stages = (("obtaining bundled san", "正在提交证书申请"),
              ("trying to solve", f"正在等待签发机构验证 TCP {port}"),
              ("validations succeeded", "地址验证通过，正在等待签发并下载证书链"),
              ("server responded with a certificate", "已收到证书，正在保存"),
              ("skip renewal", "现有证书无需续期"))
    stage = "正在连接证书服务"
    events = queue.Queue()
    tail = deque(maxlen=24)
    with subprocess.Popen(cmd, env=acme_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace") as proc:
        def read_output():
            try:
                for line in proc.stdout:
                    events.put(line)
            finally:
                events.put(None)

        reader = threading.Thread(target=read_output, daemon=True)
        reader.start()
        try:
            while True:
                now = time.monotonic()
                if now >= deadline:
                    raise RuntimeError(f"证书操作超时，已停止等待。最后进度为「{stage}」。"
                                       f"请检查 HTTPS 出站和 TCP {port} 入站，勿连续申请。")
                if now >= next_report:
                    print(f"{stage}，已用时 {int(now - start)} 秒，请勿重复运行。", flush=True)
                    next_report = now + PROGRESS_INTERVAL
                try:
                    line = events.get(timeout=min(deadline, next_report) - now)
                except queue.Empty:
                    continue
                if line is None:
                    if proc.poll() is None:
                        proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                    return proc.returncode, "".join(tail)
                tail.append(line)
                for marker, label in stages:
                    if marker in line.lower() and label != stage:
                        stage = label
                        print(stage + "…", flush=True)
                        break
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            reader.join()


def acquire(settings, binary, folder):
    port = 443 if settings.get("challenge") == "tls" else 80
    cmd = acme_args(settings, binary, folder)
    existing = (folder / "certificates" / (settings["host"] + ".crt")).is_file()
    label = "正在检查证书是否需要续期" if existing else "首次申请 TLS 证书，验证和签发可能需要几十秒"
    print(f"{label}。请保持 TCP {port} 入站畅通。", flush=True)
    deadline = time.monotonic() + ACME_LIMIT
    for attempt in range(2):
        code, output = run_lego(cmd, deadline, port)
        if code == 0:
            return
        msg = output.lower()
        # Only retry transient directory discovery failures, before any ACME order.
        if (not attempt and "get directory at" in msg and "429" not in msg and "ratelimit" not in msg
                and any(s in msg for s in ("timeout", "deadline exceeded", "connection reset", "eof",
                                           "temporary failure", "connection refused", "dial tcp"))
                and time.monotonic() + 5 < deadline):
            print("连接签发机构暂时失败，3 秒后自动重试一次…", flush=True)
            time.sleep(3)
            continue
        error = output.rsplit(" ERROR ", 1)[-1].strip()
        raise RuntimeError(error[-1600:] + "\n" + acme_error(error, port))


def obtain(settings, binary, folder, *, reuse=False):
    if settings.get("cert"):
        print("正在加载自备 TLS 证书和私钥…", flush=True)
        crt = Path(settings["cert"])
        key = Path(settings["key"])
    else:
        if reuse:
            kept = reuse_managed(settings, folder)
            if kept is not None:
                print("现有证书仍有余量，升级直接复用，不提交新的证书申请。", flush=True)
                return kept
        acquire(settings, binary, folder)
        base = folder / "certificates"
        crt, key = (base / (settings["host"] + ext) for ext in (".crt", ".key"))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(crt), str(key), password="")
    return crt.read_text(encoding="ascii"), key.read_text(encoding="ascii")
