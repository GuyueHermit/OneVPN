"""O04. Real units and CLI. Every fault is confined to a prepared disposable guest."""
import json
from pathlib import Path
import subprocess as sp
import tempfile
import time

from deployment_vm import app, check, d, require_lab, snapshot, svc

MARKER = "never-emit-this-device-identity"
LABELS = {"fail": "失败", "unknown": "无法确认", "pass": "通过", "warn": "警告", "na": "不适用"}


def run(code, expected, *args, limited=False):
    cmd = (["runuser", "-u", "nobody", "--"] if limited else []) + [svc.CLI, "doctor", *args]
    cfg, cred = app.read_state()
    sensitive = [cfg["host"], cred["token"], *cred["pw"].values(), MARKER, "/s/", "PRIVATE KEY",
                 "127.0.0.1", "192.0.2.", "2001:db8", *cred.get("devices", {}).keys()]
    for as_json in (True, False):
        proc = sp.run([*cmd, *(["--json"] if as_json else [])], capture_output=True, text=True, timeout=75)
        assert proc.returncode == code, (proc.returncode, code)
        assert not proc.stderr, "unexpected diagnostic stderr"
        assert not any(x in proc.stdout for x in sensitive)
        if as_json:
            result = json.loads(proc.stdout)
            assert result["exit_code"] == code and result["schema"] == 1
            rows = {item["object"]: item for item in result["checks"]}
            assert rows["cloud"]["status"] == "unknown"
            for key, status in expected.items():
                assert rows[key]["status"] == status, (key, rows[key]["status"], status)
            if code == 1:
                assert result["checks"][0]["status"] == "fail"
        else:
            assert result["summary"] in proc.stdout
            for key, status in expected.items():
                assert LABELS[status] + "  " + rows[key]["name"] in proc.stdout


def main():
    require_lab()
    check()
    before = snapshot()
    assert app.read_state()[1].get("devices")
    run(0, dict(programs="pass", candidate="pass", core="pass", web="pass", https="pass",
                devices="pass", client="unknown", inbound="unknown", network="na"))
    run(3, dict(access="unknown"), limited=True)
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / MARKER
        sample = dict(schema=1, client="oneclash-windows", scope="lab", subscription="pass",
                      selection="pass", transport="pass", request="pass")
        for status, code in (("pass", 0), ("warn", 2), ("unknown", 3), ("fail", 1)):
            file.write_text(json.dumps(dict(sample, selection=status)))
            run(code, {"client.selection": status, "inbound": "unknown"}, "--client", file)
        file.write_text(json.dumps(dict(sample, device=MARKER)))
        run(1, {"client.format": "fail"}, "--client", file)
    print("PASS healthy, restricted access, missing, complete, partial and rejected client evidence", flush=True)
    check(before)
    for unit, key in ((svc.CORE, "core"), (svc.WEB, "web"), (svc.TIMER, "timer"),
                      (svc.DOWNLOAD_SOCKET, "download")):
        try:
            d.ctl("stop", unit)
            run(1, {key: "fail"})
        finally:
            d.ctl("start", unit)
        check(before)
        print("PASS single unavailable service", key, flush=True)
    path = svc.LIVE / "server.json"
    old = path.read_bytes()
    try:
        # Syntactically valid but differs from the credential read by the process.
        d.atomic(path, old + b"\n")
        run(1, dict(core="fail", candidate="fail", validate="unknown"))
    finally:
        d.atomic(path, old)
    data = svc.DATA / "renewal.json"
    old = data.read_bytes() if data.exists() else None
    try:
        cfg = app.read_state()[0]
        stamp = int(time.time()) - 50000
        d.atomic(data, json.dumps(dict(host=cfg["host"], external=bool(cfg.get("cert")),
                                      state="ok", last=stamp, success=stamp, failures=0)))
        import renewal
        if renewal.uptime() > renewal.CATCHUP:
            run(1, dict(renewal="fail"))
        d.atomic(data, MARKER)
        run(1, dict(renewal="fail"))
    finally:
        if old is None:
            data.unlink()
        else:
            d.atomic(data, old)
    check(before)
    print("PASS stale, malformed and restored states, stdout and JSON redaction, unchanged deployment")


if __name__ == "__main__":
    main()
