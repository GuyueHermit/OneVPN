"""B11. Only in a disposable onevpn.test fixture with local certs and a managed HY2 range."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from unittest.mock import patch

from patch_vm import safety, run, enable, rules, app, svc, fw, check, cli
from deployment_vm import d, perf
import removal
import identity_vm as identity

MARK = Path("/root/onevpn-uninstall-test.json")
FOREIGN = Path("/var/cache/private/onevpn-download/admin.txt")


def preserved(*, reinstall=False):
    # An identical reinstall can reinsert optional settings in a different order.
    # Hash every nested field canonically and check the original bytes separately
    # until the new install actually writes a fresh state document.
    raw = (svc.LIVE / "state.json").read_bytes()
    doc = json.loads(raw)
    if reinstall:
        # Uninstall removes managed static assets. On a fresh install no old
        # web generation may be advertised, even if we upgraded before removal.
        previous = doc["settings"].pop("portal_previous", [])
        assert all(app.portal.valid_name(n) and n not in app.portal.ASSETS for n in previous)
    state = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return dict(state=hashlib.sha256(state).hexdigest(),
                cert=hashlib.sha256(Path("/root/lab.crt").read_bytes()).hexdigest(),
                kernel=app.bbr.current(), udp=perf.limits())


def fail(stage):
    actual = removal.step
    unlink = removal.remove

    def interrupt(log):
        actual(log)
        if log["step"] == stage:
            os.kill(os.getpid(), signal.SIGKILL)

    def partial(path, stamp):
        unlink(path, stamp)
        if (stage == "files" and path.parent == svc.APP) or (stage == "after-cli" and path == svc.CLI):
            os.kill(os.getpid(), signal.SIGKILL)

    with patch.object(removal, "step", interrupt), patch.object(removal, "remove", partial), \
            patch.object(sys, "argv", ["onevpn", "uninstall"]):
        app.main()


def kill(stage):
    proc = subprocess.run([sys.executable, "-B", __file__, "--disposable-qemu", "kill", stage],
                          capture_output=True, timeout=120)
    if proc.returncode != -signal.SIGKILL:
        print("Failed at", stage, "return", proc.returncode, "error type",
              proc.stderr.decode(errors="ignore").splitlines()[-1].partition(":")[0][:48] if proc.stderr else "")
        raise AssertionError("uninstall checkpoint")
    assert removal.pending()["step"] == ("files" if stage == "after-cli" else stage)
    assert svc.CLI.is_file() == (stage != "after-cli")
    assert "lab-ssh" in str(rules()) and "lab-manual" in str(rules())
    print("PASS SIGKILL", stage, flush=True)


def install():
    run("bash", "OneVPN.sh", "--host", "onevpn.test", "--cert", "/root/lab.crt", "--key", "/root/lab.key",
        "--no-bbr", "--cache", "/root/cache", "--ufw", "--hy2-hop", "23000-23007", "--egress", "ipv4")


def asset_snapshot():
    directory = app.portal.ROOT
    assert not directory.is_symlink()
    result = {}
    for path in directory.glob("*"):
        assert app.portal.valid_name(path.name) and not path.is_symlink() and path.is_file()
        digest, mode = d.fingerprint(path)
        assert digest == path.stem
        result[path.name] = [digest, mode]
    return result


def unmanaged_assets():
    """A downgrade through an older manifest can lose ownership of public files."""
    cfg, _ = app.read_state()
    doc = json.loads((svc.DATA / "managed.json").read_bytes())
    managed = {Path(n).name for n in doc["_programs"] if Path(n).parent == app.portal.ROOT}
    assert managed == set(app.portal.ASSETS) | set(cfg.get("portal_previous", []))
    found = asset_snapshot()
    assert managed <= found.keys()
    extra = {n: stamp for n, stamp in found.items() if n not in managed}
    for name in extra:
        c = http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=8)
        try:
            c.request("GET", "/assets/" + name)
            assert c.getresponse().status == 404
        finally:
            c.close()
    return extra


def begin():
    assert not removal.pending() and not MARK.exists() and not FOREIGN.exists()
    enable()
    before_install = unmanaged_assets() if svc.CLI.is_file() else asset_snapshot()
    install()
    check()
    assert unmanaged_assets() == before_install
    hop = fw.load(svc.LIVE)["hop"]
    assert fw.nft_owned(hop)
    run("ufw", "--force", "disable")
    try:
        run("onevpn", "uninstall", ok=False)
        assert all(svc.active(n) for n in (svc.CORE, svc.WEB, svc.DOWNLOAD_SOCKET, svc.TIMER))
        assert not removal.pending() and fw.nft_owned(hop)
    finally:
        run("ufw", "--force", "enable")
    print("PASS UFW unavailable before nft removal", flush=True)
    module = svc.APP / "release.py"
    old = module.read_bytes()
    try:
        module.write_bytes(old + b"\n# administrator note\n")
        run("onevpn", "uninstall", ok=False)
        assert not removal.pending() and fw.nft_owned(hop) and "OneVPN-" in str(rules())
    finally:
        module.write_bytes(old)
    print("PASS administrator changes protected", flush=True)
    identity.verify([identity.hy2(nodes) for nodes in identity.profiles().values()])
    MARK.write_text(json.dumps(dict(before=preserved(), reinstall=preserved(reinstall=True),
                                    extras=before_install, boot=app.kernel.boot_id(),
                                    exact=hashlib.sha256((svc.LIVE / "state.json").read_bytes()).hexdigest())))
    cli("performance", "apply")
    # Trigger the real socket on HEAD, which must not fetch a remote installer.
    cfg, cred = app.read_state()
    connection = http.client.HTTPSConnection("onevpn.test", cfg["ports"]["web"], timeout=8)
    connection.request("HEAD", "/s/" + cred["token"] + "/windows")
    assert connection.getresponse().status in (200, 503)
    connection.close()
    FOREIGN.write_text("preserve")
    kill("ufw")
    assert fw.nft_owned(hop) and "OneVPN-" not in str(rules())
    assert "uninstall" in run("onevpn", "rotate-link", ok=False)
    kill("hop")
    assert not fw.nft_present()


def finish(reboot):
    before = json.loads(MARK.read_text())
    if reboot:
        assert before["boot"] != app.kernel.boot_id()
        assert not fw.nft_present()
        assert all(not svc.active(unit) for unit in (svc.WEB, svc.CORE, svc.TIMER, svc.DOWNLOAD_SOCKET))
        print("PASS reboot during uninstall", flush=True)
    for stage in ("stop", "settings", "cache", "units", "files"):
        kill(stage)
    assert "uninstall" in run("onevpn", "check", ok=False)
    cli("uninstall")
    assert not svc.CLI.exists() and not removal.JOURNAL.exists()
    assert not any((svc.UNITS / n).exists() for n in svc.service_files())
    assert not any((svc.APP / n).exists() for n in app.MODULES)
    assert not Path("/run/onevpn-download.sock").exists()
    assert not fw.load(svc.LIVE) and not fw.nft_present()
    assert "OneVPN-" not in str(rules()) and "lab-ssh" in str(rules()) and "lab-manual" in str(rules())
    assert FOREIGN.read_text() == "preserve"
    FOREIGN.unlink()
    assert hashlib.sha256((svc.LIVE / "state.json").read_bytes()).hexdigest() == before["exact"]
    assert preserved() == before["before"]
    assert asset_snapshot() == before["extras"]
    install()
    assert preserved() == before["reinstall"]
    assert asset_snapshot().keys() == (app.portal.ASSETS.keys() | before["extras"].keys())
    assert unmanaged_assets() == before["extras"]
    print("PASS removed all managed assets, unowned files preserved and inaccessible", len(before["extras"]))
    check()
    identities = identity.profiles()
    identity.verify([identity.hy2(nodes) for nodes in identities.values()])
    print("PASS reinstalled with", len(identities), "original subscriptions and real HY2 requests")
    MARK.unlink()
    print("PASS retry, external files, kernel settings, identity and reinstallation", flush=True)


def terminal():
    # In the final gap, service, policy and file cleanup is already complete.
    # The standalone bundle must still be able to finish the progress record.
    check()
    assert not removal.pending() and not MARK.exists()
    before, reinstalled = preserved(), preserved(reinstall=True)
    extras = unmanaged_assets()
    docs = identity.profiles()
    kill("after-cli")
    assert not svc.CLI.exists() and not any((svc.UNITS / n).exists() for n in svc.service_files())
    assert not fw.load(svc.LIVE) and not fw.nft_present()
    assert not any((svc.APP / n).exists() for n in app.MODULES)
    assert before == preserved() and asset_snapshot() == extras
    install()
    assert not removal.pending() and svc.CLI.is_file()
    assert reinstalled == preserved() and docs == identity.profiles()
    assert unmanaged_assets() == extras
    check()
    identity.verify([identity.hy2(nodes) for nodes in docs.values()])
    print("PASS final progress record completed by standalone installer after CLI removal")


if __name__ == "__main__":
    safety()
    args = sys.argv[2:]
    if not args:
        begin()
        finish(False)
    elif args == ["stage-boot"]:
        begin()
        print("Reboot the disposable guest, then run check-boot")
    elif args == ["check-boot"]:
        finish(True)
    elif args == ["terminal"]:
        terminal()
    elif len(args) == 2 and args[0] == "kill" and args[1] in (*removal.STEPS, "after-cli"):
        fail(args[1])
    else:
        sys.exit("usage: --disposable-qemu [stage-boot|check-boot|terminal]")
