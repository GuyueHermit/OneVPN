"""Interactive and unattended upgrades in the disposable deployment_vm fixture."""
import subprocess as sp
import time

from deployment_vm import app, check, cli, perf, require_lab, snapshot


def install(*flags):
    return sp.check_output(["bash", "OneVPN.sh", "--no-bbr", "--cache", "/root/cache", *flags],
                           stdin=sp.DEVNULL, text=True, timeout=120, stderr=sp.PIPE)


def menus():
    for flags in (["--mode", "recommended"], ["--mode", "full"], ["--only", "hy2,reality,trojan,ss"],
                  ["--only", "ss,wg"], ["--only", "hy2,reality,snell,ss"],
                  ["--only", "reality,hy2,trojan,anytls,tuic,snell,ss"], ["--mode", "lite"]):
        install(*flags)
        cfg, credentials = app.read_state()
        start = snapshot()
        preview = install("--plan")
        assert snapshot() == start
        summary = app.mode_summary(app.p.protocols(cfg))
        assert summary in preview and "停用协议 无" in preview and "新增端口 无" in preview
        interactive = sp.run(["script", "-qec", "bash OneVPN.sh --no-bbr --cache /root/cache", "/dev/null"],
                             input="\n\n", text=True, capture_output=True, timeout=120, check=True)
        assert "回车保留当前协议" in interactive.stdout and summary in interactive.stdout
        assert app.read_state() == (cfg, credentials)
        time.sleep(2)
        install()
        assert app.read_state() == (cfg, credentials)
        check()
        print("PASS preview/PTY/noninteractive", *flags, flush=True)
        time.sleep(3)


def parameters():
    original = perf.limits()
    assert max(original.values()) < perf.LIMIT
    cli("performance", "apply", "--plan")
    assert perf.limits() == original
    cli("performance", "apply")
    cli("performance", "apply")
    assert perf.saved() == original
    assert set(perf.limits().values()) == {perf.LIMIT}
    install("--no-udp-tuning")
    cli("performance", "restore", "--plan")
    assert perf.saved() == original
    cli("performance", "restore")
    cli("performance", "restore")
    assert perf.limits() == original and not perf.saved()
    install("--udp-tuning")
    assert perf.saved() == original
    assert "16777216" in sp.check_output([app.CLI,"performance"], text=True)
    cli("performance", "restore")
    cli("diagnose", "--duration", "1")
    print("PASS UDP apply, repeat, upgrade, socket accounting, restore, diagnose")


if __name__ == "__main__":
    require_lab()
    menus()
    parameters()
    for family in ("ipv4", "ipv6", "dual"):
        time.sleep(3)
        cli("egress", family)
        check()
        assert app.read_state()[0]["egress"] == family
    print("PASS egress changes")
    install("--mode", "full")
