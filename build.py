"""Create one readable Bash installer from this checkout. Requires only Python 3."""
from pathlib import Path
import sys


def bundle():
    root = Path(__file__).resolve().parent
    script = (root / "bootstrap.sh").read_text(encoding="utf-8")
    files = ("portal.py", "profiles.py", "core.py", "release.py", "services.py", "certs.py", "bbr.py", "kernel.py",
             "deployment.py", "performance.py", "exposure.py", "firewall.py", "downloads.py", "renewal.py", "removal.py",
             "doctor.py", "onevpn.py")
    lines = ['src=$(mktemp -d /tmp/onevpn.XXXXXXXX)',
             "trap 'rm -f -- " + " ".join('"$src/' + f + '"' for f in files) + '; rmdir -- "$src"\' EXIT']
    for name in files:
        end = "ONEVPN_" + name.split(".")[0].upper() + "_END"
        code = (root / name).read_text(encoding="utf-8")
        assert end not in code
        lines.extend([f'cat > "$src/{name}" <<\'{end}\'', code.rstrip(), end])
    return script.replace("# BUNDLE_MODULES", "\n".join(lines))


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "OneVPN.sh")
    target.write_bytes(bundle().encode("utf-8"))
    target.chmod(0o755)
    print(target)
