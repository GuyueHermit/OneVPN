"""Build and run the OneClash bridges from an immutable source archive in a temporary directory."""
import argparse
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
REVISIONS = {
    "1.3.6": "ec873f7d20bbde8be757826a515ec4aecd7a498f",
    "1.5.0": "786cfc86b8f5c2787080f50f6c57f5e3a9b1e965",
    "1.6.0": "b7cce22194b1294b4927ea4c87b1eb906375f170",
    "1.7.0": "d2d2630bacd89cd5efc12b38227b1c0992a163fe",
    "1.7.1": "d0642c3a9dee7cf4ba64713e65ef68a6e6cc6b54",
    "1.8.1": "61c8a5464a4461a7bdb32c5c87df3de9300ab30c",
    "1.8.2": "ebc9be880d99c25c87a9cf23e0d48b67b9e90265",
}
ANDROID_CODES = {"1.7.0": "1007000", "1.7.1": "1007001", "1.8.1": "1008001", "1.8.2": "1008002"}
ROUTE4 = (4, "d57f3db13d685e5998c75d48ab2eb9a0cee66247610e2a759d46c5b0dcaeec50")
BUNDLES = {
    "1.6.0": (3, "34c0f94d17e4fd54a030bc0ec8396e1612b6d2c77be9d42f9af708d6351685bd"),
    "1.7.0": ROUTE4,
    "1.7.1": ROUTE4,
    "1.8.1": ROUTE4,
    "1.8.2": ROUTE4,
}
ROUTE4_BR = "fe5f69eab5d728074cad5b8c2804a4f46dc8e4bf687339ac4cfa7a70852ad1b7"
RESOURCE_SHA256 = {
    ".cache/mihomo/win-x64.br": "a7795d796fc476ab9164d4dd18ed7cc339863817fcc145b0803181a08e8f69d8",
    "vendor/geodata/geoip.metadb.br": "d97d59731033b276fca8757f3eb84be1165ca67ab986cab83907d704ba178e0d",
    "vendor/geodata/GeoIP.dat.br": "e776fa336e6d5c8a7edd75441b22c9ac9153f9e6f14e24eacdcac8c2b20f83dd",
    "vendor/geodata/GeoSite.dat.br": "06852cc6f571c8f104c999718fb23f7378ff4890c1a6ce37e8fbf84ce281930c",
    "vendor/geodata/ASN.mmdb.br": "43c119de10c92ee2fe3e1471846ccaa17ce27f3453b7a60074cc5dbe4a984104",
}
ANDROID_SHA256 = {
    "json": "dfb7bae2f404cfe0b72b4d23944698cb716b7665171812a0a4d0f5926c0fac79",
    "yaml": "2e194eba45a67dee19a4e272f4a04b18de8054e9f598b094382f6dae0b0e4b5e",
    "sdk": "d9eb9da824d9e247a352f570f01e1169e725b2954bca9e283a71786c59b59f9a",
}


def pinned(path, expected):
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("missing or unverified renderer dependency")
    return path.resolve()


def execute(stage, root, env, *cmd):
    result = subprocess.run(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    if result.returncode:
        # Never print subprocess output containing transient credentials.
        frames = re.findall(rb'[/\\](interop_client|failover|smoke|profiles|oneclash_udp|udp_routing_vm|address_engine)\.py", line ([0-9]+)', result.stdout)
        where = ", ".join(f"{k.decode()}:{n.decode()}" for k, n in frames[-3:])
        raise RuntimeError(f"{stage} failed (code {result.returncode}) {where}")
    print("PASS", stage, flush=True)


def desktop(root, env, args):
    pins = dict(RESOURCE_SHA256)
    if BUNDLES.get(args.oneclash_version) == ROUTE4:
        pins[".cache/mihomo/win-x64.br"] = ROUTE4_BR
    for name, expected in pins.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pinned((args.resources or args.source) / name, expected), target)
    bridge = (HERE / "OneVpnBridge.cs").read_text(encoding="utf-8")
    if args.oneclash_version == "1.8.2":
        bridge = "#define ONEVPN_TUN_FAMILY\n" + bridge
    (root / "tests/OneVpnBridge.cs").write_text(bridge, encoding="utf-8")
    project = root / "tests/OneClash.Tests.csproj"
    data = project.read_text(encoding="utf-8")
    if data.count("<OutputType>Exe</OutputType>") != 1 or "<StartupObject>" in data:
        raise ValueError("unexpected test project")
    project.write_text(data.replace("<OutputType>Exe</OutputType>",
                       "<StartupObject>OneClash.Tests.OneVpnBridge</StartupObject><OutputType>Exe</OutputType>"),
                       encoding="utf-8")
    dotnet = os.environ.get("DOTNET") or shutil.which("dotnet")
    if not dotnet:
        raise ValueError("missing .NET SDK")
    env.update(DOTNET_CLI_HOME=str(root / "cli"), DOTNET_GENERATE_ASPNET_CERTIFICATE="0",
               DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="1",
               NUGET_PACKAGES=str(root / "packages"), NUGET_HTTP_CACHE_PATH=str(root / "http"))
    feed = ["--source", args.nuget.resolve(), "-p:NuGetAudit=false"] if args.nuget else []
    execute("locked restore", root, env, dotnet, "restore", project, "--locked-mode", *feed)
    execute("desktop bridge", root, env, dotnet, "build", project, "--no-restore", "--disable-build-servers",
            "-p:UseSharedCompilation=false")
    env.update(DOTNET=dotnet, ONECLASH_TESTS=str(root / "tests/bin/Debug/net10.0-windows/OneClash.Tests.dll"))


def android_resources(root, env, args):
    """Generate Ink.java and R.java without starting an Android build or signing an app."""
    build = pinned(root/"tools/Build-Android.ps1",
                   "c6ec9d0c2db02e9d52887c852ec0994e8d5373a93103977fd02df096d669bc66")
    tools = pinned(args.build_tools, "aa1095cb14d83e483818a748a2c06faaeb8e601561b06a356a119a1b2ca280d3")
    out = root/"generated"
    res = out/"res"
    shutil.copytree(root/"android/res", res)
    (res/"drawable-nodpi").mkdir()
    (res/"font").mkdir()
    for stem in ("mark", "mark_idle", "mark_linking", "morning", "night"):
        shutil.copyfile(root/"assets"/(stem+".png"), res/"drawable-nodpi"/(stem+".png"))
    for stem in ("brand", "title", "controls"):
        shutil.copyfile(root/"assets/fonts"/(stem+".ttf"), res/"font"/(stem+".ttf"))
    # Extract just the resource generator from this exact revision. Never
    # execute its SDK, key management, project cache or publishing routines.
    script = build.read_text(encoding="utf-8")
    start = script.index("function Export-OneClashSketches(")
    end = script.index('\n"@)\n}', start) + len('\n"@)\n}')
    exporter = root/"generate.ps1"
    exporter.write_text("$ErrorActionPreference='Stop'\n" + script[start:end] +
                        '\nExport-OneClashSketches "$PSScriptRoot/assets/Sketches.xml" "$PSScriptRoot/generated"\n',
                        encoding="utf-8")
    execute("Android artwork", root, env, "pwsh", "-NoProfile", "-NonInteractive", "-File", exporter)
    with zipfile.ZipFile(tools) as archive:
        for name in ("aapt2.exe", "libwinpthread-1.dll"):
            (out/name).write_bytes(archive.read("android-16/"+name))
    tool = out/"aapt2.exe"
    execute("Android resources", root, env, tool, "compile", "--dir", res, "-o", out/"res.zip")
    execute("Android resource IDs", root, env, tool, "link", "-I", args.sdk.resolve(), "--manifest",
            root/"android/AndroidManifest.xml", "--custom-package", "app.oneclash", "--java", out/"java",
            "--version-code", ANDROID_CODES[args.oneclash_version], "--version-name", args.oneclash_version,
            "--min-sdk-version", "28",
            "--target-sdk-version", "36", "-o", out/"resources.apk", out/"res.zip")
    return out/"java"


def mobile(root, env, args):
    libraries = os.pathsep.join(str(pinned(getattr(args, name), sha)) for name, sha in ANDROID_SHA256.items())
    sources = [root/"android/src"]
    if args.oneclash_version in ANDROID_CODES:
        sources.append(android_resources(root, env, args))
    classes = root / "classes"
    classes.mkdir()
    # A real org.json implementation must precede the Android SDK stubs at runtime.
    javac, java = (args.jdk.resolve() / name for name in ("javac", "java"))
    execute("Android bridge", root, env, javac, "-encoding", "UTF-8", "-cp", libraries,
            "-sourcepath", os.pathsep.join(map(str, sources)), "-d", classes, HERE / "OneVpnBridge.java")
    env.update(JVM=str(java), ONECLASH_CLASSPATH=str(classes) + os.pathsep + libraries)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("platform", choices=("win", "android"))
    cli.add_argument("--source", type=Path, required=True, help="read-only OneClash Git repo with the chosen tag")
    cli.add_argument("--resources", type=Path, help="optional root for separate pinned Windows resources")
    cli.add_argument("--oneclash-version", choices=REVISIONS, default="1.7.1", help="pinned OneClash renderer")
    cli.add_argument("--output", type=Path, required=True, help="new directory for anonymous JSON results")
    cli.add_argument("--nuget", type=Path, help="optional offline package feed")
    cli.add_argument("--jdk", type=Path, help="JDK 21 bin directory")
    cli.add_argument("--bundled", type=Path, help="also test the matching Windows x64 executable")
    cli.add_argument("--build-tools", type=Path, help="pinned Build Tools 36 Windows archive for Android 1.7+")
    for name in ANDROID_SHA256:
        cli.add_argument("--" + name, type=Path, help=name + " JAR")
    cli.add_argument("--quick", action="store_true", help="functional smoke only, not a timing measurement")
    args = cli.parse_args()
    if args.platform == "android" and not all((args.jdk, args.json, args.yaml, args.sdk)):
        cli.error("Android bridge requires --jdk, --json, --yaml, --sdk")
    if args.platform == "android" and args.oneclash_version in ANDROID_CODES and not args.build_tools:
        cli.error("OneClash 1.7+ Android requires --build-tools")
    args.output = args.output.resolve()
    args.output.mkdir()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", ONECLASH_VERSION=args.oneclash_version)
    env.pop("PYTHONOPTIMIZE", None)  # Keep all network and renderer assertions active in the child.
    print("OneClash", args.oneclash_version, REVISIONS[args.oneclash_version], flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        archive = root / "source.zip"
        extra = ["tools/Build-Android.ps1", "android/res", "android/AndroidManifest.xml"] if (
            args.platform == "android" and args.oneclash_version in ANDROID_CODES) else []
        execute("pinned source", root, env, "git", "-C", args.source.resolve(), "archive", "--format=zip",
                "--output", archive, REVISIONS[args.oneclash_version], "src", "tests", "global.json",
                "assets", "vendor", "android/src", *extra)
        with zipfile.ZipFile(archive) as src:
            src.extractall(root)
        (desktop if args.platform == "win" else mobile)(root, env, args)
        jobs = [("policies", "matrix", []), ("mihomo", "e2e", []), ("concord", "e2e", ["--concord"])]
        if args.bundled:
            if args.oneclash_version not in BUNDLES:
                raise ValueError("no pinned core for this OneClash version")
            route, digest = BUNDLES[args.oneclash_version]
            exe = pinned(args.bundled, digest)
            jobs.insert(1, (f"route{route}", "e2e", ["--bundled-route", str(route)]))
            jobs.insert(2, (f"route{route}-udp", "udp", ["--bundled-route", str(route)]))
        for label, action, flags in jobs:
            if args.quick and action == "e2e":
                flags.append("--quick")
            child = dict(env, MIHOMO=str(exe)) if label.startswith("route") else env
            execute(args.platform + "." + label, root, child, sys.executable, "-B", HERE.parent / "interop_client.py",
                    action, args.platform, "--output", args.output / (label + ".json"), *flags)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else type(exc).__name__
        sys.exit("Renderer verification stopped: " + message)
