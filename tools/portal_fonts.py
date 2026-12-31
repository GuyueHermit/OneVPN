"""Build the local KN Maiyuan subset for the shared portal stylesheet.

Run python tools/portal_fonts.py DIR with fonttools 4.69.1 and brotli 1.2.1.
From https://github.com/maoken-fonts/KNMaiyuan/tree/580b2bb873828122f7816f1c5c4caf2667cba62f
copy fonts/TTF/KNMaiyuan-Regular.ttf and OFL.txt into DIR. Only the build
needs these inputs. The WOFF2 contains both copyright and full license.
"""
import argparse
import base64
import hashlib
import io
import re
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "94ea78c51086b1ea58c1744784b2335dea2c5ef1c5193b80e02c7d46b8e0283f"
LICENSE = "1965b04600ece60b4fb745d51441828399b9eea9dd164b42ab1772e81ea09c6a"
COPYRIGHT = "Copyright 2020-2022 The Maiyuan Project Authors (https://github.com/NightFurySL2001/KNMaiyuan)"


def charset(code):
    # Include help, no-JS panels and transfer states. Protocol summaries
    # also use labels supplied by profiles.py and the download catalog.
    chars = set("".join(map(chr, range(32, 127))) + "稳定优先手动选择均支持仅拒绝代理普通下载选择架构通用安装包")
    chars.update(ch for ch in code if ord(ch) > 127)
    return "".join(sorted(chars))


def make(folder, text):
    source = (folder / "KNMaiyuan-Regular.ttf").read_bytes()
    if hashlib.sha256(source).hexdigest() != SOURCE:
        raise ValueError("Unexpected KN Maiyuan font")
    notice = (folder / "OFL.txt").read_text(encoding="utf-8-sig").strip()
    if hashlib.sha256(notice.encode()).hexdigest() != LICENSE or notice.splitlines()[0] != COPYRIGHT:
        raise ValueError("Expected the full SIL OFL 1.1 notice for this source")
    font = TTFont(io.BytesIO(source), recalcTimestamp=False)
    options = subset.Options()
    options.hinting = False
    options.name_IDs = [0, 5, 8, 9, 11, 14]
    options.layout_features = ["kern", "mark", "mkmk"]
    worker = subset.Subsetter(options)
    worker.populate(text=text)
    worker.subset(font)
    name = "OneVPN Maiyuan"
    short = "OneVPNMaiyuan-Regular"
    for key, value in {0: COPYRIGHT, 1: name, 2: "Regular", 3: "1.20;" + short, 4: name + " Regular",
                       6: short, 13: notice}.items():
        font["name"].setName(value, key, 3, 1, 0x409)
    font.flavor = "woff2"
    stream = io.BytesIO()
    font.save(stream)
    stream.seek(0)
    saved = TTFont(stream)
    if saved["name"].getDebugName(13) != notice or saved["name"].getDebugName(0) != COPYRIGHT:
        raise ValueError("Missing font license or attribution")
    missing = set(text) - set(map(chr, saved.getBestCmap()))
    if missing:
        raise ValueError("Missing glyphs: " + "".join(sorted(missing)))
    print(name, len(text), "characters,", len(stream.getvalue()), "bytes")
    return base64.b64encode(stream.getvalue()).decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    directory = parser.parse_args().input
    portal = ROOT / "portal.py"
    code = portal.read_text(encoding="utf-8")
    data = make(directory, charset(code))
    code, count = re.subn(r'^MAIYUAN_WOFF2 = "[^"]*"$',
                          'MAIYUAN_WOFF2 = "' + data + '"', code, flags=re.M)
    if count != 1:
        raise ValueError("Missing font placeholder")
    portal.write_bytes(code.encode("utf-8"))


if __name__ == "__main__":
    main()
