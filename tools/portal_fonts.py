"""Rebuild the two private WOFF2 subsets for the shared portal stylesheet.

Run python tools/portal_fonts.py DIR using fonttools 4.69.1, brotli 1.2.1.
Inputs in DIR, each alongside its upstream OFL.txt (here named yz.txt/fr.txt):
  yz.ttf   Yozai-Medium.ttf from
           https://github.com/lxgw/yozai-font/releases/tag/v0.868
  fr.ttf   Fredoka[wdth,wght].ttf in https://github.com/google/fonts/tree/main/ofl/fredoka
           (blob 349b6ecef8a358ede29b7bf74a08196be5d71b25)
Build-time only. No network or font library needed on the server. Every
subset carries the complete license and attribution in name IDs 13 and 0.
"""
import argparse
import base64
import hashlib
import io
import re
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parents[1]
MARKER = "05f50f252b45197d0d6148a4abc3e37c7cd4cfdf03c955b57c25d53d924f835f"
ROUND = "2ba02e68b152868aef9ba28e24b3648c7d457fe6f25c761f2c2c53fb61a73fc8"


def make(folder, source, digest, label, text):
    blob = (folder / (source + ".ttf")).read_bytes()
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError("Unexpected font revision for " + label)
    license_text = (folder / (source + ".txt")).read_text(encoding="utf-8-sig").strip()
    font = TTFont(io.BytesIO(blob), recalcTimestamp=False)
    licenses = {"yz": "00d61efcaaf0001c53f5d1434048148085f7f12c701c772720757ae93e904a01",
                "fr": "f4091a413e39a8a4fc85d70566c87746a9aa17d5ac3cc7521b58f3ccbdbf8b27"}
    if hashlib.sha256(license_text.encode()).hexdigest() != licenses[source]:
        raise ValueError("Expected full SIL OFL 1.1 text and matching author")
    if "fvar" in font:
        instantiateVariableFont(font, {"wdth": 100, "wght": (400, 700)}, inplace=True)
    options = subset.Options()
    options.hinting = False
    options.drop_tables += ["feat", "morx"]
    options.name_IDs = [0, 5, 8, 9, 11, 14, 256, 257]
    options.layout_features = ["kern", "mark", "mkmk"]
    worker = subset.Subsetter(options)
    worker.populate(text=text)
    worker.subset(font)
    family = "OneVPN " + label
    short = family.replace(" ", "") + "-Regular"
    for i, value in {1: family, 2: "Regular", 3: "1.0;" + short, 4: family + " Regular",
                     6: short, 13: license_text}.items():
        font["name"].setName(value, i, 3, 1, 0x409)
    font.flavor = "woff2"
    stream = io.BytesIO()
    font.save(stream)
    stream.seek(0)
    saved = TTFont(stream)
    if saved["name"].getDebugName(13) != license_text:
        raise ValueError("Missing license")
    missing = set(text) - set(map(chr, saved.getBestCmap()))
    print(label, len(stream.getvalue()), "bytes, system fallback for:", "".join(sorted(missing)))
    return base64.b64encode(stream.getvalue()).decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    directory = parser.parse_args().input
    portal = ROOT / "portal.py"
    code = portal.read_text(encoding="utf-8")
    # Keep long help, diagnostics and package metadata in the system UI face.
    ui = (code[:code.index('<div class="help">')] +
          code[code.index("<footer>"):code.index("</main>")] + "普通下载选择架构")
    cjk = "".join(sorted({ch for ch in ui if ord(ch) >= 0x3000}))
    latin = "".join(map(chr, range(32, 127))) + "·"
    for prefix, name, chars, sha in (("yz", "Marker", cjk, MARKER), ("fr", "Round", latin, ROUND)):
        data = make(directory, prefix, sha, name, chars)
        code, count = re.subn(r'^' + name.upper() + r'_WOFF2 = "[^"]*"$',
                              name.upper() + '_WOFF2 = "' + data + '"', code, flags=re.M)
        if count != 1:
            raise ValueError("Missing font placeholder")
    portal.write_bytes(code.encode("utf-8"))


if __name__ == "__main__":
    main()
