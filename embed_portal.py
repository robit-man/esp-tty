#!/usr/bin/env python3
"""Generate the compressed setup portal inside the standalone Arduino sketch."""

import argparse
import gzip
from hashlib import sha256
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--terser", default="terser", help="path to the Terser executable")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    sketch = root / "node.ino"
    original = sketch.read_text(encoding="utf-8")
    page = (root / "portal.html").read_bytes()
    begin = "// BEGIN GENERATED PORTAL (python3 embed_portal.py)"
    end = "// END GENERATED PORTAL"
    prefix, found, rest = original.partition(begin)
    if not found or end not in rest:
        parser.error("The sketch is missing the portal markers")
    existing, suffix = rest.split(end, 1)
    source_hash = sha256(page).hexdigest()
    if args.check:
        packed = bytes(int(byte, 16) for byte in re.findall(r"0x([a-f0-9]{2})", existing))
        if (f"// Source SHA-256 {source_hash}\n" not in existing
                or f"// Payload SHA-256 {sha256(packed).hexdigest()}\n" not in existing):
            parser.error("The embedded setup portal needs regeneration")
        gzip.decompress(packed)
        return

    try:
        from zopfli.gzip import compress
        html, script = page.split(b"<script>", 1)
        js, tail = script.split(b"</script>", 1)
        minified = subprocess.run(
            [args.terser, "--compress", "passes=2", "--mangle", "--toplevel"],
            input=js, stdout=subprocess.PIPE, check=True,
        ).stdout.rstrip()
    except (ImportError, FileNotFoundError) as error:
        parser.error(f"Install Terser and Python zopfli to regenerate the portal ({error})")
    html = re.sub(rb">\r?\n[ \t]*<", b"><", html)
    packed = compress(html + b"<script>" + minified + b"</script>" + tail, numiterations=50)
    generated = [
        begin,
        f"// Source SHA-256 {source_hash}",
        f"// Payload SHA-256 {sha256(packed).hexdigest()}",
        "static const uint8_t PORTAL_GZIP[] PROGMEM={",
    ]
    for start in range(0, len(packed), 16):
        generated.append("  " + ",".join(f"0x{value:02x}" for value in packed[start:start + 16]) + ",")
    generated.extend(["};", end])
    sketch.write_text(prefix + "\n".join(generated) + suffix, encoding="utf-8")


if __name__ == "__main__":
    main()
