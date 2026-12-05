#!/usr/bin/env python3
"""Generate the compressed setup portal inside the standalone Arduino sketch."""

import argparse
from pathlib import Path
import zlib


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    sketch = root / "node.ino"
    original = sketch.read_text(encoding="utf-8")
    page = (root / "portal.html").read_bytes()
    packed = zlib.compress(page, level=9)
    begin = "// BEGIN GENERATED PORTAL (python3 embed_portal.py)"
    end = "// END GENERATED PORTAL"
    prefix, found, rest = original.partition(begin)
    if not found or end not in rest:
        parser.error("The sketch is missing the portal markers")
    generated = [
        begin,
        f"static constexpr size_t PORTAL_SIZE={len(page)};",
        "static const uint8_t PORTAL_ZLIB[] PROGMEM={",
    ]
    for start in range(0, len(packed), 16):
        generated.append("  " + ",".join(f"0x{value:02x}" for value in packed[start:start + 16]) + ",")
    generated.extend(["};", end])
    desired = prefix + "\n".join(generated) + rest.split(end, 1)[1]
    if args.check:
        if desired != original:
            parser.error("The embedded setup portal needs regeneration")
    else:
        sketch.write_text(desired, encoding="utf-8")


if __name__ == "__main__":
    main()
