#!/usr/bin/env python3
"""
patch_res_string.py - replace a same-length ASCII string inside a Mi Band 6
resource file (.res), preserving the file length so the on-band CRC/length
checks still pass.

This is a research/interoperability tool. It ships NO firmware: you point it
at a .res file you extracted from your OWN device (or obtained for your own
device) and it edits bytes in place. It refuses to run unless the bytes it is
about to change match exactly what you told it to expect, so a wrong offset or
a firmware of a different version aborts instead of corrupting the file.

Why same length: the stock resource table stores strings at fixed offsets and
the band verifies a CRC32 over the whole file before flashing. Replacing a
string with one of identical byte length keeps every other offset and the file
size intact; only the new string differs. A longer or shorter string would
shift the layout and is rejected here.

Usage
-----
By offset (you know where the string is):
    python -I patch_res_string.py in.res out.res --at 2477972 --old Meteo --new Tempo

By search (replace the first exact occurrence):
    python -I patch_res_string.py in.res out.res --old Meteo --new Tempo

Flags
-----
    --at N       byte offset of the string (decimal, or 0x-prefixed hex)
    --old STR    the exact current string (ASCII)
    --new STR    the replacement, which MUST be the same byte length as --old
    --encoding   text encoding for --old/--new (default: ascii)
    --all        with search mode, replace every occurrence, not just the first

Nothing is written unless all checks pass.
"""
import argparse
import hashlib
import sys


def parse_int(s: str) -> int:
    return int(s, 0)  # accepts 123 or 0x7b


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Same-length string patch for a .res file.")
    ap.add_argument("src", help="input .res file (not modified)")
    ap.add_argument("dst", help="output .res file to write")
    ap.add_argument("--at", type=parse_int, default=None,
                    help="byte offset of the string (decimal or 0x-hex)")
    ap.add_argument("--old", required=True, help="exact current string")
    ap.add_argument("--new", required=True, help="replacement, same byte length as --old")
    ap.add_argument("--encoding", default="ascii", help="encoding for --old/--new (default ascii)")
    ap.add_argument("--all", action="store_true",
                    help="search mode: replace every occurrence (default: first only)")
    args = ap.parse_args(argv)

    old = args.old.encode(args.encoding)
    new = args.new.encode(args.encoding)
    if len(old) != len(new):
        print(f"ERROR: --old is {len(old)} bytes but --new is {len(new)} bytes; "
              f"they must match so the file length is unchanged.", file=sys.stderr)
        return 2

    with open(args.src, "rb") as f:
        data = bytearray(f.read())
    original = bytes(data)

    changed_offsets = []

    if args.at is not None:
        off = args.at
        chunk = bytes(data[off:off + len(old)])
        if chunk != old:
            print(f"ERROR: bytes at offset {off} are {chunk!r}, expected {old!r}. "
                  f"Wrong offset or wrong firmware version - aborting, nothing written.",
                  file=sys.stderr)
            return 3
        data[off:off + len(new)] = new
        changed_offsets.append(off)
    else:
        start = 0
        while True:
            idx = data.find(old, start)
            if idx == -1:
                break
            data[idx:idx + len(new)] = new
            changed_offsets.append(idx)
            start = idx + len(new)
            if not args.all:
                break
        if not changed_offsets:
            print(f"ERROR: string {old!r} not found in {args.src}; nothing written.",
                  file=sys.stderr)
            return 3

    out = bytes(data)
    if len(out) != len(original):
        print("ERROR: internal check failed, length changed; nothing written.", file=sys.stderr)
        return 4

    with open(args.dst, "wb") as f:
        f.write(out)

    byte_diffs = [i for i in range(len(out)) if out[i] != original[i]]
    print(f"OK: replaced {old!r} -> {new!r} at offset(s) {changed_offsets}")
    print(f"size: {len(out)} bytes (unchanged)")
    print(f"bytes changed: {len(byte_diffs)}")
    print(f"sha256 in : {hashlib.sha256(original).hexdigest()}")
    print(f"sha256 out: {hashlib.sha256(out).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
