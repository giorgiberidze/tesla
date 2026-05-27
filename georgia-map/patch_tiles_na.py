#!/usr/bin/env python3
"""
Patch Valhalla .gph tiles to match Tesla's NA map header format (NA-2024.8-14924).
"""

import os
import sys
import struct
import zstandard as zstd

TESLA_VERSION    = b"NA-24.8-14924\x00\x00\x00"  # 16 bytes, from NA tile header
TESLA_DATASET_ID = 0x0008ff7f0000000d             # bytes 24-31, from NA tile

def patch_tile(data: bytes) -> bytes:
    if len(data) < 32:
        return data
    patched = bytearray(data)
    patched[8:24] = TESLA_VERSION
    struct.pack_into("<Q", patched, 24, TESLA_DATASET_ID)
    return bytes(patched)

def process_tile(src_path: str, dst_path: str):
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    dctx = zstd.ZstdDecompressor()
    cctx = zstd.ZstdCompressor(level=3)
    with open(src_path, "rb") as f:
        raw = f.read()
    if src_path.endswith(".zst"):
        data = dctx.decompress(raw)
    else:
        data = raw
    patched = patch_tile(data)
    compressed = cctx.compress(patched)
    with open(dst_path, "wb") as f:
        f.write(compressed)
    print(f"  patched {os.path.basename(dst_path)}")

def main():
    tiles_dir = "/home/giorgi/Projects/Tesla/georgia-map/valhalla_tiles"
    out_dir   = "/home/giorgi/Projects/Tesla/georgia-map/patched_tiles_na"

    if not os.path.isdir(tiles_dir):
        print(f"ERROR: tiles dir not found: {tiles_dir}")
        sys.exit(1)

    count = 0
    for root, _, files in os.walk(tiles_dir):
        for fname in files:
            if not fname.endswith(".gph"):
                continue
            src = os.path.join(root, fname)
            rel = os.path.relpath(src, tiles_dir)
            dst = os.path.join(out_dir, rel + ".zst")
            process_tile(src, dst)
            count += 1

    print(f"\nDone — patched {count} tiles → {out_dir}")

if __name__ == "__main__":
    main()
