#!/usr/bin/env python3
"""
Patch Valhalla .gph tiles to match Tesla's header format.

Both Tesla (VE-3.0.0) and our build now share the same layout (base_ll_ removed):
  [0-7]   uint64 graphid   (unchanged — encodes tile_id + level)
  [8-23]  char[16] version string, null-padded
            ours:  "3.5.1\0..."
            Tesla: "EU-25.2-15162\0\0\0"
  [24-31] uint64 dataset_id
            ours:  0
            Tesla: 0x0008fe7700000000f (TomTom build ID — set to 0, safe to ignore)

Only the version string needs patching. Dataset ID left as 0.
"""

import os
import sys
import struct
import zstandard as zstd

TESLA_VERSION    = b"EU-25.2-15162\x00\x00\x00"  # 16 bytes
TESLA_DATASET_ID = 0x0008fe770000000f            # bytes 24-31, from Tesla tile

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
    # Decompress if .zst, otherwise read raw .gph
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
    out_dir   = "/home/giorgi/Projects/Tesla/georgia-map/patched_tiles"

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
