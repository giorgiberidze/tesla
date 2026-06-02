#!/usr/bin/env python3
"""
Inject patched Georgia tiles into Tesla's EU squashfs map file.
Steps:
  1. Extract existing squashfs
  2. Copy patched tiles into the right paths
  3. Add GE to COUNTRIES
  4. Regenerate MD5SUM-ALL
  5. Repack squashfs
"""

import os
import sys
import shutil
import subprocess
import hashlib

SRC_MAP   = "/home/giorgi/Projects/Tesla/EU-2025.2-15162.map"
WORK_DIR  = "/home/giorgi/Projects/Tesla/georgia-map/squashfs_work"
TILES_DIR = "/home/giorgi/Projects/Tesla/georgia-map/patched_tiles"
OUT_MAP   = "/home/giorgi/Projects/Tesla/EU-2025.2-15162-GE.map"

def run(cmd, **kw):
    print(f"$ {' '.join(cmd)}")
    subprocess.run(cmd, check=True, **kw)

def main():
    # 1. Extract squashfs
    if os.path.exists(WORK_DIR):
        shutil.rmtree(WORK_DIR)
    print("Extracting squashfs (this takes a while)...")
    run(["unsquashfs", "-d", WORK_DIR, SRC_MAP])

    # 2. Copy patched tiles
    eu_valhalla = os.path.join(WORK_DIR, "tm", "EU", "valhalla")
    print(f"\nCopying patched tiles into {eu_valhalla}...")
    count = 0
    skipped = 0
    for root, _, files in os.walk(TILES_DIR):
        for fname in files:
            if not fname.endswith(".gph.zst"):
                continue
            src = os.path.join(root, fname)
            rel = os.path.relpath(src, TILES_DIR)
            dst = os.path.join(eu_valhalla, rel)
            if os.path.exists(dst):
                skipped += 1
                continue  # don't overwrite existing EU tiles (e.g. Turkey border tiles)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            count += 1
    print(f"  copied {count} new tile files, skipped {skipped} existing (Turkey border tiles preserved)")

    # 3. Add GE to COUNTRIES
    countries_file = os.path.join(WORK_DIR, "COUNTRIES")
    with open(countries_file, "r") as f:
        countries = f.read().strip().splitlines()
    if "GE" not in countries:
        countries.append("GE")
        countries.sort()
        with open(countries_file, "w") as f:
            f.write("\n".join(countries) + "\n")
        print("Added GE to COUNTRIES")
    else:
        print("GE already in COUNTRIES")

    # 4. Regenerate MD5SUM-ALL
    print("\nRegenerating MD5SUM-ALL...")
    md5_file = os.path.join(WORK_DIR, "MD5SUM-ALL")
    entries = []
    for root, dirs, files in os.walk(WORK_DIR):
        dirs.sort()
        for fname in sorted(files):
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, WORK_DIR)
            if rel == "MD5SUM-ALL":
                continue
            md5 = hashlib.md5(open(full, "rb").read()).hexdigest()
            entries.append(f"{md5}  {rel}")
    with open(md5_file, "w") as f:
        f.write("\n".join(entries) + "\n")
    print(f"  wrote {len(entries)} entries to MD5SUM-ALL")

    # 5. Repack squashfs
    print(f"\nRepacking squashfs → {OUT_MAP}")
    if os.path.exists(OUT_MAP):
        os.remove(OUT_MAP)
    # Match Tesla's squashfs format: gzip metadata only, data uncompressed, original timestamp
    run(["mksquashfs", WORK_DIR, OUT_MAP,
         "-comp", "gzip",
         "-noDataCompression",
         "-mkfs-time", "1731584431",  # Thu Nov 14 15:40:31 UTC 2024 (corrected for UTC)
         "-noappend"])

    print(f"\nDone! Output: {OUT_MAP}")
    size = os.path.getsize(OUT_MAP) / (1024**3)
    print(f"File size: {size:.2f} GB")

if __name__ == "__main__":
    main()
