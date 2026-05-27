#!/usr/bin/env python3
"""
Inject patched Georgia tiles into Tesla's NA amap LVM volume.
Steps:
  1. Extract squashfs from /dev/ivg/amap
  2. Copy NA-patched Georgia tiles
  3. Add GE to COUNTRIES
  4. Regenerate MD5SUM-ALL
  5. Repack squashfs with original NA settings
  6. Write back to /dev/ivg/amap
"""

import os
import sys
import shutil
import subprocess
import hashlib

AMAP_DEV  = "/dev/ivg/amap"
WORK_DIR  = "/home/giorgi/Projects/Tesla/georgia-map/squashfs_na_work"
TILES_DIR = "/home/giorgi/Projects/Tesla/georgia-map/patched_tiles_na"
OUT_SQS   = "/home/giorgi/Projects/Tesla/NA-2024.8-14924-GE.squashfs"

# From NA map superblock: gzip, data uncompressed, timestamp Thu Feb 15 19:29:00 UTC 2024
NA_TIMESTAMP = "1708025340"

def run(cmd, **kw):
    print(f"$ {' '.join(cmd)}")
    subprocess.run(cmd, check=True, **kw)

def main():
    # 1. Extract squashfs from amap device
    if os.path.exists(WORK_DIR):
        shutil.rmtree(WORK_DIR)
    print("Extracting squashfs from amap (this takes a while)...")
    run(["unsquashfs", "-d", WORK_DIR, AMAP_DEV])

    # 2. Copy NA-patched Georgia tiles
    na_valhalla = os.path.join(WORK_DIR, "tm", "NA", "valhalla")
    print(f"\nCopying Georgia tiles into {na_valhalla}...")
    count = 0
    skipped = 0
    for root, _, files in os.walk(TILES_DIR):
        for fname in files:
            if not fname.endswith(".gph.zst"):
                continue
            src = os.path.join(root, fname)
            rel = os.path.relpath(src, TILES_DIR)
            dst = os.path.join(na_valhalla, rel)
            if os.path.exists(dst):
                skipped += 1
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            count += 1
    print(f"  copied {count} new tiles, skipped {skipped} existing")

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
    print(f"  wrote {len(entries)} entries")

    # 5. Repack squashfs matching original NA format
    print(f"\nRepacking squashfs → {OUT_SQS}")
    if os.path.exists(OUT_SQS):
        os.remove(OUT_SQS)
    run(["mksquashfs", WORK_DIR, OUT_SQS,
         "-comp", "gzip",
         "-noDataCompression",
         "-mkfs-time", NA_TIMESTAMP,
         "-noappend"])

    # 6. Write squashfs directly to amap volume
    print(f"\nWriting to {AMAP_DEV}...")
    run(["dd", f"if={OUT_SQS}", f"of={AMAP_DEV}", "bs=4M", "status=progress"])

    print(f"\nDone! Georgia added to NA map on {AMAP_DEV}")

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("ERROR: must run as root (sudo python3 inject_into_na_amap.py)")
        sys.exit(1)
    main()
