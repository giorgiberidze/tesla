#!/usr/bin/env python3
"""
Patch Tesla prod_key in rootfs-a partition on the car's eMMC.
Run as Administrator on Windows with the eMMC connected.

Searches for the exact 32-byte Tesla public key in the rootfs-a partition,
then replaces it with our own public key. Safe — will not patch if key not found.
"""

import sys

# ── Config ────────────────────────────────────────────────────
DRIVE = r"\\.\PhysicalDrive1"   # <-- change to your eMMC disk number

TESLA_PUBKEY = bytes.fromhex(
    "3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b"
)
OUR_PUBKEY = bytes.fromhex(
    "42673c7d87d2800cbbfcd240edebd8f9be512c17efa3905a49cb088fc4bf2155"
)

# rootfs-a-legacy partition starts at sector 262144 (512 bytes/sector)
ROOTFS_START_BYTE = 262144 * 512          # 134,217,728
ROOTFS_SIZE_BYTES = 2 * 1024 * 1024 * 1024  # search up to 2 GB
CHUNK = 4 * 1024 * 1024                   # 4 MB read chunks
# ─────────────────────────────────────────────────────────────


def search_and_patch(drive: str):
    print(f"Opening {drive} ...")
    try:
        f = open(drive, "r+b")
    except PermissionError:
        print("ERROR: Run this script as Administrator.")
        sys.exit(1)
    except FileNotFoundError:
        print(f"ERROR: Drive {drive!r} not found. Check Disk Management for the correct number.")
        sys.exit(1)

    print(f"Seeking to rootfs-a partition (byte {ROOTFS_START_BYTE:,}) ...")
    f.seek(ROOTFS_START_BYTE)

    found_at = []
    read_total = 0
    overlap = b""   # carry last 31 bytes across chunk boundaries

    print("Searching for Tesla prod_key in rootfs-a ...")
    while read_total < ROOTFS_SIZE_BYTES:
        to_read = min(CHUNK, ROOTFS_SIZE_BYTES - read_total)
        chunk = f.read(to_read)
        if not chunk:
            break

        window = overlap + chunk
        idx = 0
        while True:
            pos = window.find(TESLA_PUBKEY, idx)
            if pos == -1:
                break
            abs_offset = ROOTFS_START_BYTE + read_total - len(overlap) + pos
            found_at.append(abs_offset)
            print(f"  Found Tesla prod_key at absolute eMMC offset {abs_offset:#x} ({abs_offset:,})")
            idx = pos + 1

        overlap = window[-31:]  # keep overlap for boundary matches
        read_total += len(chunk)
        pct = read_total * 100 // ROOTFS_SIZE_BYTES
        print(f"  Searched {read_total // 1024**2} MB / {ROOTFS_SIZE_BYTES // 1024**2} MB ({pct}%)", end="\r")

    print()

    if not found_at:
        print("Tesla prod_key NOT FOUND in rootfs-a.")
        print("Possible reasons:")
        print("  - eMMC uses a different firmware version with a different key location")
        print("  - Wrong drive number selected")
        print("  - rootfs uses a different encoding")
        f.close()
        sys.exit(1)

    print(f"\nFound {len(found_at)} occurrence(s). Patching ...")
    for abs_offset in found_at:
        f.seek(abs_offset)
        f.write(OUR_PUBKEY)
        # Verify
        f.seek(abs_offset)
        verify = f.read(32)
        if verify == OUR_PUBKEY:
            print(f"  Patched offset {abs_offset:#x} ✓")
        else:
            print(f"  ERROR: verify failed at {abs_offset:#x}")

    f.close()
    print("\nDone. rootfs-a now uses our public key.")
    print("Next: install EU-2025.2-15162-GE.map via install_map.py")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        DRIVE = sys.argv[1]
    search_and_patch(DRIVE)
