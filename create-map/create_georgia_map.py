#!/usr/bin/env python3
"""
Create Georgia Map — Step-by-step example
==========================================

Tesla verifies every map file with an Ed25519 signature stored in the map's
.sha512 sidecar.  The public key that performs the check is baked into the
car's rootfs-a squashfs image at a fixed offset.

Two-part process:
  1. Sign your map file with a custom Ed25519 private key
     → produces <map>.sha512 sidecar consumed by the Gadget Updater
  2. Patch rootfs-a to swap Tesla's prod_key for your matching public key
     → the car now trusts signatures made with YOUR private key

Requirements:
    pip install cryptography

Files expected next to this script (or adjust paths at top of CONFIGURATION):
    EU-2025.2-15162.GE.map   — the map file you want to install (any .map works)
    rootfs-a-full.img        — unpacked rootfs-a squashfs image (optional, for patching)
"""

import os
import sys
import hashlib
import base64
import struct
import json
from pathlib import Path

# ============================================================
# CONFIGURATION — adjust these paths as needed
# ============================================================
MAP_FILE    = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "EU-2025.2-15162-GE.map")
ROOTFS_IMG  = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "rootfs-a-full.img")

# Our custom Ed25519 keypair (generated once, used to sign all custom maps).
# The car must have its prod_key patched to the PUBLIC key below before it
# will accept any map signed with this PRIVATE key.
CUSTOM_PRIVATE_KEY_HEX = "9d1f5a3a8863d516db9402ea9aa6f212eadd68ccd27c5907593641fe515a8966"
CUSTOM_PUBLIC_KEY_HEX  = "42673c7d87d2800cbbfcd240edebd8f9be512c17efa3905a49cb088fc4bf2155"

# Tesla's original prod_key baked into rootfs-a.
# Replace this with our public key to make the car accept our signatures.
TESLA_PROD_KEY_HEX     = "3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b"

# Confirmed offset of prod_key inside rootfs-a squashfs (found via binary search).
PROD_KEY_OFFSET        = 0x1e658bb
# ============================================================


# ── Step 1: Sign a map file ──────────────────────────────────────────────────

def sign_map(map_path: str, private_key_hex: str) -> str:
    """
    Sign a Tesla map file with a custom Ed25519 private key.

    Tesla's Gadget Updater reads the signature from a .sha512 sidecar file
    next to the map.  The sidecar format is:
        <base64-encoded-signature> <file_mtime_float>

    Returns the base64-encoded signature string.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        print("ERROR: 'cryptography' package not installed. Run: pip install cryptography")
        sys.exit(1)

    map_path = os.path.abspath(map_path)
    if not os.path.exists(map_path):
        print(f"ERROR: map file not found: {map_path}")
        sys.exit(1)

    print(f"\n[1/3] Signing map file: {Path(map_path).name}")
    print(f"      Size: {os.path.getsize(map_path):,} bytes  "
          f"({os.path.getsize(map_path) / 1024**3:.2f} GB)")

    # Tesla signs the SHA-512 digest of the raw map file content.
    # The digest is computed as a raw 64-byte value and then signed directly
    # (i.e. Ed25519.sign(sha512_bytes), NOT Ed25519.sign(file_bytes)).
    print("      Computing SHA-512 digest of map file...")
    sha = hashlib.sha512()
    file_size  = os.path.getsize(map_path)
    processed  = 0
    with open(map_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            sha.update(chunk)
            processed += len(chunk)
            pct = processed * 100 // file_size
            print(f"      Hashing: {pct}%", end="\r")
    digest = sha.digest()
    print(f"      Hashing: 100% complete.              ")
    print(f"      SHA-512: {digest.hex()}")

    # Load our private key and sign the digest bytes.
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    signature = priv.sign(digest)
    sig_b64   = base64.b64encode(signature).decode("utf-8")
    print(f"      Signature (hex): {signature.hex()}")
    print(f"      Signature (b64): {sig_b64}")

    # Write .sha512 sidecar file.
    sidecar_path = map_path + ".sha512"
    mtime        = os.path.getmtime(map_path)
    with open(sidecar_path, "w") as f:
        f.write(f"{sig_b64} {mtime}\n")
    print(f"      Sidecar written: {Path(sidecar_path).name}")

    return sig_b64


def verify_map_signature(map_path: str, public_key_hex: str) -> bool:
    """
    Verify the .sha512 sidecar signature against the map file.
    Use this to confirm the sidecar is correct before sending to the car.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        print("ERROR: 'cryptography' package not installed.")
        return False

    sidecar_path = map_path + ".sha512"
    if not os.path.exists(sidecar_path):
        print(f"ERROR: sidecar not found: {sidecar_path}")
        return False

    with open(sidecar_path, "r") as f:
        parts = f.read().strip().split()
    sig_b64 = parts[0]
    signature = base64.b64decode(sig_b64)

    sha = hashlib.sha512()
    with open(map_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            sha.update(chunk)
    digest = sha.digest()

    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(signature, digest)
        return True
    except Exception:
        return False


# ── Step 2: Patch rootfs-a ───────────────────────────────────────────────────

def patch_rootfs(rootfs_path: str,
                 tesla_key_hex: str,
                 our_key_hex: str,
                 known_offset: int = None) -> bool:
    """
    Replace Tesla's prod_key in rootfs-a with our custom public key.

    Two strategies:
      a) If known_offset is set: patch directly at that offset (fast).
      b) Otherwise: scan the entire image for the key bytes (slow but safe).

    The car reads prod_key from the squashfs at runtime to verify map signatures.
    After patching, it will trust our custom key instead of Tesla's.
    """
    tesla_key = bytes.fromhex(tesla_key_hex)
    our_key   = bytes.fromhex(our_key_hex)

    if not os.path.exists(rootfs_path):
        print(f"ERROR: rootfs image not found: {rootfs_path}")
        return False

    print(f"\n[2/3] Patching rootfs: {Path(rootfs_path).name}")
    print(f"      Tesla prod_key : {tesla_key_hex}")
    print(f"      Our public key : {our_key_hex}")

    with open(rootfs_path, "r+b") as f:
        if known_offset is not None:
            # Fast path: verify key is actually at the expected offset first.
            f.seek(known_offset)
            found = f.read(32)
            if found == tesla_key:
                f.seek(known_offset)
                f.write(our_key)
                print(f"      Patched at confirmed offset 0x{known_offset:x}")
                return True
            else:
                print(f"      WARNING: key not at 0x{known_offset:x} "
                      f"(found {found.hex()}) — falling back to full scan")

        # Full scan fallback.
        print("      Scanning image for prod_key (this may take a minute)...")
        img_size  = os.path.getsize(rootfs_path)
        chunk_sz  = 1024 * 1024  # 1 MB
        processed = 0
        overlap   = len(tesla_key) - 1
        prev_tail = b""
        offset    = 0

        while True:
            chunk = f.read(chunk_sz)
            if not chunk:
                break
            search_buf = prev_tail + chunk
            idx = search_buf.find(tesla_key)
            if idx != -1:
                abs_offset = offset - len(prev_tail) + idx
                f.seek(abs_offset)
                f.write(our_key)
                print(f"      Found and patched at offset 0x{abs_offset:x}")
                return True
            prev_tail  = chunk[-overlap:]
            offset    += len(chunk)
            processed += len(chunk)
            pct = processed * 100 // img_size
            print(f"      Scanning: {pct}%", end="\r")

    print("      ERROR: prod_key not found in image — wrong image or already patched?")
    return False


# ── Step 3: Summary ──────────────────────────────────────────────────────────

def print_summary(map_path: str, sig_b64: str, rootfs_patched: bool):
    print("\n" + "=" * 60)
    print("  Georgia Map Creation Summary")
    print("=" * 60)
    print(f"  Map file      : {Path(map_path).name}")
    print(f"  Sidecar       : {Path(map_path).name}.sha512")
    print(f"  Signature     : {sig_b64[:40]}...")
    print(f"  Public key    : {CUSTOM_PUBLIC_KEY_HEX}")
    print(f"  rootfs patched: {'YES' if rootfs_patched else 'NO (skipped or failed)'}")
    print()
    print("  Next steps:")
    print("   1. Flash patched rootfs-a-full.img to the car (eMMC hardware")
    print("      access) OR use gwxfer.exe to write prod_key directly via GTW.")
    print("   2. Copy map file + .sha512 sidecar to the same folder.")
    print("   3. Run install-map/install_map_na_ge.py to push map to the car.")
    print("=" * 60)


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("  Tesla Georgia Map Creator")
    print("=" * 60)

    map_path = os.path.abspath(MAP_FILE)

    # Step 1 — sign the map.
    sig_b64 = sign_map(map_path, CUSTOM_PRIVATE_KEY_HEX)

    # Verify the sidecar we just wrote.
    print("\n[2/3] Verifying signature...")
    ok = verify_map_signature(map_path, CUSTOM_PUBLIC_KEY_HEX)
    print(f"      Signature valid: {ok}")
    if not ok:
        print("      ERROR: signature verification failed — do not proceed.")
        sys.exit(1)

    # Step 3 — patch rootfs (only if the image exists).
    rootfs_path    = os.path.abspath(ROOTFS_IMG)
    rootfs_patched = False
    if os.path.exists(rootfs_path):
        rootfs_patched = patch_rootfs(
            rootfs_path,
            TESLA_PROD_KEY_HEX,
            CUSTOM_PUBLIC_KEY_HEX,
            known_offset=PROD_KEY_OFFSET,
        )
    else:
        print(f"\n[3/3] Skipping rootfs patch — {Path(rootfs_path).name} not found.")
        print(f"      (Place rootfs-a-full.img next to this script to enable patching.)")

    print_summary(map_path, sig_b64, rootfs_patched)


if __name__ == "__main__":
    main()
