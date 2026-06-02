#!/usr/bin/env python3
"""
Sign a Tesla .map file with an Ed25519 private key.

The car verifies: Ed25519(prod_key, file[0 : file_size-64])
Signature is stored in the last 64 bytes of the file.

Usage:
    python3 sign_map.py EU-2025.2-15162-GE.map
    python3 sign_map.py EU-2025.2-15162-GE.map path/to/private.key
"""

import sys
import os
import mmap

PRIVATE_KEY_FILE = os.path.join(os.path.dirname(__file__), "map_sign_private.key")
SIG_SIZE = 64


def sign_map(map_path: str, key_path: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    file_size = os.path.getsize(map_path)
    msg_size  = file_size - SIG_SIZE
    if msg_size <= 0:
        print(f"ERROR: file too small ({file_size} bytes)")
        sys.exit(1)

    priv_raw = open(key_path, "rb").read()
    if len(priv_raw) != 32:
        print(f"ERROR: expected 32-byte raw Ed25519 private key, got {len(priv_raw)}")
        sys.exit(1)
    priv    = Ed25519PrivateKey.from_private_bytes(priv_raw)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    print(f"Map file  : {map_path}")
    print(f"File size : {file_size:,} bytes")
    print(f"Msg size  : {msg_size:,} bytes  (file[0:{msg_size}])")
    print(f"Public key: {pub_raw.hex()}")

    print("Signing via mmap (two-pass SHA-512, no RAM copy)...")
    with open(map_path, "r+b") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            message = mm[:msg_size]   # slice creates a bytes view, not a copy
            sig = priv.sign(message)

    print(f"Signature : {sig.hex()}")

    with open(map_path, "r+b") as f:
        f.seek(-SIG_SIZE, 2)
        old = f.read(SIG_SIZE)
        print(f"Old sig   : {old.hex()}")
        f.seek(-SIG_SIZE, 2)
        f.write(sig)

    print("Verifying...")
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    with open(map_path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            try:
                pub.verify(sig, mm[:msg_size])
                print(f"✅ Signature verified — map is ready to install")
            except Exception as e:
                print(f"❌ Verify failed: {e}")
                sys.exit(1)


if __name__ == "__main__":
    map_path = sys.argv[1] if len(sys.argv) > 1 else None
    key_path = sys.argv[2] if len(sys.argv) > 2 else PRIVATE_KEY_FILE

    if not map_path:
        print(__doc__)
        sys.exit(1)
    if not os.path.exists(map_path):
        print(f"ERROR: map file not found: {map_path}")
        sys.exit(1)
    if not os.path.exists(key_path):
        print(f"ERROR: key file not found: {key_path}")
        sys.exit(1)

    sign_map(map_path, key_path)
