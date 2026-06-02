"""
Test HMAC-SHA512(prod_key, full_raw_content) streaming against EU bank_sig.
This is the combination we never tested with full file content.
Also tests HMAC with bytes_used content and various key orderings.
"""
import hashlib, hmac, os, sys

EU_FILE  = "C:/Users/dell/Desktop/maps/EU-2025.2-15162.ssq"
CHUNK    = 1024 * 1024

prod_key = bytes.fromhex("3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b")
eu_sig   = bytes.fromhex("378e4ed382bff3b44de809cc9fbe6b91376b911197e955e72ccb781bf13d93cbd4735bdca02f639839aa18042f551490206e234087c846ef97c464ceffba7e09")

file_size  = os.path.getsize(EU_FILE)
raw_size   = file_size - 64  # 7758114816
bytes_used = 7758114301

def stream_hmac(key, n_bytes):
    """HMAC-SHA512(key, first n_bytes of EU file), streaming."""
    h = hmac.new(key, digestmod=hashlib.sha512)
    done = 0
    with open(EU_FILE, 'rb') as f:
        while done < n_bytes:
            to_read = min(CHUNK, n_bytes - done)
            chunk = f.read(to_read)
            if not chunk: break
            h.update(chunk)
            done += len(chunk)
            if done % (1024*1024*1024) == 0:
                print(f"  {done//(1024*1024)}MB", flush=True)
    return h.digest()

print("=== Streaming HMAC-SHA512 tests ===\n")

tests = [
    ("HMAC(prod_key, raw_size)", prod_key, raw_size),
    ("HMAC(prod_key, bytes_used)", prod_key, bytes_used),
]

# Also try with SHA-256 and SHA-512 of prod_key as HMAC key
import base64
raw_sha256 = bytes.fromhex("8f29d4db96e859c11049f72201ae0ddf58557eaf28d9e22afa4c568c1a234dae")
raw_sha512 = base64.b64decode("IbhFKP/CeTG44TK7REW4NDzVHuuVVLSYU153fd3/FZbAWzaKJluzahM0WSrquddDMyrLOr6ElxmezCd71j3iVg==")

extra_keys = [
    ("sha256(prod_key)", hashlib.sha256(prod_key).digest()),
    ("sha512(prod_key)[:32]", hashlib.sha512(prod_key).digest()[:32]),
    ("sha512(prod_key)", hashlib.sha512(prod_key).digest()),
    ("raw_sha256", raw_sha256),
    ("raw_sha512[:32]", raw_sha512[:32]),
]
for kname, key in extra_keys:
    tests.append((f"HMAC({kname}, raw_size)", key, raw_size))

for name, key, n_bytes in tests:
    print(f"Testing: {name}...")
    digest = stream_hmac(key, n_bytes)
    match = digest == eu_sig
    if match:
        print(f"*** MATCH! {name} ***")
        print(f"Key: {key.hex()}")
        print(f"Digest: {digest.hex()}")
    else:
        print(f"FAIL (digest[0:8]={digest[:8].hex()})")
    print()

print("All HMAC streaming tests complete.")
