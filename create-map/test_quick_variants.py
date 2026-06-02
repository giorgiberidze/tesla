import hashlib
import base64
import sys

# Ed25519 curve parameters
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p-2, p)) % p
sqrt_m1 = pow(2, (p-1)//4, p)

def modp_inv(x):
    return pow(x, p - 2, p)

def recover_x(y, sign):
    if y >= p: return None
    x2 = (y*y - 1) * modp_inv(d*y*y + 1) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p+3)//8, p)
    if (x*x - x2) % p != 0:
        x = x * sqrt_m1 % p
    if (x*x - x2) % p != 0:
        return None
    if x & 1 != sign:
        x = p - x
    return x

def point_add(P, Q):
    A = (P[1]-P[0]) * (Q[1]-Q[0]) % p
    B = (P[1]+P[0]) * (Q[1]+Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G2, H = B-A, D-C, D+C, B+A
    return (E*F % p, G2*H % p, F*G2 % p, E*H % p)

def point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q

def point_compress(P):
    zinv = modp_inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")

def point_decompress(s):
    if len(s) != 32: return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    if x is None: return None
    return (x, y, 1, x*y % p)

Gy = 4 * modp_inv(5) % p
Gx = recover_x(Gy, 0)
G = (Gx, Gy, 1, Gx * Gy % p)

def ed25519_verify_msg_bytes(A_bytes, R_bytes, S, msg_bytes):
    A_point = point_decompress(A_bytes)
    R_point = point_decompress(R_bytes)
    if A_point is None or R_point is None:
        return False, "decompress failed"
    k_hash = hashlib.sha512(R_bytes + A_bytes + msg_bytes).digest()
    k = int.from_bytes(k_hash, "little") % q
    lhs = point_mul(8 * S % q, G)
    rhs = point_add(point_mul(8, R_point), point_mul(8 * k % q, A_point))
    return point_compress(lhs) == point_compress(rhs), "ok"

# Known values
prod_key = bytes.fromhex("3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b")
eu_sig = bytes.fromhex("378e4ed382bff3b44de809cc9fbe6b91376b911197e955e72ccb781bf13d93cbd4735bdca02f639839aa18042f551490206e234087c846ef97c464ceffba7e09")
R_bytes = eu_sig[:32]
S = int.from_bytes(eu_sig[32:], "little")

# Precomputed hashes (no 7.7GB re-read needed)
raw_sha512  = base64.b64decode("IbhFKP/CeTG44TK7REW4NDzVHuuVVLSYU153fd3/FZbAWzaKJluzahM0WSrquddDMyrLOr6ElxmezCd71j3iVg==")
bytes_used_sha512 = base64.b64decode("v2xRwj7qfQmLdfuirRo6Ula5mZq26CYkJ40L1KYH8K2lGHSvedl5H7NKSybmceT/Adv/7rHU+qfTMcJIg6DMtw==")
raw_sha256  = bytes.fromhex("8f29d4db96e859c11049f72201ae0ddf58557eaf28d9e22afa4c568c1a234dae")
bytes_used_sha256 = bytes.fromhex("c96feca851de5dd32c3dfe9ccda91949df2616832bb099040993c524faa28684")

print("=== Ed25519 variants with precomputed hashes ===\n")

# Tests using prod_key directly as public key
tests = [
    ("prod_key as pubkey, msg=SHA512(raw)", prod_key, raw_sha512),
    ("prod_key as pubkey, msg=SHA256(raw)", prod_key, raw_sha256),
    ("prod_key as pubkey, msg=SHA512(bytes_used)", prod_key, bytes_used_sha512),
    ("prod_key as pubkey, msg=SHA256(bytes_used)", prod_key, bytes_used_sha256),
]

dom2 = b"SigEd25519 no Ed25519 collisions\x01\x00"
tests += [
    ("Ed25519ph, A=prod_key, prehash=SHA512(raw)", prod_key, dom2 + raw_sha512),
    ("Ed25519ph, A=prod_key, prehash=SHA512(bytes_used)", prod_key, dom2 + bytes_used_sha512),
]

for name, A_bytes, msg in tests:
    ok, info = ed25519_verify_msg_bytes(A_bytes, R_bytes, S, msg)
    print(f"{'MATCH' if ok else 'FAIL ':5s}  {name}")

# Derive public key from prod_key as seed
print("\n=== prod_key as Ed25519 seed -> derive public key ===")
h = hashlib.sha512(prod_key).digest()
a_bits = bytearray(h[:32])
a_bits[0] &= 248
a_bits[31] &= 127
a_bits[31] |= 64
a_scalar = int.from_bytes(a_bits, "little")
A_derived = point_compress(point_mul(a_scalar, G))
print(f"Derived public key: {A_derived.hex()}")

derived_tests = [
    ("derived pubkey, msg=SHA512(raw)", A_derived, raw_sha512),
    ("derived pubkey, msg=SHA256(raw)", A_derived, raw_sha256),
    ("derived pubkey, msg=SHA512(bytes_used)", A_derived, bytes_used_sha512),
    ("derived pubkey, msg=SHA256(bytes_used)", A_derived, bytes_used_sha256),
    ("Ed25519ph, derived key, SHA512(raw)", A_derived, dom2 + raw_sha512),
    ("Ed25519ph, derived key, SHA512(bytes_used)", A_derived, dom2 + bytes_used_sha512),
]

for name, A_bytes, msg in derived_tests:
    ok, info = ed25519_verify_msg_bytes(A_bytes, R_bytes, S, msg)
    print(f"{'MATCH' if ok else 'FAIL ':5s}  {name}")

# BIP340 Schnorr with prod_key as 32-byte x-coordinate
print("\n=== BIP340 Schnorr variants ===")

def tagged_hash(tag, msg):
    tag_hash = hashlib.sha256(tag).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()

def lift_x(x_int):
    # Return point with x-coord and even y
    p_val = 2**256 - 2**32 - 977  # secp256k1 prime
    # Actually for Ed25519 curve:
    # We need the point with x-coord x_int on secp256k1
    # But prod_key is 32 bytes - could be Ed25519 x-coord or secp256k1 x-coord
    pass

# For Ed25519-based Schnorr (not BIP340/secp256k1 but similar concept):
# e = SHA256("challenge_tag" || R || P || M)
# Check: S*G == R + e*A

def schnorr_ed25519_verify(P_bytes, R_bytes, S, msg, tag=b""):
    P_point = point_decompress(P_bytes)
    R_point = point_decompress(R_bytes)
    if P_point is None or R_point is None:
        return False
    challenge = hashlib.sha256(tag + R_bytes + P_bytes + msg).digest()
    e = int.from_bytes(challenge, "little") % q
    lhs = point_mul(S, G)
    rhs = point_add(R_point, point_mul(e, P_point))
    return point_compress(lhs) == point_compress(rhs)

schnorr_tests = [
    ("Schnorr-Ed25519, msg=SHA512(raw)", prod_key, raw_sha512, b""),
    ("Schnorr-Ed25519, msg=SHA256(raw)", prod_key, raw_sha256, b""),
    ("Schnorr-Ed25519, msg=SHA512(bytes_used)", prod_key, bytes_used_sha512, b""),
    ("Schnorr-Ed25519, msg=SHA256(bytes_used)", prod_key, bytes_used_sha256, b""),
    ("Schnorr-Ed25519 derived, msg=SHA512(raw)", A_derived, raw_sha512, b""),
    ("Schnorr-Ed25519 derived, msg=SHA512(bytes_used)", A_derived, bytes_used_sha512, b""),
]

for name, P_bytes, msg, tag in schnorr_tests:
    ok = schnorr_ed25519_verify(P_bytes, R_bytes, S, msg, tag)
    print(f"{'MATCH' if ok else 'FAIL ':5s}  {name}")

# Try also: what if S and R are swapped in the signature?
print("\n=== Signature byte order variants ===")
R_swap = eu_sig[32:]
S_swap = int.from_bytes(eu_sig[:32], "little")

swap_tests = [
    ("swapped R/S, prod_key, SHA512(raw)", prod_key, R_swap, S_swap, raw_sha512),
    ("swapped R/S, prod_key, SHA512(bytes_used)", prod_key, R_swap, S_swap, bytes_used_sha512),
]
for name, A_bytes, R_b, S_val, msg in swap_tests:
    ok, _ = ed25519_verify_msg_bytes(A_bytes, R_b, S_val, msg)
    print(f"{'MATCH' if ok else 'FAIL ':5s}  {name}")

# Try: HMAC-SHA512 variants with precomputed hashes
print("\n=== HMAC-SHA512 with hash messages ===")
import hmac

hmac_key_candidates = [
    ("prod_key", prod_key),
    ("raw_sha256", raw_sha256),
    ("bytes_used_sha256", bytes_used_sha256),
    ("raw_sha512[:32]", raw_sha512[:32]),
]
hmac_msg_candidates = [
    ("raw_sha512", raw_sha512),
    ("raw_sha256", raw_sha256),
    ("bytes_used_sha512", bytes_used_sha512),
    ("bytes_used_sha256", bytes_used_sha256),
]

for kname, key in hmac_key_candidates:
    for mname, msg in hmac_msg_candidates:
        mac = hmac.new(key, msg, hashlib.sha512).digest()
        if mac == eu_sig:
            print(f"MATCH!!! HMAC-SHA512(key={kname}, msg={mname}) == eu_sig")
        elif mac[:32] == eu_sig[:32] or mac[32:] == eu_sig[32:]:
            print(f"PARTIAL: HMAC-SHA512(key={kname}, msg={mname}) half-matches")

print("\nDone.")
