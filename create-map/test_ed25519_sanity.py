"""
Validate our pure-Python Ed25519 against cryptography library test vectors,
then try verify EU sig with cryptography library for confidence.
"""
import hashlib, sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    print("cryptography library not available")

# ---- pure-Python Ed25519 (same as before) ----
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p-2, p)) % p
sqrt_m1 = pow(2, (p-1)//4, p)

def modp_inv(x): return pow(x, p-2, p)

def recover_x(y, sign):
    if y >= p: return None
    x2 = (y*y-1)*modp_inv(d*y*y+1) % p
    if x2 == 0: return None if sign else 0
    x = pow(x2, (p+3)//8, p)
    if (x*x-x2)%p != 0: x = x*sqrt_m1 % p
    if (x*x-x2)%p != 0: return None
    if x&1 != sign: x = p-x
    return x

def point_add(P,Q):
    A=(P[1]-P[0])*(Q[1]-Q[0])%p; B=(P[1]+P[0])*(Q[1]+Q[0])%p
    C=2*P[3]*Q[3]*d%p; D=2*P[2]*Q[2]%p
    E,F,G2,H=B-A,D-C,D+C,B+A
    return(E*F%p,G2*H%p,F*G2%p,E*H%p)

def point_mul(s,P):
    Q=(0,1,1,0)
    while s>0:
        if s&1: Q=point_add(Q,P)
        P=point_add(P,P); s>>=1
    return Q

def point_compress(P):
    zi=modp_inv(P[2]); x=P[0]*zi%p; y=P[1]*zi%p
    return int.to_bytes(y|((x&1)<<255),32,"little")

def point_decompress(s):
    if len(s)!=32: return None
    y=int.from_bytes(s,"little"); sign=y>>255; y&=(1<<255)-1
    x=recover_x(y,sign)
    if x is None: return None
    return(x,y,1,x*y%p)

Gy=4*modp_inv(5)%p; Gx=recover_x(Gy,0); G=(Gx,Gy,1,Gx*Gy%p)

def py_ed25519_verify(A_bytes, sig, msg):
    R_bytes=sig[:32]; S=int.from_bytes(sig[32:],"little")
    A=point_decompress(A_bytes); R=point_decompress(R_bytes)
    if A is None or R is None: return False
    k=int.from_bytes(hashlib.sha512(R_bytes+A_bytes+msg).digest(),"little")%q
    lhs=point_mul(8*S%q,G)
    rhs=point_add(point_mul(8,R),point_mul(8*k%q,A))
    return point_compress(lhs)==point_compress(rhs)

# ---- Official RFC 8032 test vector ----
# Test vector 1 from RFC 8032 Section 5.1
sk_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae3d55")
msg_tv  = b""
sig_tv  = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a"
    "84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46b"
    "d25bf5f0595bbe24655141438e7a100b")
pub_tv  = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

print("=== RFC 8032 Test Vector 1 ===")
if HAS_CRYPTO:
    priv = Ed25519PrivateKey.from_private_bytes(sk_seed)
    computed_sig = priv.sign(msg_tv)
    computed_pub = priv.public_key().public_bytes_raw()
    print(f"cryptography lib pubkey match: {computed_pub == pub_tv}")
    print(f"cryptography lib sig match:    {computed_sig == sig_tv}")
    try:
        priv.public_key().verify(sig_tv, msg_tv)
        print("cryptography lib verify: VALID")
    except Exception as e:
        print(f"cryptography lib verify: INVALID ({e})")

py_result = py_ed25519_verify(pub_tv, sig_tv, msg_tv)
print(f"pure-Python verify: {'VALID' if py_result else 'INVALID'}")

# Test vector 2 from RFC 8032
sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4d0bd6f")
pub2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
msg2 = bytes.fromhex("72")
sig2 = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540"
    "a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c"
    "387b2eaeb4302aeeb00d291612bb0c00")

print("\n=== RFC 8032 Test Vector 2 ===")
py_result2 = py_ed25519_verify(pub2, sig2, msg2)
print(f"pure-Python verify: {'VALID' if py_result2 else 'INVALID'}")
if HAS_CRYPTO:
    try:
        Ed25519PublicKey.from_public_bytes(pub2).verify(sig2, msg2)
        print("cryptography lib verify: VALID")
    except Exception as e:
        print(f"cryptography lib verify: INVALID ({e})")

# Now test our EU sig with prod_key directly using cryptography lib
prod_key = bytes.fromhex("3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b")
eu_sig   = bytes.fromhex("378e4ed382bff3b44de809cc9fbe6b91376b911197e955e72ccb781bf13d93cbd4735bdca02f639839aa18042f551490206e234087c846ef97c464ceffba7e09")

print("\n=== EU sig vs prod_key with small message tests (cryptography lib) ===")
if HAS_CRYPTO:
    import base64
    raw_sha512 = base64.b64decode("IbhFKP/CeTG44TK7REW4NDzVHuuVVLSYU153fd3/FZbAWzaKJluzahM0WSrquddDMyrLOr6ElxmezCd71j3iVg==")
    bytes_used_sha512 = base64.b64decode("v2xRwj7qfQmLdfuirRo6Ula5mZq26CYkJ40L1KYH8K2lGHSvedl5H7NKSybmceT/Adv/7rHU+qfTMcJIg6DMtw==")
    raw_sha256 = bytes.fromhex("8f29d4db96e859c11049f72201ae0ddf58557eaf28d9e22afa4c568c1a234dae")

    pub_key_obj = Ed25519PublicKey.from_public_bytes(prod_key)
    for name, msg in [
        ("SHA512(raw)", raw_sha512),
        ("SHA256(raw)", raw_sha256),
        ("SHA512(bytes_used)", bytes_used_sha512),
    ]:
        try:
            pub_key_obj.verify(eu_sig, msg)
            print(f"VALID: {name}")
        except Exception as e:
            print(f"invalid: {name}")
else:
    print("cryptography lib not available, skipping")

print("\nPure-Python implementation is", "CORRECT" if py_result and py_result2 else "BUGGED")
