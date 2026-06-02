"""
Generate a fresh Ed25519 keypair with the cryptography library, sign
a test message, and verify with our pure-Python implementation.
Then also check what sign(EU_raw_content) gives us with a generated key.
"""
import hashlib, sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAS_CRYPTO = True
except ImportError:
    print("cryptography not available")
    HAS_CRYPTO = False

# Pure-Python Ed25519
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p-2, p)) % p
sqrt_m1 = pow(2, (p-1)//4, p)
def modp_inv(x): return pow(x, p-2, p)
def recover_x(y, sign):
    if y >= p: return None
    x2 = (y*y-1)*modp_inv(d*y*y+1)%p
    if x2==0: return None if sign else 0
    x=pow(x2,(p+3)//8,p)
    if (x*x-x2)%p!=0: x=x*sqrt_m1%p
    if (x*x-x2)%p!=0: return None
    if x&1!=sign: x=p-x
    return x
def point_add(P,Q):
    A=(P[1]-P[0])*(Q[1]-Q[0])%p; B=(P[1]+P[0])*(Q[1]+Q[0])%p
    C=2*P[3]*Q[3]*d%p; D=2*P[2]*Q[2]%p; E,F,G2,H=B-A,D-C,D+C,B+A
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

def py_verify(pub_bytes, sig, msg):
    R_b=sig[:32]; S=int.from_bytes(sig[32:],"little")
    A=point_decompress(pub_bytes); R=point_decompress(R_b)
    if A is None or R is None: return False
    k=int.from_bytes(hashlib.sha512(R_b+pub_bytes+msg).digest(),"little")%q
    lhs=point_mul(8*S%q,G)
    rhs=point_add(point_mul(8,R),point_mul(8*k%q,A))
    return point_compress(lhs)==point_compress(rhs)

if not HAS_CRYPTO:
    sys.exit(1)

# Test 1: generate fresh keypair, sign, verify with both
priv = Ed25519PrivateKey.generate()
pub_bytes = priv.public_key().public_bytes_raw()
test_msg = b"Hello Tesla map signing!"
test_sig = priv.sign(test_msg)
print(f"Generated pub:  {pub_bytes.hex()}")
print(f"Generated sig:  {test_sig.hex()}")

# Verify with cryptography
try:
    priv.public_key().verify(test_sig, test_msg)
    crypto_ok = True
except Exception as e:
    crypto_ok = False

# Verify with pure Python
py_ok = py_verify(pub_bytes, test_sig, test_msg)

print(f"cryptography verify: {crypto_ok}")
print(f"pure-Python verify:  {py_ok}")
assert crypto_ok == py_ok, "MISMATCH! Implementations disagree!"
print("AGREEMENT: both implementations agree")

# Test 2: Try to verify EU sig with prod_key using the cryptography lib directly
# (with full file read - only feasible for small messages here)
prod_key = bytes.fromhex("3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b")
eu_sig   = bytes.fromhex("378e4ed382bff3b44de809cc9fbe6b91376b911197e955e72ccb781bf13d93cbd4735bdca02f639839aa18042f551490206e234087c846ef97c464ceffba7e09")

import base64
raw_sha512 = base64.b64decode("IbhFKP/CeTG44TK7REW4NDzVHuuVVLSYU153fd3/FZbAWzaKJluzahM0WSrquddDMyrLOr6ElxmezCd71j3iVg==")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

print("\n=== Verify EU sig with prod_key (cryptography lib) ===")
try:
    pub = Ed25519PublicKey.from_public_bytes(prod_key)
    pub.verify(eu_sig, raw_sha512)
    print("VALID: SHA512(raw) as message")
except Exception:
    print("invalid: SHA512(raw) as message")

try:
    pub.verify(eu_sig, b"")
    print("VALID: empty message!")
except Exception:
    print("invalid: empty message")

# Test 3: check if prod_key is even a valid Ed25519 public key point
A = point_decompress(prod_key)
print(f"\nprod_key is valid Ed25519 point: {A is not None}")

R = point_decompress(eu_sig[:32])
print(f"EU sig R is valid Ed25519 point: {R is not None}")

# Test 4: Try signing with a synthetic key derived via sign(EU_sig)
# i.e. if we know the key that PRODUCED eu_sig by analyzing the sig structure
# S = r + k*a  (mod q), R = r*G, A = a*G
# This is a non-invertible one-way function without knowing r and a separately
print("\n=== Key recovery attempt (not feasible without r) ===")
print("Cannot recover private key from (R, S, A, M) without r - this is the DLP problem")

print("\nAll tests complete.")
