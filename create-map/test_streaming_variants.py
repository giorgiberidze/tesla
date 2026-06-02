"""
Try Ed25519 streaming with different byte counts:
1. bytes_used = 7,758,114,301 bytes (SquashFS content boundary)
2. SHA-512(prod_key || content) vs SHA-512(content || prod_key)
"""
import hashlib, os, sys

EU_FILE = "C:/Users/dell/Desktop/maps/EU-2025.2-15162.ssq"
CHUNK = 1024 * 1024

prod_key = bytes.fromhex("3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b")
eu_sig   = bytes.fromhex("378e4ed382bff3b44de809cc9fbe6b91376b911197e955e72ccb781bf13d93cbd4735bdca02f639839aa18042f551490206e234087c846ef97c464ceffba7e09")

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

R_bytes = eu_sig[:32]
S = int.from_bytes(eu_sig[32:], "little")
R_pt = point_decompress(R_bytes)

def ed25519_stream_check(A_bytes, n_bytes, extra_prefix=b""):
    """Stream n_bytes from EU file and check Ed25519 sig."""
    A_pt = point_decompress(A_bytes)
    if A_pt is None: return False, "A decompress fail"

    h512 = hashlib.sha512()
    h512.update(R_bytes)
    h512.update(A_bytes)
    if extra_prefix:
        h512.update(extra_prefix)

    done = 0
    with open(EU_FILE, 'rb') as f:
        while done < n_bytes:
            to_read = min(CHUNK, n_bytes - done)
            chunk = f.read(to_read)
            if not chunk: break
            h512.update(chunk)
            done += len(chunk)
            if done % (512*1024*1024) == 0:
                print(f"    {done//(1024*1024)}MB", flush=True)

    k = int.from_bytes(h512.digest(), "little") % q
    lhs = point_mul(8*S%q, G)
    rhs = point_add(point_mul(8, R_pt), point_mul(8*k%q, A_pt))
    return point_compress(lhs) == point_compress(rhs), "ok"

BYTES_USED = 7758114301
RAW_SIZE   = 7758114816

# Also try simple hash checks (not Ed25519)
print("=== Simple hash checks ===")
print("Computing SHA-512(prod_key || raw_content) and SHA-512(raw_content || prod_key)...")
h_pre = hashlib.sha512()
h_pre.update(prod_key)
h_post = hashlib.sha512()

done = 0
with open(EU_FILE, 'rb') as f:
    while done < RAW_SIZE:
        to_read = min(CHUNK, RAW_SIZE - done)
        chunk = f.read(to_read)
        if not chunk: break
        h_pre.update(chunk)
        h_post.update(chunk)
        done += len(chunk)
        if done % (1024*1024*1024) == 0:
            print(f"  {done//(1024*1024)}MB", flush=True)

h_post.update(prod_key)

digest_pre  = h_pre.digest()
digest_post = h_post.digest()
print(f"SHA512(prod_key || raw): {digest_pre.hex()}")
print(f"SHA512(raw || prod_key): {digest_post.hex()}")
print(f"EU sig:                  {eu_sig.hex()}")
print(f"Match pre:  {digest_pre  == eu_sig}")
print(f"Match post: {digest_post == eu_sig}")

# Now try Ed25519 with bytes_used bytes
print("\n=== Ed25519 streaming: msg = bytes_used bytes ===")
print(f"Streaming {BYTES_USED} bytes with A=prod_key...")
ok, info = ed25519_stream_check(prod_key, BYTES_USED)
print(f"MATCH: {ok}")

# Derive public key
h_seed = hashlib.sha512(prod_key).digest()
a_bits = bytearray(h_seed[:32])
a_bits[0] &= 248; a_bits[31] &= 127; a_bits[31] |= 64
a_scalar = int.from_bytes(a_bits, "little")
A_derived = point_compress(point_mul(a_scalar, G))

print(f"\nStreaming {BYTES_USED} bytes with A=derived_key...")
ok2, info2 = ed25519_stream_check(A_derived, BYTES_USED)
print(f"MATCH: {ok2}")

print("\nDone.")
