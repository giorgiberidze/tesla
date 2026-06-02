"""
Stream-verify EU map with public key DERIVED from prod_key as seed.
If prod_key is actually the private key seed, the derived pubkey is what
the car has hardcoded, and this verify should return True.
"""
import hashlib, sys

EU_FILE = "C:/Users/dell/Desktop/maps/EU-2025.2-15162.ssq"
CHUNK = 1024 * 1024  # 1MB chunks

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

# Derive public key from prod_key as seed
h = hashlib.sha512(prod_key).digest()
a_bits = bytearray(h[:32])
a_bits[0] &= 248; a_bits[31] &= 127; a_bits[31] |= 64
a_scalar = int.from_bytes(a_bits, "little")
A_point = point_mul(a_scalar, G)
A_compressed = point_compress(A_point)
print(f"Derived public key: {A_compressed.hex()}")

R_bytes = eu_sig[:32]
S = int.from_bytes(eu_sig[32:], "little")
R_pt = point_decompress(R_bytes)
A_pt = point_decompress(A_compressed)

import os
raw_size = os.path.getsize(EU_FILE) - 64
print(f"Streaming {raw_size} bytes for SHA-512(R || A || M)...")

# Stream SHA-512(R || A || M)
h512 = hashlib.sha512()
h512.update(R_bytes)
h512.update(A_compressed)

done = 0
with open(EU_FILE, 'rb') as f:
    while done < raw_size:
        to_read = min(CHUNK, raw_size - done)
        chunk = f.read(to_read)
        if not chunk:
            break
        h512.update(chunk)
        done += len(chunk)
        if done % (64*1024*1024) == 0:
            print(f"  {done//(1024*1024)}MB", flush=True)

k = int.from_bytes(h512.digest(), "little") % q
lhs = point_mul(8*S%q, G)
rhs = point_add(point_mul(8, R_pt), point_mul(8*k%q, A_pt))
lhs_c = point_compress(lhs)
rhs_c = point_compress(rhs)
print(f"LHS: {lhs_c.hex()}")
print(f"RHS: {rhs_c.hex()}")
print(f"MATCH: {lhs_c == rhs_c}")

if lhs_c == rhs_c:
    print("\n*** SUCCESS! prod_key IS the private seed!")
    print("We can now SIGN the GE map content!")
    # Sign the GE content
    ge_file = "C:/Users/dell/Desktop/maps/EU-2025.2-15162-GE-try2.map"
    ge_size = os.path.getsize(ge_file) - 64
    print(f"\nSigning GE file ({ge_size} bytes)...")

    # Nonce prefix = h[32:64]
    nonce_prefix = h[32:]

    # Compute r = SHA-512(nonce_prefix || M) as integer mod q
    r_hash = hashlib.sha512()
    r_hash.update(nonce_prefix)
    with open(ge_file, 'rb') as f:
        done2 = 0
        while done2 < ge_size:
            to_read = min(CHUNK, ge_size - done2)
            chunk = f.read(to_read)
            if not chunk: break
            r_hash.update(chunk)
            done2 += len(chunk)
    r = int.from_bytes(r_hash.digest(), "little") % q

    # R = r * G
    R_pt_new = point_mul(r, G)
    R_new = point_compress(R_pt_new)

    # k = SHA-512(R || A || M) for GE content
    k_hash = hashlib.sha512()
    k_hash.update(R_new)
    k_hash.update(A_compressed)
    with open(ge_file, 'rb') as f:
        done3 = 0
        while done3 < ge_size:
            to_read = min(CHUNK, ge_size - done3)
            chunk = f.read(to_read)
            if not chunk: break
            k_hash.update(chunk)
            done3 += len(chunk)
    k2 = int.from_bytes(k_hash.digest(), "little") % q

    # S = (r + k2 * a) mod q
    S_new = (r + k2 * a_scalar) % q
    sig_new = R_new + S_new.to_bytes(32, "little")
    print(f"New signature: {sig_new.hex()}")

    # Patch into GE file
    import shutil
    out_path = "C:/Users/dell/Desktop/maps/EU-2025.2-15162-GE-try2-signedV2.map"
    shutil.copy2(ge_file, out_path)
    with open(out_path, 'r+b') as f:
        f.seek(ge_size)
        f.write(sig_new)
    print(f"Written to {out_path}")
