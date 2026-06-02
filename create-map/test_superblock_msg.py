"""
Test Ed25519 verification with small/metadata messages:
- SquashFS superblock (96 bytes)
- bytes_used field (8 bytes)
- file name/version string combos
- superblock + various fields
"""
import hashlib, struct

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

def verify(A_bytes, sig, msg):
    R_b=sig[:32]; S=int.from_bytes(sig[32:],"little")
    A=point_decompress(A_bytes); R=point_decompress(R_b)
    if A is None or R is None: return False
    k=int.from_bytes(hashlib.sha512(R_b+A_bytes+msg).digest(),"little")%q
    lhs=point_mul(8*S%q,G)
    rhs=point_add(point_mul(8,R),point_mul(8*k%q,A))
    return point_compress(lhs)==point_compress(rhs)

prod_key = bytes.fromhex("3158df8ad91bee1c9bc29fc54ca7d48ec847b2914fe0a0e5bda56ae575a0ea2b")
eu_sig   = bytes.fromhex("378e4ed382bff3b44de809cc9fbe6b91376b911197e955e72ccb781bf13d93cbd4735bdca02f639839aa18042f551490206e234087c846ef97c464ceffba7e09")

EU_FILE = "C:/Users/dell/Desktop/maps/EU-2025.2-15162.ssq"
with open(EU_FILE, 'rb') as f:
    superblock = f.read(96)  # SquashFS superblock

print(f"SquashFS superblock ({len(superblock)} bytes): {superblock.hex()}")

# Parse some fields
magic, inodes, mtime, block_size, fragments, compression = struct.unpack_from('<IIIIIH', superblock, 0)
bytes_used = struct.unpack_from('<Q', superblock, 40)[0]
print(f"magic=0x{magic:08x} bytes_used={bytes_used}")

# Known file details
file_size = 7758114880
raw_size  = file_size - 64  # 7758114816

# Derived public key from prod_key as seed
h_seed = hashlib.sha512(prod_key).digest()
a_bits = bytearray(h_seed[:32])
a_bits[0] &= 248; a_bits[31] &= 127; a_bits[31] |= 64
a_scalar = int.from_bytes(a_bits, "little")
A_derived = point_compress(point_mul(a_scalar, G))

keys = [("prod_key", prod_key), ("derived", A_derived)]

print("\n=== Superblock and metadata message tests ===")
messages = [
    ("superblock", superblock),
    ("superblock_sha256", hashlib.sha256(superblock).digest()),
    ("superblock_sha512", hashlib.sha512(superblock).digest()),
    ("bytes_used_le64", struct.pack('<Q', bytes_used)),
    ("raw_size_le64", struct.pack('<Q', raw_size)),
    ("file_size_le64", struct.pack('<Q', file_size)),
    ("empty", b""),
    ("filename_eu", b"EU-2025.2-15162.ssq"),
    ("filename_eu_noext", b"EU-2025.2-15162"),
    ("navver", b"2025.2"),
    ("navver_full", b"EU-2025.2-15162"),
    # Combinations
    ("bytes_used_bytes+superblock", struct.pack('<Q', bytes_used) + superblock),
    ("superblock+sha256raw", superblock + bytes.fromhex("8f29d4db96e859c11049f72201ae0ddf58557eaf28d9e22afa4c568c1a234dae")),
]

for kname, A_bytes in keys:
    for mname, msg in messages:
        ok = verify(A_bytes, eu_sig, msg)
        if ok:
            print(f"MATCH!!! key={kname} msg={mname}")

print("All small-message tests done (no match = no output above this line)")

# Also: try SHA-256(superblock) and SHA-512(superblock) as verification hash
raw_sha256 = bytes.fromhex("8f29d4db96e859c11049f72201ae0ddf58557eaf28d9e22afa4c568c1a234dae")
import base64
raw_sha512 = base64.b64decode("IbhFKP/CeTG44TK7REW4NDzVHuuVVLSYU153fd3/FZbAWzaKJluzahM0WSrquddDMyrLOr6ElxmezCd71j3iVg==")
bytes_used_sha256 = bytes.fromhex("c96feca851de5dd32c3dfe9ccda91949df2616832bb099040993c524faa28684")
bytes_used_sha512 = base64.b64decode("v2xRwj7qfQmLdfuirRo6Ula5mZq26CYkJ40L1KYH8K2lGHSvedl5H7NKSybmceT/Adv/7rHU+qfTMcJIg6DMtw==")

# Try superblock hash + raw hash combinations
extra_msgs = [
    ("sb+raw_sha256", superblock + raw_sha256),
    ("sb+raw_sha512", superblock + raw_sha512),
    ("raw_sha256+sb", raw_sha256 + superblock),
    ("sb+bytes_used_sha256", superblock + bytes_used_sha256),
    ("raw_sha256+bytes_used_sha256", raw_sha256 + bytes_used_sha256),
    ("raw_sha512+bytes_used_sha512", raw_sha512 + bytes_used_sha512),
]
for kname, A_bytes in keys:
    for mname, msg in extra_msgs:
        ok = verify(A_bytes, eu_sig, msg)
        if ok:
            print(f"MATCH!!! key={kname} msg={mname}")
print("Combination tests done.")
