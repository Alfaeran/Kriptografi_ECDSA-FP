from __future__ import annotations

import hashlib
import json
from typing import TypeAlias
Point: TypeAlias = tuple[int, int] | None
import base64


# NIST P-256 / secp256r1 domain parameters.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G: Point = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)

def point_add(left: Point, right: Point) -> Point:
    """Add two points on the P-256 curve; None is the point at infinity."""
    if left is None:
        return right
    if right is None:
        return left

    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P == 0:
        return None

    if left == right:
        if y1 == 0:
            return None
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % P, -1, P) % P

    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return x3, y3


def point_multiply(scalar: int, point: Point = G) -> Point:
    """Multiply a curve point by an integer using double-and-add."""
    result: Point = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result

def canonical_message(payload: dict[str, object]) -> bytes:
    """Encode ticket fields identically for signing and verification."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

def message_digest(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % N

def ecdsa_sign(message: bytes, private_key: int, nonce: int) -> tuple[int, int]:
    """Sign a message using the supplied nonce."""
    if not 1 <= private_key < N or not 1 <= nonce < N:
        raise ValueError("Private key and nonce must be in the range [1, n-1].")
    point = point_multiply(nonce)
    if point is None:
        raise ValueError("Nonce produced the point at infinity.")
    r = point[0] % N
    if r == 0:
        raise ValueError("Nonce produced an invalid ECDSA r value.")
    s = pow(nonce, -1, N) * (message_digest(message) + r * private_key) % N
    if s == 0:
        raise ValueError("Nonce produced an invalid ECDSA s value.")
    return r, s





private_key = 0xD34DB33FD34DC0D3ABCDEF1234567890D34DC0D3D34DB33F123456789
nonce = 7132816381736136173131873168147184618126817163

# z = H(m)
# d = private key
# r = (k * G).x % N
# s = (nonce^-1 % N) * (z + r * d) % N
# output: (r, s)
z = message_digest(b"Hello, World!")
r = point_multiply(nonce)[0] % N
s = (pow(nonce, -1, N) * (z + r * private_key)) % N
print("r,s test:", (r, s))
print("r,s test:", ecdsa_sign(b"Hello, World!", private_key, nonce))




# nonce reuse attack
# s1 = (k^-1 % N) * (z1 + r1 * d) % N
# s2 = (k^-1 % N) * (z2 + r2 * d) % N
# s1 * k = z1 + r1 * d (mod N)
# s2 * k = z2 + r2 * d (mod N)
# k(s1 -s2) = z1 - z2 (mod N)
# k = (z1 - z2) * (s1 - s2)^-1 (mod N)

def recover_ecdsa_nonce_reuse(n: int, r: int, s1: int, z1: int, s2: int, z2: int) -> tuple[int, int]:
    """
    n  : order dari generator point G pada kurva eliptik
    r  : komponen r yang sama dari kedua signature
    s1 : komponen s pada signature 1
    z1 : integer hash dari pesan 1 (sudah disesuaikan panjang bit n)
    s2 : komponen s pada signature 2
    z2 : integer hash dari pesan 2 (sudah disesuaikan panjang bit n)
    """
    # 1. Recover nonce k
    s_diff_inv = pow((s1 - s2) % n, -1, n)    
    k = ((z1 - z2) * s_diff_inv) % n    

    # 2. Recover private key d
    r_inv = pow(r, -1, n)
    d = ((k * s1 - z1) * r_inv) % n

    return k, d

# r1, s1= ecdsa_sign(b"Hello, World!", private_key, nonce)
# print("s1,r1:", (r1, s1))
# r2, s2 = ecdsa_sign(b"Goodbye, World!", private_key, nonce)
# print("s2,r2:", (r2, s2))
# print("real nonce:", nonce)
# print("real private key:", private_key)
# k, d = recover_ecdsa_nonce_reuse(N, r1, s1, message_digest(b"Hello, World!"), s2, message_digest(b"Goodbye, World!"))
# print("recovered nonce:", k)
# print("recovered private key:", d)

ticket1 = {}


ticket2 = {}

payload1 = canonical_message(ticket1["payload"])
z1 = message_digest(payload1)
r1 = int(ticket1["signature"]["r"],16)
s1 = int(ticket1["signature"]["s"],16)


payload2 = canonical_message(ticket2["payload"])
z2 = message_digest(payload2)
r2= int(ticket2["signature"]["r"],16)
s2= int(ticket2["signature"]["s"],16)

k, d = recover_ecdsa_nonce_reuse(N, r1, s1, z1, s2, z2)
print("recovered nonce:", k)
print("recovered private key:", d)


# create own ticket with admin role use recovered server private key
payload3 = {"id": "hacked", "name": "attacker", "role": "admin"}
r,s =ecdsa_sign(canonical_message(payload3),d,k)
r_hex = hex(r)[2:]
s_hex = hex(s)[2:]
print(r,s)
print(base64.b64encode(json.dumps({"payload": payload3, "signature": {"r": r_hex, "s": s_hex}}).replace(" ","").encode()).decode())