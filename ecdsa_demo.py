"""Educational ECDSA implementation for the local ticketing demo."""

from __future__ import annotations

import hashlib
import json
from typing import TypeAlias

Point: TypeAlias = tuple[int, int] | None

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


def ecdsa_verify(message: bytes, signature: tuple[int, int], public_key: Point) -> bool:
    if public_key is None:
        return False
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False

    inverse_s = pow(s, -1, N)
    z = message_digest(message)
    point = point_add(
        point_multiply(z * inverse_s % N),
        point_multiply(r * inverse_s % N, public_key),
    )
    return point is not None and point[0] % N == r


def point_to_hex(point: Point) -> dict[str, str] | None:
    if point is None:
        return None
    return {"x": f"{point[0]:064x}", "y": f"{point[1]:064x}"}
