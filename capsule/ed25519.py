"""Pure-Python Ed25519 (RFC 8032) reference implementation.

REFERENCE-SPEED / NOT CONSTANT-TIME.  This module exists so Capsule Web
can sign and verify capsules with the Python standard library only.  It
follows the algorithm in RFC 8032 section 6 closely enough to be checked
against the RFC test vectors, and it makes no attempt at side-channel
resistance, blinding, or speed.  Do not use it to protect production
secrets where timing attacks matter; use a vetted native library there.

Keys are the RFC 8032 form: a 32-byte secret seed, from which the
32-byte public key and the signing scalar/prefix are derived with
SHA-512.  Signatures are 64 bytes (R || S) and deterministic.
"""

from __future__ import annotations

import hashlib
import os

__all__ = [
    "generate_keypair",
    "keygen",
    "public_from_seed",
    "sign",
    "verify",
]

# Field prime, group order, and curve constant for Edwards25519.
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)  # sqrt(-1) mod q


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _xrecover(y: int) -> int:
    """Recover the x coordinate for a given y (RFC 8032 ``xrecover``)."""
    xx = (y * y - 1) * pow(_D * y * y + 1, -1, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point is not on the curve")
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, -1, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)  # base point
_IDENTITY = (0, 1)


def _edwards(p, q):
    """Add two points on the twisted Edwards curve."""
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, -1, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, -1, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _to_extended(p):
    x, y = p
    return x, y, 1, x * y % _Q


def _from_extended(p):
    x, y, z, _t = p
    z_inv = pow(z, -1, _Q)
    return x * z_inv % _Q, y * z_inv % _Q


def _extended_add(p, q):
    # Hisil et al. addition for a = -1 twisted Edwards curves.
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    d = 2 * z1 * z2 % _Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q


def _extended_double(p):
    x1, y1, z1, _t1 = p
    a = x1 * x1 % _Q
    b = y1 * y1 % _Q
    c = 2 * z1 * z1 % _Q
    d = -a
    e = (x1 + y1) * (x1 + y1) - a - b
    g = d + b
    f = g - c
    h = d - b
    return e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q


def _scalarmult(p, e: int):
    """Scalar multiplication by double-and-add (not constant-time).

    Extended coordinates keep this reference implementation usable
    (one field inversion per multiplication instead of two per point
    addition); the arithmetic is still plain Python big-int work.
    """
    if e == 0:
        return _IDENTITY
    addend = _to_extended(p)
    result = _to_extended(_IDENTITY)
    for bit in bin(e)[2:]:
        result = _extended_double(result)
        if bit == "1":
            result = _extended_add(result, addend)
    return _from_extended(result)


def _encode_int(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encode_point(p) -> bytes:
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32)
    )


def _decode_int(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    y = _decode_int(data) & ((1 << 255) - 1)
    sign_bit = (data[31] >> 7) & 1
    if y >= _Q:
        raise ValueError("encoded point y coordinate out of range")
    x = _xrecover(y)
    if x & 1 != sign_bit:
        x = _Q - x
    point = (x, y)
    if not _is_on_curve(point):
        raise ValueError("point is not on the curve")
    return point


def _is_on_curve(p) -> bool:
    x, y = p
    return (-x * x + y * y - 1 - _D * x * x * y * y) % _Q == 0


def _hint(data: bytes) -> int:
    return int.from_bytes(_sha512(data), "little")


def _expand_seed(seed: bytes):
    """Return (scalar a, prefix, public key bytes) for a 32-byte seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("secret seed must be exactly 32 bytes")
    h = _sha512(bytes(seed))
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    prefix = h[32:]
    public = _encode_point(_scalarmult(_B, a))
    return a, prefix, public


def public_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte public key for a 32-byte secret seed."""
    return _expand_seed(seed)[2]


def generate_keypair(seed: bytes | None = None):
    """Generate a keypair, returning ``(public_key, secret_seed)`` bytes.

    With no argument a fresh seed is drawn from ``os.urandom``.  Passing
    a 32-byte ``seed`` derives the keypair deterministically (used by
    the RFC 8032 test-vector check; never hard-code a real seed).
    """
    if seed is None:
        seed = os.urandom(32)
    seed = bytes(seed)
    return public_from_seed(seed), seed


# Familiar alias; capsule.core.keygen returns the JSON key-file dict.
keygen = generate_keypair


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with the 32-byte secret ``seed``; return 64 bytes."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    message = bytes(message)
    a, prefix, public = _expand_seed(seed)
    r = _hint(prefix + message) % _L
    r_point = _scalarmult(_B, r)
    r_encoded = _encode_point(r_point)
    k = _hint(r_encoded + public + message)
    s = (r + k * a) % _L
    return r_encoded + _encode_int(s)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True iff ``signature`` is valid for ``message``/``public_key``.

    Malformed keys, signatures, or points return False rather than
    raising, so callers can treat every failure uniformly.
    """
    try:
        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        public_key = bytes(public_key)
        signature = bytes(signature)
        message = bytes(message)
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public_key)
        s = _decode_int(signature[32:])
        if s >= _L:
            return False
        k = _hint(signature[:32] + public_key + message)
        # Check [S]B == R + [k]A  (RFC 8032 verification equation).
        return _scalarmult(_B, s) == _edwards(r_point, _scalarmult(a_point, k))
    except (ValueError, TypeError):
        return False
