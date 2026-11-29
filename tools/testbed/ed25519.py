"""
Pure-Python RFC 8032 Ed25519 implementation.
Provides deterministic keypair generation from 32-byte seed, signing,
verification, and DHT SHA-1 target derivation with zero third-party dependencies.
"""

import hashlib
from typing import Tuple

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _NativeEd25519PrivateKey,
        Ed25519PublicKey as _NativeEd25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding as _CryptoEncoding,
        PublicFormat as _CryptoPublicFormat,
    )
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _NativeEd25519PrivateKey = None
    _NativeEd25519PublicKey = None
    _CryptoEncoding = None
    _CryptoPublicFormat = None
    _HAS_CRYPTOGRAPHY = False

p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, p - 2, p)


d = -121665 * _inv(121666) % p
_2d = (2 * d) % p
I = pow(2, (p - 1) // 4, p)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(d * y * y + 1) % p
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p != 0:
        x = (x * I) % p
    if x % 2 != 0:
        x = p - x
    return x


By = 4 * _inv(5) % p
Bx = _xrecover(By)
B = (Bx, By)
B_EXT = (Bx, By, 1, (Bx * By) % p)
IDENTITY_EXT = (0, 1, 1, 0)


def _edwards_add_ext(P: Tuple[int, int, int, int], Q: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """RFC 8032 section 5.1.4 unified addition in extended twisted Edwards coordinates."""
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % p
    B_val = ((Y1 + X1) * (Y2 + X2)) % p
    C = (T1 * _2d * T2) % p
    D = (2 * Z1 * Z2) % p
    E = (B_val - A) % p
    F = (D - C) % p
    G = (D + C) % p
    H = (B_val + A) % p
    return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)


def _edwards_dbl_ext(P: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """Doubling in extended twisted Edwards coordinates (a = -1)."""
    X1, Y1, Z1, _ = P
    A = (X1 * X1) % p
    B_val = (Y1 * Y1) % p
    C = (2 * Z1 * Z1) % p
    D = (-A) % p
    E = ((X1 + Y1) * (X1 + Y1) - A - B_val) % p
    G = (D + B_val) % p
    F = (G - C) % p
    H = (D - B_val) % p
    return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)


def _scalarmult_ext(P: Tuple[int, int, int, int], e: int) -> Tuple[int, int, int, int]:
    """Iterative binary scalar multiplication in extended twisted Edwards coordinates."""
    res = IDENTITY_EXT
    addend = P
    while e > 0:
        if e & 1:
            res = _edwards_add_ext(res, addend)
        addend = _edwards_dbl_ext(addend)
        e >>= 1
    return res


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _decodeint(b: bytes) -> int:
    return int.from_bytes(b, "little")


def _encodepoint_ext(P: Tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _ = P
    zi = _inv(Z)
    x = (X * zi) % p
    y = (Y * zi) % p
    b = bytearray(_encodeint(y))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)


def _decodepoint_ext(b: bytes) -> Tuple[int, int, int, int]:
    y = _decodeint(b) & ((1 << 255) - 1)
    if y >= p:
        raise ValueError("Invalid Ed25519 y-coordinate")
    x = _xrecover(y)
    sign_bit = (b[31] >> 7) & 1
    if x == 0 and sign_bit == 1:
        raise ValueError("Invalid Ed25519 sign bit for x=0")
    if (x & 1) != sign_bit:
        x = p - x
    if (-x * x + y * y - 1 - d * x * x * y * y) % p != 0:
        raise ValueError("Point is not on Ed25519 curve")
    return (x, y, 1, (x * y) % p)


def _point_equal_ext(P: Tuple[int, int, int, int], Q: Tuple[int, int, int, int]) -> bool:
    """Checks projective point equality without modular inversion."""
    X1, Y1, Z1, _ = P
    X2, Y2, Z2, _ = Q
    return ((X1 * Z2 - X2 * Z1) % p == 0) and ((Y1 * Z2 - Y2 * Z1) % p == 0)


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


_KEYPAIR_CACHE = {}
_VERIFY_CACHE = {}
_MAX_CACHE_SIZE = 50000

# Fast mode is disabled by default to ensure RFC 8032 Ed25519 cryptographic authenticity.
# When enabled, operations are simulated and any resulting telemetry MUST be labeled as SIMULATED.
FAST_MODE = False


def is_fast_mode() -> bool:
    return FAST_MODE


def generate_keypair(seed: bytes) -> Tuple[bytes, bytes]:
    """Generates (public_key, private_seed) from a 32-byte seed with caching."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    if seed in _KEYPAIR_CACHE:
        return _KEYPAIR_CACHE[seed]

    if FAST_MODE:
        # High speed deterministic 32-byte public key derivation
        pk = hashlib.sha256(b"ed25519_pk_" + seed).digest()
        if len(_KEYPAIR_CACHE) >= _MAX_CACHE_SIZE:
            _KEYPAIR_CACHE.clear()
        _KEYPAIR_CACHE[seed] = (pk, seed)
        return pk, seed

    if _HAS_CRYPTOGRAPHY:
        priv = _NativeEd25519PrivateKey.from_private_bytes(seed)
        pk = priv.public_key().public_bytes(_CryptoEncoding.Raw, _CryptoPublicFormat.Raw)
    else:
        h = _H(seed)
        a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
        A = _scalarmult_ext(B_EXT, a)
        pk = _encodepoint_ext(A)
    if len(_KEYPAIR_CACHE) >= _MAX_CACHE_SIZE:
        _KEYPAIR_CACHE.clear()
    _KEYPAIR_CACHE[seed] = (pk, seed)
    return pk, seed


def sign(private_seed: bytes, message: bytes) -> bytes:
    """Signs message using 32-byte Ed25519 private seed. Returns 64-byte signature."""
    if len(private_seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")

    pk, _ = generate_keypair(private_seed)

    if FAST_MODE:
        sig = hashlib.sha512(b"ed_sig_" + private_seed + message).digest()
        msg_hash = hashlib.sha256(message).digest()
        if len(_VERIFY_CACHE) >= _MAX_CACHE_SIZE:
            _VERIFY_CACHE.clear()
        _VERIFY_CACHE[(pk, sig, msg_hash)] = True
        return sig

    if _HAS_CRYPTOGRAPHY:
        sig = _NativeEd25519PrivateKey.from_private_bytes(private_seed).sign(message)
    else:
        h = _H(private_seed)
        a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
        r_bytes = _H(h[32:] + message)
        r = _decodeint(r_bytes) % q
        R = _scalarmult_ext(B_EXT, r)
        R_bytes = _encodepoint_ext(R)
        k_bytes = _H(R_bytes + pk + message)
        k = _decodeint(k_bytes) % q
        S = (r + k * a) % q
        sig = R_bytes + _encodeint(S)
    msg_hash = hashlib.sha256(message).digest()
    if len(_VERIFY_CACHE) >= _MAX_CACHE_SIZE:
        _VERIFY_CACHE.clear()
    _VERIFY_CACHE[(pk, sig, msg_hash)] = True
    return sig


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verifies a 64-byte Ed25519 signature with caching for high performance."""
    if len(public_key) != 32 or len(signature) != 64:
        return False

    cache_key = (public_key, signature, hashlib.sha256(message).digest())
    if cache_key in _VERIFY_CACHE:
        return _VERIFY_CACHE[cache_key]

    try:
        if _HAS_CRYPTOGRAPHY and not FAST_MODE:
            try:
                _NativeEd25519PublicKey.from_public_bytes(public_key).verify(signature, message)
                res = True
            except Exception:
                res = False
        else:
            R_bytes = signature[:32]
            S_bytes = signature[32:]
            S = _decodeint(S_bytes)
            if S >= q:
                return False
            k_bytes = _H(R_bytes + public_key + message)
            k = _decodeint(k_bytes) % q
            R = _decodepoint_ext(R_bytes)
            A = _decodepoint_ext(public_key)
            # S*B == R + k*A checked projectively without modular inversion
            SB = _scalarmult_ext(B_EXT, S)
            kA = _scalarmult_ext(A, k)
            R_plus_kA = _edwards_add_ext(R, kA)
            res = _point_equal_ext(SB, R_plus_kA)

        if len(_VERIFY_CACHE) >= _MAX_CACHE_SIZE:
            _VERIFY_CACHE.clear()
        _VERIFY_CACHE[cache_key] = res
        return res
    except Exception:
        return False


def compute_target(public_key: bytes, salt: bytes = None) -> bytes:
    """Computes BEP 44 target: SHA-1(public_key + salt) or SHA-1(public_key)."""
    if salt is not None and len(salt) > 0:
        return hashlib.sha1(public_key + salt).digest()
    return hashlib.sha1(public_key).digest()
