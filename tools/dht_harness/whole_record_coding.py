#!/usr/bin/env python3
"""
Kotlin-compatible WholeRecordCoding, GF(256) Reed-Solomon, and AES-256-GCM probe frame codec.

Matches ``WholeRecordCoding.kt``, ``ErasureCodingEngine.kt``, ``HkdfSha512.kt``, and
``BinaryFrameCodec.kt`` byte-for-byte so Tier-4 v2 longitudinal probes exercise authentic
whole-record erasure decoding, SHA-256 commitment verification, and AEAD decryption.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import random
import struct
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

try:
    from tools.testbed import ed25519
except ImportError:
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tools.testbed import ed25519

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM

    #: True when the cryptography package provides native AES-256-GCM.
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _CryptoAESGCM = None
    _HAS_CRYPTOGRAPHY = False

#: Fixed 900-byte BEP-44 frame size matching ``BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES``.
LOGICAL_BYTES: int = 900
#: AES-256-GCM key size in bytes.
KEY_SIZE_BYTES: int = 32
#: AES-256-GCM initialization vector length in bytes.
IV_SIZE_BYTES: int = 12
#: AES-256-GCM authentication tag length in bytes.
TAG_SIZE_BYTES: int = 16
#: Inner padded plaintext / ciphertext size in bytes (900 - 12 - 16 = 872).
CIPHERTEXT_SIZE_BYTES: int = LOGICAL_BYTES - IV_SIZE_BYTES - TAG_SIZE_BYTES
#: Fixed inner plaintext header length in bytes (type + seqNum + ackNum + timestampUTC).
INNER_HEADER_SIZE_BYTES: int = 13
#: Inner message type byte for direct text probes (matching ``BinaryFrameCodec.TYPE_TEXT_MESSAGE``).
PROBE_FRAME_TYPE_TEXT: int = 0x02

#: SHA-512 digest output size in bytes for HKDF-SHA512.
_HKDF_HASH_LEN: int = 64


def hkdf_sha512_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """Expand ``prk`` with ``info`` to ``length`` bytes using RFC 5869 HKDF-Expand (HMAC-SHA-512)."""
    if length <= 0 or length > 255 * _HKDF_HASH_LEN:
        raise ValueError(f"Invalid HKDF-Expand output length: {length}")
    blocks = (length + _HKDF_HASH_LEN - 1) // _HKDF_HASH_LEN
    okm = bytearray()
    prev = b""
    for counter in range(1, blocks + 1):
        mac = hmac.new(prk, digestmod=hashlib.sha512)
        if prev:
            mac.update(prev)
        if info:
            mac.update(info)
        mac.update(bytes([counter]))
        prev = mac.digest()
        okm.extend(prev)
    return bytes(okm[:length])


def aes256_gcm_encrypt(
    key: bytes,
    iv: bytes,
    plaintext: bytes,
    aad: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """Encrypt ``plaintext`` with AES-256-GCM, returning ``(tag_16b, ciphertext)``."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Invalid AES-256 key length: {len(key)}")
    if len(iv) != IV_SIZE_BYTES:
        raise ValueError(f"Invalid GCM IV length: {len(iv)}")
    if _HAS_CRYPTOGRAPHY and _CryptoAESGCM is not None:
        cipher = _CryptoAESGCM(key)
        ct_and_tag = cipher.encrypt(iv, plaintext, aad)
        return ct_and_tag[-TAG_SIZE_BYTES:], ct_and_tag[:-TAG_SIZE_BYTES]
    from Cryptodome.Cipher import AES  # type: ignore[import-not-found]

    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return tag, ciphertext


def aes256_gcm_decrypt(
    key: bytes,
    iv: bytes,
    tag: bytes,
    ciphertext: bytes,
    aad: Optional[bytes] = None,
) -> bytes:
    """Decrypt ``ciphertext`` and authenticate ``tag`` with AES-256-GCM."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Invalid AES-256 key length: {len(key)}")
    if len(iv) != IV_SIZE_BYTES:
        raise ValueError(f"Invalid GCM IV length: {len(iv)}")
    if len(tag) != TAG_SIZE_BYTES:
        raise ValueError(f"Invalid GCM tag length: {len(tag)}")
    if _HAS_CRYPTOGRAPHY and _CryptoAESGCM is not None:
        cipher = _CryptoAESGCM(key)
        return cipher.decrypt(iv, ciphertext + tag, aad)
    from Cryptodome.Cipher import AES  # type: ignore[import-not-found]

    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def pack_aead_frame(
    key: bytes,
    plaintext: bytes,
    aad: Optional[bytes] = None,
    iv: Optional[bytes] = None,
) -> bytes:
    """Pack an 872-byte inner plaintext into a 900-byte ``IV || TAG || CIPHERTEXT`` AEAD frame."""
    if len(plaintext) != CIPHERTEXT_SIZE_BYTES:
        raise ValueError(f"Expected {CIPHERTEXT_SIZE_BYTES} plaintext bytes, got {len(plaintext)}")
    nonce = os.urandom(IV_SIZE_BYTES) if iv is None else iv
    tag, ciphertext = aes256_gcm_encrypt(key, nonce, plaintext, aad)
    return nonce + tag + ciphertext


def unpack_aead_frame(
    key: bytes,
    frame: bytes,
    aad: Optional[bytes] = None,
) -> bytes:
    """Authenticate and decrypt a 900-byte ``IV || TAG || CIPHERTEXT`` AEAD frame."""
    if len(frame) != LOGICAL_BYTES:
        raise ValueError(f"Expected {LOGICAL_BYTES} frame bytes, got {len(frame)}")
    iv = frame[:IV_SIZE_BYTES]
    tag = frame[IV_SIZE_BYTES : IV_SIZE_BYTES + TAG_SIZE_BYTES]
    ciphertext = frame[IV_SIZE_BYTES + TAG_SIZE_BYTES :]
    return aes256_gcm_decrypt(key, iv, tag, ciphertext, aad)


def pack_probe_aead_frame(
    msg_key: bytes,
    base_target: bytes,
    msg_id: str,
    seq_num: int,
    timestamp_sec: int,
    iv: bytes,
) -> bytes:
    """
    Build an authentic 900-byte PQChat probe frame with the 13-byte inner header.

    Layout inside the 872-byte plaintext:
    ``type(1B) || seqNum(2B BE) || ackNum(2B BE) || timestampUTC(8B BE) || msgIdLen(2B BE) || msgId || pad``.
    """
    msg_bytes = msg_id.encode("utf-8")
    max_body = CIPHERTEXT_SIZE_BYTES - INNER_HEADER_SIZE_BYTES - 2
    if len(msg_bytes) > max_body:
        raise ValueError(f"msg_id UTF-8 length {len(msg_bytes)} exceeds probe frame body {max_body}")
    plaintext = bytearray(CIPHERTEXT_SIZE_BYTES)
    struct.pack_into(
        ">BHHq",
        plaintext,
        0,
        PROBE_FRAME_TYPE_TEXT,
        seq_num & 0xFFFF,
        0,
        int(timestamp_sec),
    )
    struct.pack_into(">H", plaintext, INNER_HEADER_SIZE_BYTES, len(msg_bytes))
    body_start = INNER_HEADER_SIZE_BYTES + 2
    plaintext[body_start : body_start + len(msg_bytes)] = msg_bytes
    pad_seed = hashlib.sha256(msg_key + base_target + msg_bytes).digest()
    pos = body_start + len(msg_bytes)
    counter = 0
    while pos < CIPHERTEXT_SIZE_BYTES:
        block = hashlib.sha256(pad_seed + counter.to_bytes(4, "big")).digest()
        take = min(len(block), CIPHERTEXT_SIZE_BYTES - pos)
        plaintext[pos : pos + take] = block[:take]
        pos += take
        counter += 1
    return pack_aead_frame(msg_key, bytes(plaintext), aad=base_target, iv=iv)


def unpack_probe_aead_frame(
    msg_key: bytes,
    base_target: bytes,
    frame: bytes,
) -> Tuple[bool, str]:
    """Decrypt and verify a 900-byte probe frame, returning ``(ok, decoded_msg_id_or_error)``."""
    try:
        plaintext = unpack_aead_frame(msg_key, frame, aad=base_target)
    except Exception:
        return False, "AEAD_DECRYPT_FAILED"
    msg_type, _seq_num, _ack_num, _ts = struct.unpack_from(">BHHq", plaintext, 0)
    if msg_type != PROBE_FRAME_TYPE_TEXT:
        return False, "INVALID_FRAME_TYPE"
    msg_len = struct.unpack_from(">H", plaintext, INNER_HEADER_SIZE_BYTES)[0]
    body_start = INNER_HEADER_SIZE_BYTES + 2
    if body_start + msg_len > len(plaintext):
        return False, "INVALID_MSG_ID_LENGTH"
    try:
        msg_id = plaintext[body_start : body_start + msg_len].decode("utf-8")
    except UnicodeDecodeError:
        return False, "INVALID_MSG_ID_UTF8"
    return True, msg_id


class ErasureCodingEngine:
    """Systematic GF(256) Reed-Solomon engine matching ``ErasureCodingEngine.kt`` byte-for-byte."""

    #: Maximum number of systematic data shards supported per block.
    MAX_DATA_SHARDS: int = 8
    #: Maximum total shards (data plus parity) supported per block.
    MAX_TOTAL_SHARDS: int = 12
    #: Maximum byte length of any single shard.
    MAX_SHARD_BYTES: int = 800
    #: Galois field cardinality GF(2^8).
    _FIELD_SIZE: int = 256
    #: Multiplicative group order in GF(2^8).
    _FIELD_ORDER: int = 255
    #: Primitive polynomial matching ``ErasureCodingEngine.kt`` (x^8 + x^4 + x^3 + x^2 + 1).
    _PRIMITIVE_POLYNOMIAL: int = 0x11D

    #: Precomputed GF(256) discrete logarithm lookup table.
    _LOG: List[int] = [0] * _FIELD_SIZE
    #: Precomputed GF(256) antilogarithm (exponential) lookup table.
    _EXP: List[int] = [0] * (_FIELD_ORDER * 2)

    @classmethod
    def _init_tables(cls) -> None:
        """Populate GF(256) log and antilog lookup tables once."""
        if cls._EXP[0] != 0:
            return
        element = 1
        for exp_idx in range(cls._FIELD_ORDER):
            cls._LOG[element] = exp_idx
            cls._EXP[exp_idx] = element
            element <<= 1
            if element >= cls._FIELD_SIZE:
                element ^= cls._PRIMITIVE_POLYNOMIAL
        for exp_idx in range(cls._FIELD_ORDER, len(cls._EXP)):
            cls._EXP[exp_idx] = cls._EXP[exp_idx - cls._FIELD_ORDER]

    @classmethod
    def _mul(cls, left: int, right: int) -> int:
        """Multiply two GF(256) field elements."""
        if left == 0 or right == 0:
            return 0
        return cls._EXP[cls._LOG[left] + cls._LOG[right]]

    @classmethod
    def _inv(cls, value: int) -> int:
        """Compute the multiplicative inverse of a nonzero GF(256) element."""
        return cls._EXP[cls._FIELD_ORDER - cls._LOG[value]]

    @classmethod
    def _valid_dimensions(cls, data_shards: int, total_shards: int, payload_size: int) -> bool:
        """Return True when block dimensions satisfy Kotlin engine constraints."""
        return (
            1 <= data_shards <= cls.MAX_DATA_SHARDS
            and data_shards <= total_shards <= cls.MAX_TOTAL_SHARDS
            and 1 <= payload_size <= data_shards * cls.MAX_SHARD_BYTES
        )

    @staticmethod
    def shard_size(payload_size: int, data_shards: int) -> int:
        """Return the padded shard length in bytes for ``payload_size`` and ``data_shards``."""
        return (payload_size + data_shards - 1) // data_shards

    @classmethod
    def _generator_row(cls, index: int, data_shards: int) -> List[int]:
        """Return the systematic identity or Cauchy parity generator row for shard ``index``."""
        if index < data_shards:
            row = [0] * data_shards
            row[index] = 1
            return row
        return [cls._inv(index ^ col) for col in range(data_shards)]

    @classmethod
    def _combine_into(
        cls,
        output: bytearray,
        offset: int,
        length: int,
        coefficients: Sequence[int],
        sources: Sequence[bytes | bytearray],
    ) -> None:
        """Accumulate a linear combination of ``sources`` into ``output[offset:offset+length]`` over GF(256)."""
        for idx, coeff in enumerate(coefficients):
            if coeff == 0:
                continue
            src = sources[idx]
            for pos in range(length):
                output[offset + pos] ^= cls._mul(coeff, src[pos])

    @classmethod
    def _invert_matrix(cls, matrix: List[List[int]]) -> List[List[int]]:
        """Invert a square GF(256) decoding matrix using Gauss-Jordan elimination."""
        size = len(matrix)
        rows = [row[:] + [1 if c == r else 0 for c in range(size)] for r, row in enumerate(matrix)]
        for col in range(size):
            pivot = next(r for r in range(col, size) if rows[r][col] != 0)
            rows[pivot], rows[col] = rows[col], rows[pivot]
            pivot_row = rows[col]
            scale = cls._inv(pivot_row[col])
            for entry in range(col, len(pivot_row)):
                pivot_row[entry] = cls._mul(pivot_row[entry], scale)
            for r_idx, row in enumerate(rows):
                factor = row[col]
                if r_idx == col or factor == 0:
                    continue
                for entry in range(col, len(row)):
                    row[entry] ^= cls._mul(factor, pivot_row[entry])
        return [row[size : size * 2] for row in rows]

    @classmethod
    def encode(cls, payload: bytes, data_shards: int, total_shards: int) -> List[bytes]:
        """Encode ``payload`` into ``data_shards`` systematic shards plus parity shards."""
        cls._init_tables()
        if not cls._valid_dimensions(data_shards, total_shards, len(payload)):
            raise ValueError("Invalid erasure block dimensions")
        size = cls.shard_size(len(payload), data_shards)
        shards = [bytearray(size) for _ in range(total_shards)]
        for idx in range(data_shards):
            start = idx * size
            if start >= len(payload):
                break
            end = min(start + size, len(payload))
            shards[idx][: end - start] = payload[start:end]
        sources = shards[:data_shards]
        for idx in range(data_shards, total_shards):
            cls._combine_into(shards[idx], 0, size, cls._generator_row(idx, data_shards), sources)
        return [bytes(s) for s in shards]

    @classmethod
    def recover(
        cls,
        shards: Sequence[Optional[bytes]],
        data_shards: int,
        total_shards: int,
        payload_size: int,
    ) -> Optional[bytes]:
        """Recover the original ``payload_size`` bytes from at least ``data_shards`` valid shards."""
        cls._init_tables()
        if not cls._valid_dimensions(data_shards, total_shards, payload_size) or len(shards) != total_shards:
            return None
        size = cls.shard_size(payload_size, data_shards)
        selected: List[int] = []
        for idx, shard in enumerate(shards):
            if shard is None:
                continue
            if len(shard) != size:
                return None
            if len(selected) < data_shards:
                selected.append(idx)
        if len(selected) < data_shards:
            return None

        sources: List[bytes] = [shards[idx] for idx in selected if shards[idx] is not None]
        decoding_rows: Optional[List[List[int]]] = None
        if selected[-1] >= data_shards:
            decoding_rows = cls._invert_matrix([cls._generator_row(idx, data_shards) for idx in selected])

        payload = bytearray(payload_size)
        for idx in range(data_shards):
            start = idx * size
            if start >= payload_size:
                break
            length = min(size, payload_size - start)
            original = shards[idx]
            if original is not None:
                payload[start : start + length] = original[:length]
            else:
                assert decoding_rows is not None
                cls._combine_into(payload, start, length, decoding_rows[idx], sources)
        return bytes(payload)


ErasureCodingEngine._init_tables()


@dataclass
class WriteShard:
    """Pre-encoded physical BEP-44 shard ready for signing and storage publication."""

    #: Zero-based shard index (``0`` corresponds to the base rendezvous slot).
    index: int
    #: 20-byte BEP-44 SHA-1 target address for this shard.
    target: bytes
    #: 900-byte encrypted shard payload.
    value: bytes
    #: Monotonic BEP-44 sequence number used when publishing this shard.
    seq: int
    #: 32-byte Ed25519 private signing seed for ``target``.
    signing_seed: bytes
    #: 32-byte Ed25519 public key derived from ``signing_seed``.
    public_key: bytes


@dataclass
class AuthenticatedShard:
    """Verified and decrypted whole-record shard recovered from a BEP-44 or PQL1 response."""

    #: Zero-based shard index verified against header and target address.
    index: int
    #: Number of systematic data shards required for reconstruction.
    data_shards: int
    #: Total number of shards in this coded publication.
    total_shards: int
    #: BEP-44 sequence number authenticated inside the shard header.
    seq: int
    #: 32-byte SHA-256 commitment over the original 900-byte logical frame.
    commitment: bytes
    #: Decrypted Reed-Solomon piece bytes.
    piece: bytes


class WholeRecordCoding:
    """Whole-record redundancy codec matching ``WholeRecordCoding.kt`` byte-for-byte."""

    #: Maximum total shards supported for whole-record coding.
    MAX_SHARDS: int = 8
    #: Exact logical BEP-44 frame size in bytes.
    LOGICAL_BYTES: int = LOGICAL_BYTES
    #: 4-byte shard magic header (``"PQCR"``).
    MAGIC: int = 0x50514352
    #: Shard wire format version byte.
    VERSION: int = 1
    #: Length of SHA-256 frame commitment inside each shard header.
    DIGEST_BYTES: int = 32
    #: Bit shift selecting the top 3-bit XOR bucket for shard alias spreading.
    BUCKET_SHIFT: int = 5
    #: Maximum HKDF attempts used to locate a shard target in the required XOR bucket.
    ADDRESS_ATTEMPTS: int = 256

    @classmethod
    def valid_profile(cls, data_shards: int, total_shards: int) -> bool:
        """Return True for uncoded ``(1, 1)`` or valid ``(k, n)`` profiles up to ``MAX_SHARDS``."""
        return (data_shards == 1 and total_shards == 1) or (
            2 <= data_shards < total_shards <= cls.MAX_SHARDS
        )

    @staticmethod
    def _info(label: str, target: bytes, index: int, attempt: int = 0) -> bytes:
        """Construct the domain-separated HKDF info byte string matching ``WholeRecordCoding.kt``."""
        return label.encode("utf-8") + target + struct.pack(">II", index, attempt)

    @classmethod
    def derive_shard_address(cls, base_target: bytes, base_seed: bytes, index: int) -> Tuple[bytes, bytes]:
        """Derive ``(signing_seed_32b, target_20b)`` for shard ``index`` matching ``WholeRecordCoding.kt``."""
        if len(base_target) != 20 or len(base_seed) != 32:
            raise ValueError("base_target must be 20 bytes and base_seed must be 32 bytes")
        if not (0 <= index < cls.MAX_SHARDS):
            raise ValueError(f"Shard index out of range: {index}")
        if index == 0:
            return base_seed, base_target
        bucket = (base_target[0] >> cls.BUCKET_SHIFT) ^ index
        for attempt in range(cls.ADDRESS_ATTEMPTS):
            seed = hkdf_sha512_expand(
                base_seed,
                cls._info("pqchat record coding signing v1", base_target, index, attempt),
                32,
            )
            pk, _ = ed25519.generate_keypair(seed)
            target = ed25519.compute_target(pk)
            if (target[0] >> cls.BUCKET_SHIFT) == bucket:
                return seed, target
        raise RuntimeError("Unable to derive a record shard target")

    @classmethod
    def derive_shard_key(cls, base_seed: bytes, base_target: bytes, index: int) -> bytes:
        """Derive the 32-byte AES-256-GCM encryption key for shard ``index``."""
        return hkdf_sha512_expand(
            base_seed,
            cls._info("pqchat record coding encryption v1", base_target, index),
            32,
        )

    @classmethod
    def derive_shard_aad(cls, base_target: bytes, target: bytes, index: int) -> bytes:
        """Derive the domain-separated AEAD AAD binding base target, shard target, and shard index."""
        return cls._info("pqchat record coding aad v1", base_target + target, index)

    @classmethod
    def encode_record(
        cls,
        frame: bytes,
        base_target: bytes,
        base_seed: bytes,
        seq: int,
        data_shards: int,
        total_shards: int,
        deterministic_rng: Optional[random.Random] = None,
    ) -> List[WriteShard]:
        """Encode a 900-byte logical frame into ``total_shards`` ready-to-sign ``WriteShard`` records."""
        if len(frame) != cls.LOGICAL_BYTES or seq < 0 or not cls.valid_profile(data_shards, total_shards):
            raise ValueError("Invalid WholeRecordCoding.encode_record arguments")
        base_pk, _ = ed25519.generate_keypair(base_seed)
        if ed25519.compute_target(base_pk) != base_target:
            raise ValueError("base_seed does not match base_target")
        if total_shards == 1:
            return [WriteShard(0, base_target, frame, seq, base_seed, base_pk)]

        pieces = ErasureCodingEngine.encode(frame, data_shards, total_shards)
        commitment = hashlib.sha256(frame).digest()
        output: List[WriteShard] = []
        for idx, piece in enumerate(pieces):
            seed, target = cls.derive_shard_address(base_target, base_seed, idx)
            pk, _ = ed25519.generate_keypair(seed)
            key = cls.derive_shard_key(base_seed, base_target, idx)
            if deterministic_rng is not None:
                plaintext = bytearray(deterministic_rng.randbytes(CIPHERTEXT_SIZE_BYTES))
                iv = deterministic_rng.randbytes(IV_SIZE_BYTES)
            else:
                plaintext = bytearray(os.urandom(CIPHERTEXT_SIZE_BYTES))
                iv = os.urandom(IV_SIZE_BYTES)
            struct.pack_into(
                ">IBBBBq",
                plaintext,
                0,
                cls.MAGIC,
                cls.VERSION,
                data_shards,
                total_shards,
                idx,
                seq,
            )
            header_end = 16
            plaintext[header_end : header_end + cls.DIGEST_BYTES] = commitment
            piece_start = header_end + cls.DIGEST_BYTES
            plaintext[piece_start : piece_start + len(piece)] = piece
            payload = pack_aead_frame(
                key,
                bytes(plaintext),
                aad=cls.derive_shard_aad(base_target, target, idx),
                iv=iv,
            )
            output.append(WriteShard(idx, target, payload, seq, seed, pk))
        return output

    @classmethod
    def decode_shard(
        cls,
        base_target: bytes,
        base_seed: bytes,
        index: int,
        value: bytes,
        pk: bytes,
        sig: Optional[bytes],
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Optional[AuthenticatedShard]:
        """Authenticate and decrypt a single received shard record against ``base_target`` and ``index``."""
        if len(value) != cls.LOGICAL_BYTES or salt is not None or seq < 0 or len(pk) != 32:
            return None
        _seed, target = cls.derive_shard_address(base_target, base_seed, index)
        if ed25519.compute_target(pk) != target:
            return None
        if sig is not None:
            if len(sig) != 64:
                return None
            from tools.testbed import bencode

            if not ed25519.verify(pk, bencode.encode_bep44_sign_data(value, seq, None), sig):
                return None
        key = cls.derive_shard_key(base_seed, base_target, index)
        try:
            plaintext = unpack_aead_frame(key, value, aad=cls.derive_shard_aad(base_target, target, index))
        except Exception:
            return None
        magic, version, k, n, embedded_idx, embedded_seq = struct.unpack_from(">IBBBBq", plaintext, 0)
        if (
            magic != cls.MAGIC
            or version != cls.VERSION
            or n == 1
            or not cls.valid_profile(k, n)
            or embedded_idx != index
            or index >= n
            or embedded_seq != seq
        ):
            return None
        header_end = 16
        commitment = plaintext[header_end : header_end + cls.DIGEST_BYTES]
        piece_len = ErasureCodingEngine.shard_size(cls.LOGICAL_BYTES, k)
        piece_start = header_end + cls.DIGEST_BYTES
        piece = plaintext[piece_start : piece_start + piece_len]
        return AuthenticatedShard(index, k, n, seq, commitment, piece)

    @classmethod
    def recover_record(
        cls,
        shards: Sequence[AuthenticatedShard],
    ) -> Optional[Tuple[bytes, int, bool]]:
        """
        Reconstruct the 900-byte logical frame from authenticated shards.

        Returns ``(recovered_frame_900b, seq, used_parity)`` when at least ``k`` matching
        shards pass SHA-256 commitment verification, or ``None`` otherwise.
        """
        newest_first = sorted(shards, key=lambda s: s.seq, reverse=True)
        for ref in newest_first:
            by_idx: dict[int, AuthenticatedShard] = {}
            for shard in newest_first:
                if (
                    shard.seq == ref.seq
                    and shard.data_shards == ref.data_shards
                    and shard.total_shards == ref.total_shards
                    and hmac.compare_digest(shard.commitment, ref.commitment)
                    and shard.index not in by_idx
                ):
                    by_idx[shard.index] = shard
            if len(by_idx) < ref.data_shards:
                continue
            pieces: List[Optional[bytes]] = [None] * ref.total_shards
            for idx, shard in by_idx.items():
                pieces[idx] = shard.piece
            recovered = ErasureCodingEngine.recover(
                pieces, ref.data_shards, ref.total_shards, cls.LOGICAL_BYTES
            )
            if recovered is None:
                continue
            if hmac.compare_digest(hashlib.sha256(recovered).digest(), ref.commitment):
                used_parity = any(req not in by_idx for req in range(ref.data_shards))
                return recovered, ref.seq, used_parity
        return None
