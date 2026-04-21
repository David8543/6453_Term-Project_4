from __future__ import annotations

import hashlib
import secrets
from typing import Tuple


class OAEPError(ValueError):
    """Raised when OAEP encoding or decoding fails."""



def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("inputs must have equal length")
    return bytes(x ^ y for x, y in zip(a, b))



def mgf1(seed: bytes, mask_len: int, *, hash_name: str = "sha256") -> bytes:
    if mask_len < 0:
        raise ValueError("mask length must be non-negative")
    h = hashlib.new(hash_name)
    h_len = h.digest_size
    output = bytearray()
    counter = 0
    while len(output) < mask_len:
        c = counter.to_bytes(4, byteorder="big")
        digest = hashlib.new(hash_name, seed + c).digest()
        output.extend(digest)
        counter += 1
    return bytes(output[:mask_len])



def oaep_max_message_length(k: int, *, hash_name: str = "sha256") -> int:
    h_len = hashlib.new(hash_name).digest_size
    return k - 2 * h_len - 2



def oaep_seed_length(*, hash_name: str = "sha256") -> int:
    return hashlib.new(hash_name).digest_size



def oaep_encode(
    message: bytes,
    k: int,
    *,
    hash_name: str = "sha256",
    label: bytes = b"",
    seed: bytes | None = None,
) -> Tuple[bytes, bytes]:
    h_len = hashlib.new(hash_name).digest_size
    max_message_len = oaep_max_message_length(k, hash_name=hash_name)
    if len(message) > max_message_len:
        raise OAEPError(f"message too long for OAEP: {len(message)} > {max_message_len}")

    if seed is None:
        seed = secrets.token_bytes(h_len)
    if len(seed) != h_len:
        raise OAEPError(f"seed must be exactly {h_len} bytes")

    l_hash = hashlib.new(hash_name, label).digest()
    ps = b"\x00" * (k - len(message) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + message

    db_mask = mgf1(seed, k - h_len - 1, hash_name=hash_name)
    masked_db = xor_bytes(db, db_mask)
    seed_mask = mgf1(masked_db, h_len, hash_name=hash_name)
    masked_seed = xor_bytes(seed, seed_mask)
    em = b"\x00" + masked_seed + masked_db
    return em, seed



def oaep_decode(
    encoded_message: bytes,
    k: int,
    *,
    hash_name: str = "sha256",
    label: bytes = b"",
) -> Tuple[bytes, bytes]:
    h_len = hashlib.new(hash_name).digest_size
    if len(encoded_message) != k:
        raise OAEPError("encoded message has incorrect length")
    if k < 2 * h_len + 2:
        raise OAEPError("RSA modulus too short for OAEP")
    if encoded_message[0] != 0:
        raise OAEPError("leading byte of OAEP block must be zero")

    masked_seed = encoded_message[1 : 1 + h_len]
    masked_db = encoded_message[1 + h_len :]

    seed_mask = mgf1(masked_db, h_len, hash_name=hash_name)
    seed = xor_bytes(masked_seed, seed_mask)
    db_mask = mgf1(seed, k - h_len - 1, hash_name=hash_name)
    db = xor_bytes(masked_db, db_mask)

    l_hash = hashlib.new(hash_name, label).digest()
    l_hash_prime = db[:h_len]
    if l_hash_prime != l_hash:
        raise OAEPError("OAEP label hash mismatch")

    rest = db[h_len:]
    try:
        separator_index = rest.index(1)
    except ValueError as exc:
        raise OAEPError("OAEP separator byte not found") from exc

    if any(byte != 0 for byte in rest[:separator_index]):
        raise OAEPError("non-zero padding detected before OAEP separator")

    message = rest[separator_index + 1 :]
    return message, seed
