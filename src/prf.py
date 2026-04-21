from __future__ import annotations

import hashlib
import hmac


_DOMAIN = b"anamorphic-rsa-oaep-prf-v1"



def prf_expand(key: bytes, counter: int, out_len: int, *, hash_name: str = "sha256") -> bytes:
    """Expand a PRF output to out_len bytes using HMAC in counter mode."""
    if counter < 0:
        raise ValueError("counter must be non-negative")
    if out_len < 0:
        raise ValueError("out_len must be non-negative")

    result = bytearray()
    block_index = 0
    counter_bytes = counter.to_bytes(8, byteorder="big", signed=False)
    while len(result) < out_len:
        msg = _DOMAIN + counter_bytes + block_index.to_bytes(4, byteorder="big")
        block = hmac.new(key, msg, getattr(hashlib, hash_name)).digest()
        result.extend(block)
        block_index += 1
    return bytes(result[:out_len])
