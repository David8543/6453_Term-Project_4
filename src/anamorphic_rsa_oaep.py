from __future__ import annotations

from dataclasses import dataclass
import secrets
from typing import Optional, Tuple

from .oaep import OAEPError, oaep_decode, oaep_encode, oaep_seed_length
from .prf import prf_expand
from .rsa_core import RSAPrivateKey, RSAPublicKey, i2osp, os2ip, rsaep, rsadp


@dataclass(frozen=True)
class AnamorphicParams:
    hash_name: str = "sha256"
    label: bytes = b""
    max_covert_len: int = 16

    def validate(self) -> None:
        seed_len = oaep_seed_length(hash_name=self.hash_name)
        if not (0 < self.max_covert_len <= seed_len - 2):
            raise ValueError(
                f"max_covert_len must be in [1, {seed_len - 2}] for {self.hash_name}"
            )


@dataclass(frozen=True)
class DoubleKey:
    prf_key: bytes
    params: AnamorphicParams


class CiphertextError(ValueError):
    """Raised when RSA-OAEP ciphertext handling fails."""



def generate_double_key(
    private_key: RSAPrivateKey,
    public_key: RSAPublicKey,
    params: AnamorphicParams | None = None,
    *,
    prf_key: bytes | None = None,
) -> DoubleKey:
    del private_key, public_key  # Included for API compatibility with aGen(sk, pk).
    params = params or AnamorphicParams()
    params.validate()
    if prf_key is None:
        prf_key = secrets.token_bytes(32)
    return DoubleKey(prf_key=prf_key, params=params)



def _covert_seed_encode(message: bytes, *, seed_len: int, max_covert_len: int) -> bytes:
    if len(message) > max_covert_len:
        raise ValueError(f"covert message too long: {len(message)} > {max_covert_len}")
    encoded = len(message).to_bytes(2, byteorder="big") + message
    return encoded.ljust(seed_len, b"\x00")



def _covert_seed_decode(seed_material: bytes, *, max_covert_len: int) -> Optional[bytes]:
    if len(seed_material) < 2:
        return None
    msg_len = int.from_bytes(seed_material[:2], byteorder="big")
    if msg_len > max_covert_len:
        return None
    end = 2 + msg_len
    if end > len(seed_material):
        return None
    if any(byte != 0 for byte in seed_material[end:]):
        return None
    return seed_material[2:end]



def _rsa_oaep_encrypt_with_seed(
    public_key: RSAPublicKey,
    message: bytes,
    *,
    params: AnamorphicParams,
    seed: bytes | None = None,
) -> Tuple[bytes, bytes]:
    params.validate()
    k = public_key.size_bytes
    encoded_message, used_seed = oaep_encode(
        message,
        k,
        hash_name=params.hash_name,
        label=params.label,
        seed=seed,
    )
    m = os2ip(encoded_message)
    c = rsaep(public_key, m)
    return i2osp(c, k), used_seed



def _rsa_oaep_decrypt_with_seed(
    private_key: RSAPrivateKey,
    ciphertext: bytes,
    *,
    params: AnamorphicParams,
) -> Tuple[bytes, bytes]:
    params.validate()
    k = private_key.size_bytes
    if len(ciphertext) != k:
        raise CiphertextError("ciphertext has incorrect length")
    c = os2ip(ciphertext)
    m = rsadp(private_key, c)
    encoded_message = i2osp(m, k)
    try:
        return oaep_decode(
            encoded_message,
            k,
            hash_name=params.hash_name,
            label=params.label,
        )
    except OAEPError as exc:
        raise CiphertextError(str(exc)) from exc



def encrypt(
    public_key: RSAPublicKey,
    message: bytes,
    *,
    params: AnamorphicParams | None = None,
) -> bytes:
    params = params or AnamorphicParams()
    ciphertext, _ = _rsa_oaep_encrypt_with_seed(public_key, message, params=params)
    return ciphertext



def decrypt(
    private_key: RSAPrivateKey,
    ciphertext: bytes,
    *,
    params: AnamorphicParams | None = None,
) -> bytes:
    params = params or AnamorphicParams()
    message, _ = _rsa_oaep_decrypt_with_seed(private_key, ciphertext, params=params)
    return message



def anamorphic_encrypt(
    public_key: RSAPublicKey,
    double_key: DoubleKey,
    normal_message: bytes,
    covert_message: bytes,
    counter: int,
) -> bytes:
    params = double_key.params
    params.validate()
    seed_len = oaep_seed_length(hash_name=params.hash_name)
    embedded = _covert_seed_encode(
        covert_message,
        seed_len=seed_len,
        max_covert_len=params.max_covert_len,
    )
    pad = prf_expand(double_key.prf_key, counter, seed_len, hash_name=params.hash_name)
    seed = bytes(x ^ y for x, y in zip(embedded, pad))
    ciphertext, _ = _rsa_oaep_encrypt_with_seed(
        public_key,
        normal_message,
        params=params,
        seed=seed,
    )
    return ciphertext



def anamorphic_decrypt(
    private_key: RSAPrivateKey,
    double_key: DoubleKey,
    ciphertext: bytes,
    counter: int,
) -> Optional[bytes]:
    params = double_key.params
    params.validate()
    try:
        _, seed = _rsa_oaep_decrypt_with_seed(private_key, ciphertext, params=params)
    except CiphertextError:
        return None

    seed_len = len(seed)
    pad = prf_expand(double_key.prf_key, counter, seed_len, hash_name=params.hash_name)
    candidate = bytes(x ^ y for x, y in zip(seed, pad))
    return _covert_seed_decode(candidate, max_covert_len=params.max_covert_len)
