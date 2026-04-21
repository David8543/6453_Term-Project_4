from __future__ import annotations

from dataclasses import dataclass
import math
import secrets
from typing import Tuple


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    d: int
    p: int
    q: int
    e: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)


def i2osp(x: int, x_len: int) -> bytes:
    if x < 0:
        raise ValueError("integer must be non-negative")
    if x >= 256 ** x_len:
        raise ValueError("integer too large")
    return x.to_bytes(x_len, byteorder="big")


def os2ip(x: bytes) -> int:
    return int.from_bytes(x, byteorder="big")


def _egcd(a: int, b: int) -> Tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x1, y1 = _egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1



def inverse_mod(a: int, modulus: int) -> int:
    g, x, _ = _egcd(a, modulus)
    if g != 1:
        raise ValueError("inverse does not exist")
    return x % modulus


_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31,
    37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    for prime in _SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True



def generate_prime(bits: int, e: int = 65537) -> int:
    if bits < 512:
        raise ValueError("prime size too small for RSA")

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1
        if math.gcd(candidate - 1, e) != 1:
            continue
        if is_probable_prime(candidate):
            return candidate



def generate_rsa_keypair(bits: int = 2048, e: int = 65537) -> RSAPrivateKey:
    if bits < 1024:
        raise ValueError("RSA modulus must be at least 1024 bits")
    if e < 3 or e % 2 == 0:
        raise ValueError("public exponent must be an odd integer >= 3")

    half = bits // 2
    while True:
        p = generate_prime(half, e=e)
        q = generate_prime(bits - half, e=e)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        n = p * q
        d = inverse_mod(e, phi)
        return RSAPrivateKey(n=n, d=d, p=p, q=q, e=e)



def rsaep(public_key: RSAPublicKey, message_rep: int) -> int:
    if not 0 <= message_rep < public_key.n:
        raise ValueError("message representative out of range")
    return pow(message_rep, public_key.e, public_key.n)



def rsadp(private_key: RSAPrivateKey, cipher_rep: int) -> int:
    if not 0 <= cipher_rep < private_key.n:
        raise ValueError("ciphertext representative out of range")
    # CRT optimization.
    dp = private_key.d % (private_key.p - 1)
    dq = private_key.d % (private_key.q - 1)
    q_inv = inverse_mod(private_key.q, private_key.p)
    m1 = pow(cipher_rep % private_key.p, dp, private_key.p)
    m2 = pow(cipher_rep % private_key.q, dq, private_key.q)
    h = (q_inv * (m1 - m2)) % private_key.p
    return m2 + h * private_key.q
