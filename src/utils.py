import hashlib
import secrets


def mod_inverse(a: int, p: int) -> int:
    """
    Compute modular inverse of a modulo p.
    Python 3.8+ supports pow(a, -1, p).
    """
    return pow(a, -1, p)


def random_zq(q: int) -> int:
    """
    Return a cryptographically secure random integer in Z_q.
    """
    return secrets.randbelow(q) # Return a uniformly random number within the range [0, q-1]

# Hash several integers and map them to Z_q
def hash_to_zq(values: tuple[int, ...], q: int) -> int:
    """
    Hash several integers into Z_q.
    Used as H(u1, u2, v) in Cramer-Shoup.
    """
    data = "|".join(str(v) for v in values).encode("utf-8")
    digest = hashlib.sha256(data).digest()
    return int.from_bytes(digest, "big") % q

# Generate a pseudo-random value using the key and the coordinates (x, y), and then map it to Z_q
def prf_to_zq(key: bytes, x: int, y: int, q: int) -> int:
    """
    PRF F(K, (x, y)) -> Z_q.
    Implemented using SHA-256 for proof-of-concept.
    """
    data = key + b"|" + str(x).encode() + b"|" + str(y).encode()
    digest = hashlib.sha256(data).digest()
    return int.from_bytes(digest, "big") % q


def r_tau(value: int, tau: int) -> int:
    """
    R_tau(value): remainder modulo tau.

    In code we use y in range [0, tau-1],
    while the paper often writes y in [tau] = {1, ..., tau}.
    """
    return value % tau # [0, tau-1]