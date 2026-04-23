from dataclasses import dataclass

from .utils import hash_to_zq, random_zq


@dataclass
class PublicParams:
    """
    Public group parameters.

    p: safe prime modulus
    q: subgroup order
    g1, g2: generators used by Cramer-Shoup
    """
    p: int
    q: int
    g1: int
    g2: int


@dataclass
class PublicKey:
    """
    Cramer-Shoup public key.

    c = g1^x1 * g2^x2 mod p
    d = g1^y1 * g2^y2 mod p
    e = g1^z mod p
    """
    # c and d: verifying the legitimacy of the ciphertext
    c: int
    d: int
    # e: carry the message mask.
    e: int


@dataclass
class SecretKey:
    """
    Cramer-Shoup secret key.

    x1, x2, y1, y2, z are random values in Z_q.
    """
    x1: int
    x2: int
    y1: int
    y2: int
    z: int


@dataclass
class Ciphertext:
    """
    Cramer-Shoup ciphertext.

    Paper notation:
        ((v, w), (u1, u2))

    We store it as:
        v, w, u1, u2
    """
    v: int
    w: int
    u1: int
    u2: int


def keygen(params: PublicParams) -> tuple[SecretKey, PublicKey]:
    """
    Generate a Cramer-Shoup key pair.

    Paper:
        x1, x2, y1, y2, z <- Z_q
        c = g1^x1 * g2^x2
        d = g1^y1 * g2^y2
        e = g1^z
    """
    p, q, g1, g2 = params.p, params.q, params.g1, params.g2

    x1 = random_zq(q)
    x2 = random_zq(q)
    y1 = random_zq(q)
    y2 = random_zq(q)
    z = random_zq(q)

    c = (pow(g1, x1, p) * pow(g2, x2, p)) % p
    d = (pow(g1, y1, p) * pow(g2, y2, p)) % p
    e = pow(g1, z, p)

    sk = SecretKey(x1=x1, x2=x2, y1=y1, y2=y2, z=z)
    pk = PublicKey(c=c, d=d, e=e)
    return sk, pk


def encrypt_with_r(
    params: PublicParams,
    pk: PublicKey,
    message: int,
    r: int,
) -> Ciphertext:
    """
    Encrypt using a chosen randomness r.

    This is useful because the anamorphic version needs to control r.

    Paper:
        u1 = g1^r
        u2 = g2^r
        v = m * e^r
        h = H(u1, u2, v)
        w = c^r * d^(r*h)
    """
    p, q, g1, g2 = params.p, params.q, params.g1, params.g2

    if not (1 <= message < p):
        raise ValueError("message must be an element of Z_p*, so it must satisfy 1 <= message < p")

    r = r % q

    u1 = pow(g1, r, p)
    u2 = pow(g2, r, p)
    # v is the masked part of the message after being encrypted by e^r
    v = (message * pow(pk.e, r, p)) % p

    # Bind the key parts of the ciphertext together to prevent attackers from arbitrarily modifying the structure of the ciphertext.
    h = hash_to_zq((u1, u2, v), q)

    # Consistency check item
    w = (pow(pk.c, r, p) * pow(pk.d, (r * h) % q, p)) % p

    return Ciphertext(v=v, w=w, u1=u1, u2=u2)


def encrypt(
    params: PublicParams,
    pk: PublicKey,
    message: int,
) -> Ciphertext:
    """
    Normal Cramer-Shoup encryption.

    It randomly samples r, then calls encrypt_with_r.
    """
    r = random_zq(params.q)
    return encrypt_with_r(params, pk, message, r)


def decrypt(
    params: PublicParams,
    sk: SecretKey,
    ct: Ciphertext,
) -> int | None:
    """
    Normal Cramer-Shoup decryption.

    Paper:
        h = H(u1, u2, v)
        check:
            u1^(x1 + y1*h) * u2^(x2 + y2*h) == w

        if valid:
            m = v * u1^(-z)
        else:
            return bottom symbol

    In Python, we use None to represent bottom symbol ⊥.
    """
    p, q = params.p, params.q

    # When decrypting, first recalculate h to ensure that the bound values used are consistent with those used during encryption.
    h = hash_to_zq((ct.u1, ct.u2, ct.v), q)

    # Re-calculate the verification expression using the private key and check if it has been tampered with.
    left = (
        pow(ct.u1, (sk.x1 + sk.y1 * h) % q, p)
        * pow(ct.u2, (sk.x2 + sk.y2 * h) % q, p)
    ) % p

    if left != ct.w:
        return None

    # u1 = g1^r, and e = g1^z, so e^r = u1^z.
    # message = v / u1^z mod p
    shared = pow(ct.u1, sk.z, p)
    message = (ct.v * pow(shared, -1, p)) % p # Remove this factor and the original message can be restored.

    return message