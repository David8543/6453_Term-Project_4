from dataclasses import dataclass
import secrets

from .cramer_shoup import PublicParams, PublicKey, Ciphertext, encrypt_with_r
from .utils import prf_to_zq, r_tau


@dataclass
class AnamorphicParams:
    """
    Anamorphic public parameters.

    sigma:
        Number of possible x values.
        aDec will try all x in [0, sigma - 1].

    tau:
        Number of possible y values.
        aEnc keeps sampling until R_tau(g1^r) == y.

    In the paper:
        x ∈ [sigma]
        y ∈ [tau]

    In code:
        x ∈ {0, ..., sigma - 1}
        y ∈ {0, ..., tau - 1}
    """
    sigma: int # sigma controls aDec, how many x values should be enumerated. The larger the number, the slower the decryption.
    tau: int # tau controls the difficulty of hitting the condition R_tau(g1^r) == y in aEnc

# Dk not sk
@dataclass
class DoubleKey:
    """
    Double key dk.

    Paper Figure 14:
        dk := (K, T, pk)

    K:
        secret PRF key

    T:
        lookup table mapping g1^m_hat -> m_hat

    pk:
        ordinary Cramer-Shoup public key
    """
    K: bytes
    T: dict[int, int]
    pk: PublicKey


def aGen(
    params: PublicParams,
    pk: PublicKey,
    covert_space: list[int],
) -> DoubleKey:
    """
    Anamorphic key generation.

    Paper Figure 14:

        K <- random
        T := []
        foreach m_hat in M_hat:
            T[g1^m_hat] := m_hat
        dk := (K, T, pk)
        return dk

    Here covert_space is the allowed set of covert messages.
    """
    K = secrets.token_bytes(32)
    T: dict[int, int] = {}

    # Pre-store each g1^m_hat corresponding to the covert message in the lookup table.
    for m_hat in covert_space:
        if not (0 <= m_hat < params.q):
            raise ValueError("each covert message must be in Z_q")

        key = pow(params.g1, m_hat, params.p) # key = g1^m_hat mod p
        T[key] = m_hat

    return DoubleKey(K=K, T=T, pk=pk)


def aEnc(
    params: PublicParams,
    ap: AnamorphicParams,
    dk: DoubleKey,
    message: int,
    covert_message: int,
    max_attempts: int = 100_000,
) -> Ciphertext:
    """
    Unsynchronized anamorphic encryption for Cramer-Shoup.

    Paper Figure 14:

        repeat
            x <- [sigma]
            y <- [tau]
            t := F(K, (x, y))
            r := m_hat ⊕ t
        until R_tau(g1^r) = y

        u1 := g1^r
        u2 := g2^r
        v := m * e^r
        h := H(u1, u2, v)
        w := c^r d^(rh)

    Since our group operation in Z_q is addition modulo q:

        r = (covert_message + t) mod q
    """
    if not (0 <= covert_message < params.q):
        raise ValueError("covert_message must be in Z_q")

    if ap.sigma <= 0 or ap.tau <= 0:
        raise ValueError("sigma and tau must be positive")

    for _ in range(max_attempts):
        x = secrets.randbelow(ap.sigma)
        y = secrets.randbelow(ap.tau)

        # Generate a pseudo-random value t using the "K" in the double key and the current (x, y) coordinates.
        t = prf_to_zq(dk.K, x, y, params.q)
        # Hide the covert message within the encrypted random number r.
        r = (covert_message + t) % params.q

        u1 = pow(params.g1, r, params.p)

        if r_tau(u1, ap.tau) == y:
            return encrypt_with_r(params, dk.pk, message, r)

    raise RuntimeError(
        "aEnc failed to find suitable (x, y). "
        "Try smaller tau or increase max_attempts."
    )


def aDec(
    params: PublicParams,
    ap: AnamorphicParams,
    dk: DoubleKey,
    ct: Ciphertext,
) -> int | None:
    """
    Unsynchronized anamorphic decryption for Cramer-Shoup.

    Paper Figure 14:

        y := R_tau(c2,1)

        foreach x in [sigma]:
            t := F(K, (x, y))
            s := c2,1 * g1^(-t)
            m_hat := T[s]
            if m_hat != bottom:
                return m_hat

        return bottom

    In our Ciphertext object:
        c2,1 = u1

    In Python:
        None represents bottom symbol ⊥.
    """
    # recipient does not need to share the counter with sender
    y = r_tau(ct.u1, ap.tau)
    # y has been recovered from the ciphertext and enumerated all possible values of x
    for x in range(ap.sigma):
        t = prf_to_zq(dk.K, x, y, params.q)

        # s = u1 * g1^(-t) mod p
        # Since g1^(-t) mod p = inverse(g1^t)
        g1_t = pow(params.g1, t, params.p)
        s = (ct.u1 * pow(g1_t, -1, params.p)) % params.p

        if s in dk.T:
            return dk.T[s]

    return None