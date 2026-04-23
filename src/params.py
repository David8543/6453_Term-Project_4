from .cramer_shoup import PublicParams

# Simple primality test
def is_prime(n: int) -> bool:
    """
    Simple deterministic primality test for small demo parameters.
    This is not designed for production-size primes.
    """
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    d = 3
    while d * d <= n:
        if n % d == 0:
            return False
        d += 2
    return True


def find_safe_prime(start_q: int = 1000) -> tuple[int, int]:
    """
    Find a small safe-prime pair deterministically.

    We search for prime q such that p = 2q + 1 is also prime.
    This is only for development/testing.
    """
    q = max(3, start_q)

    # Ensure q starts odd, p = 2q + 1
    if q % 2 == 0:
        q += 1

    while True:
        p = 2 * q + 1
        if is_prime(q) and is_prime(p): # Both q and p are prime numbers.
            return p, q
        q += 2


def subgroup_generator_from_base(base: int, p: int, q: int) -> int:
    """
    Build an element in the subgroup of order q inside Z_p*.

    Since p = 2q + 1 is a safe prime, squaring any nontrivial element
    gives an element in the quadratic residues subgroup, whose order divides q.
    Because q is prime, any non-identity element in that subgroup has order q.
    """
    g = pow(base, 2, p)

    if g == 1:
        raise ValueError("base produced identity element; choose another base")

    # In subgroup of order q, we should have g^q = 1 mod p
    if pow(g, q, p) != 1:
        raise ValueError("generated element is not in subgroup of order q")

    return g


def build_demo_params(start_q: int = 1000) -> PublicParams:
    """
    Deterministically build demo parameters.

    This avoids tiny hand-written parameters such as p=23, q=11,
    while still staying simple enough for testing.
    """
    p, q = find_safe_prime(start_q) # Generate a set of demo parameters in the style of "safe-prime"

    # Deterministically choose two subgroup generators.
    # If a base fails, try the next one.
    base = 2
    g1 = None
    while g1 is None:
        try:
            candidate = subgroup_generator_from_base(base, p, q)
            if candidate != 1:
                g1 = candidate
        except ValueError:
            pass
        base += 1

    g2 = None
    while g2 is None:
        try:
            candidate = subgroup_generator_from_base(base, p, q)
            if candidate != 1 and candidate != g1:
                g2 = candidate
        except ValueError:
            pass
        base += 1

    # Package uniformly as PublicParams
    return PublicParams(
        p=p,
        q=q,
        g1=g1,
        g2=g2,
    )