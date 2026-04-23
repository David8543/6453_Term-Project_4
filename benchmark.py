import time # Compare the running times of ordinary Cramer-Shoup and anamorphic Cramer-Shoup

from src.cramer_shoup import keygen, encrypt, decrypt
from src.anamorphic_cs import AnamorphicParams, aGen, aEnc, aDec
from src.params import build_demo_params


def average_time(func, rounds: int = 100) -> float:
    start = time.perf_counter()

    # Reduce the noise caused by fluctuations in a single run
    for _ in range(rounds):
        func()

    end = time.perf_counter()
    return ((end - start) / rounds) * 1000

# Measure the average encryption/decryption time for both the normal mode and the anamorphic mode separately
def benchmark_one_setting(sigma: int, tau: int, rounds: int = 100):
    params = build_demo_params(start_q=1000) # Ensure that the group parameters used for the benchmark are consistent.
    sk, pk = keygen(params)

    ap = AnamorphicParams(
        sigma=sigma,
        tau=tau,
    )

    # Allowed covert message space
    covert_space = [0, 1, 2, 3, 4, 5]
    dk = aGen(params, pk, covert_space)

    normal_message = 7
    covert_message = 3

    normal_enc_time = average_time(
        lambda: encrypt(params, pk, normal_message),
        rounds=rounds,
    )

    normal_ct = encrypt(params, pk, normal_message)

    normal_dec_time = average_time(
        lambda: decrypt(params, sk, normal_ct),
        rounds=rounds,
    )

    anamorphic_enc_time = average_time(
        lambda: aEnc(params, ap, dk, normal_message, covert_message),
        rounds=rounds,
    )

    anamorphic_ct = aEnc(params, ap, dk, normal_message, covert_message)

    # aDec needs to examine all possible values of x
    anamorphic_dec_time = average_time(
        lambda: aDec(params, ap, dk, anamorphic_ct),
        rounds=rounds,
    )

    return {
        "sigma": sigma,
        "tau": tau,
        "normal_enc_ms": normal_enc_time,
        "normal_dec_ms": normal_dec_time,
        "anamorphic_enc_ms": anamorphic_enc_time,
        "anamorphic_dec_ms": anamorphic_dec_time,
        "enc_ratio": anamorphic_enc_time / normal_enc_time,
        "dec_ratio": anamorphic_dec_time / normal_dec_time,
    }


def main():
    rounds = 1000

    settings = [
        (4, 4),
        (4, 8),
        (8, 8),
        (16, 8),
        (16, 16),
    ]

    print("=== Benchmark Table ===")
    print(f"rounds per setting: {rounds}")
    print()

    header = (
        f"{'sigma':>6} "
        f"{'tau':>6} "
        f"{'Enc(ms)':>12} "
        f"{'Dec(ms)':>12} "
        f"{'aEnc(ms)':>12} "
        f"{'aDec(ms)':>12} "
        f"{'aEnc/Enc':>12} "
        f"{'aDec/Dec':>12}"
    )

    print(header)
    print("-" * len(header))

    for sigma, tau in settings:
        result = benchmark_one_setting(sigma, tau, rounds)

        print(
            f"{result['sigma']:>6} "
            f"{result['tau']:>6} "
            f"{result['normal_enc_ms']:>12.6f} "
            f"{result['normal_dec_ms']:>12.6f} "
            f"{result['anamorphic_enc_ms']:>12.6f} "
            f"{result['anamorphic_dec_ms']:>12.6f} "
            f"{result['enc_ratio']:>12.2f} "
            f"{result['dec_ratio']:>12.2f}"
        )


if __name__ == "__main__":
    main()