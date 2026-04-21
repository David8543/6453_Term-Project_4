from __future__ import annotations

import statistics
import time

from .anamorphic_rsa_oaep import (
    AnamorphicParams,
    anamorphic_decrypt,
    anamorphic_encrypt,
    decrypt,
    encrypt,
    generate_double_key,
)
from .rsa_core import generate_rsa_keypair



def _time_many(fn, rounds: int = 100):
    samples = []
    for _ in range(rounds):
        start = time.perf_counter()
        fn()
        end = time.perf_counter()
        samples.append(end - start)
    return {
        "mean_ms": statistics.mean(samples) * 1000,
        "stdev_ms": (statistics.pstdev(samples) * 1000) if len(samples) > 1 else 0.0,
        "min_ms": min(samples) * 1000,
        "max_ms": max(samples) * 1000,
    }



def main() -> None:
    print("Generating RSA key pair for benchmark...")
    private_key = generate_rsa_keypair(bits=2048)
    public_key = private_key.public_key
    params = AnamorphicParams(max_covert_len=16)
    double_key = generate_double_key(private_key, public_key, params)

    normal_message = b"benchmark-normal-message"
    covert_message = b"covert-benchmark"
    counter = 7

    normal_ciphertext = encrypt(public_key, normal_message, params=params)
    anamorphic_ciphertext = anamorphic_encrypt(
        public_key,
        double_key,
        normal_message,
        covert_message,
        counter,
    )

    results = {
        "Enc": _time_many(lambda: encrypt(public_key, normal_message, params=params)),
        "Dec": _time_many(lambda: decrypt(private_key, normal_ciphertext, params=params)),
        "aEnc": _time_many(
            lambda: anamorphic_encrypt(
                public_key,
                double_key,
                normal_message,
                covert_message,
                counter,
            )
        ),
        "aDec": _time_many(
            lambda: anamorphic_decrypt(private_key, double_key, anamorphic_ciphertext, counter)
        ),
    }

    print("\nBenchmark results (milliseconds):")
    for name, stats in results.items():
        print(
            f"{name:>4} | mean={stats['mean_ms']:.3f} ms | "
            f"stdev={stats['stdev_ms']:.3f} ms | "
            f"min={stats['min_ms']:.3f} ms | max={stats['max_ms']:.3f} ms"
        )


if __name__ == "__main__":
    main()
