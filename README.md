# Unsynchronized Robustly Anamorphic ElGamal

A **course-project-level strengthened proof-of-concept** implementing an unsynchronized robust anamorphic extension over standard ElGamal encryption, inspired by *Anamorphic Encryption, Revisited* (Section 5.2, Construction 9 / Figure 13).

**Disclaimer:** This is *not* a full mathematical reproduction of the paper. It preserves the core cryptographic ideas—unsynchronized operation and robustness—using simplified parameters and constructions suitable for a course term project.

---

## Overview

This project demonstrates how a covert message can be embedded into the encryption randomness of standard ElGamal ciphertexts, such that:

- **Unsynchronized:** The sender and receiver do *not* share a synchronized counter. The receiver recovers the covert message by enumerating a small sender-state space.
- **Robust:** Feeding a non-anamorphic (normal) ciphertext into the anamorphic decryption routine returns `⊥` (nullopt) with high probability.
- **Indistinguishable:** Anamorphic ciphertexts are structurally identical to normal ElGamal ciphertexts.

The implementation is organized into a clean base ElGamal layer, a PRF/tag-extraction layer, and an anamorphic extension layer. It includes comprehensive tests (A–I), input validation, attempt-count tracking, and a lightweight performance benchmark.

---

## Paper Reference

> **Anamorphic Encryption, Revisited**  
> Section 5.2 — Unsynchronized Robustly Anamorphic ElGamal  
> Construction 9 / Figure 13

Our implementation borrows the high-level design:
- The sender uses a state pair `(x, y)`.
- A PRF maps `(x, y)` to a base value `t`.
- Randomness `r` is composed from `t` and the covert message `m_hat`.
- An acceptance condition `R_tau(g^r) == y` "writes back" `y` into `c1 = g^r`.
- The receiver extracts `y = R_tau(c1)` directly from the ciphertext, then enumerates `x` to recover `m_hat`.

---

## Implemented Components

### Base ElGamal Layer
- `keygen(params)` — Generate ElGamal key pair `(h, x)`.
- `encrypt(params, pk, m)` — Standard ElGamal encryption with uniformly random `r`.
- `encrypt_with_randomness(params, pk, m, r)` — Encryption with caller-provided randomness (used by `aEnc`).
- `decrypt(params, sk, ct)` — Standard ElGamal decryption.

### PRF / Tag Extraction
- `prf(key, input)` — A toy pseudo-random function using SplitMix64-style mixing.
- `R_tau(group_element, tau)` — Maps a group element to `[0, tau-1]` via modular reduction.

### Anamorphic Extension Layer
- `aGen(params, cfg)` — Generates the **double key** shared between the anamorphic sender and receiver. Validates configuration parameters and precomputes the lookup table `T[g^{m_hat} mod p] = m_hat`.
- `aEnc(params, pk, m, m_hat, dk)` — Anamorphic encryption. Embeds `m_hat` into the randomness `r` via a bounded repeat-until loop over `(x, y)`.
- `aDec(params, dk, ct)` — Anamorphic decryption. Extracts `y` from `c1`, enumerates `x`, and recovers `m_hat` via table lookup.

### Result Tracking
- `AnamorphicEncResult` — Returned by `aEnc`, containing `success`, the ciphertext `ct`, and the number of `attempts` consumed by the repeat-until loop.

---

## Code Structure

```
elgamal.cpp
├── Demo Configuration (DemoConfig + global CFG)
├── Structures (PublicParams, PublicKey, PrivateKey, Ciphertext, DoubleKey, AnamorphicEncResult)
├── Helper Functions (mod_pow, extended_gcd, mod_inverse)
├── Base ElGamal Layer (keygen, encrypt, decrypt)
├── PRF / Tag Extraction (prf, R_tau)
├── Anamorphic Extension Layer (aGen, aEnc, aDec)
├── Utilities (print_separator)
├── Tests A–I (run_tests)
├── Lightweight Benchmark (run_benchmark)
└── main()
```

---

## Build Instructions

Requires a C++ compiler supporting **C++17** or later (e.g., GCC, Clang, MSVC).

Using the provided Makefile:

```bash
make build
```

Or compile manually:

```bash
g++ -std=c++17 -Wall -Wextra -pedantic -o anamorphic_elgamal elgamal.cpp
```

No external dependencies are used.

---

## Run Instructions

Using the provided Makefile:

```bash
make run
```

Or run the executable directly:

```bash
./anamorphic_elgamal
```

The program prints test results (PASS/FAIL) and a lightweight benchmark summary to standard output.

---

## Test Coverage

| Test | Description |
|------|-------------|
| **A** | Normal ElGamal mode: encrypt → decrypt round-trip. |
| **B** | Anamorphic mode: normal decrypt recovers `m`; `aDec` recovers covert `m_hat`. Reports `aEnc` attempt count. |
| **C** | Robustness: normal ciphertext fed to `aDec` returns `nullopt`. |
| **D** | Ciphertext comparison: normal vs. anamorphic ciphertexts are structurally identical. |
| **E** | Multiple covert messages: correctness across `{0, 1, 3, 7, 15}`. |
| **F** | Same covert message encrypted twice: produces different ciphertexts due to random `(x, y)` labels. |
| **G** | Robustness stress test: 100 normal ciphertexts fed to `aDec`; counts rejections and false positives. |
| **H** | Anamorphic recovery stress test: 50 random covert messages; verifies dual recovery (`decrypt` + `aDec`). |
| **I** | Attempt-count statistics: min / max / avg attempts over 100 `aEnc` calls. |

---

## Benchmark Coverage

A lightweight benchmark measures average execution time (microseconds per operation) over **1,000 iterations** using `<chrono>`:

- Normal encrypt
- Anamorphic encrypt
- Normal decrypt
- Anamorphic decrypt

The benchmark only admits successful `aEnc` outputs into the anamorphic decrypt sample set. Results are printed at program completion and can be directly referenced in project reports.

---

## Simplifications and Limitations

This implementation is explicitly simplified for a course project. The following limitations apply:

| Aspect | Simplification |
|--------|----------------|
| **PRF** | Toy SplitMix64-style mixer; not cryptographically secure. |
| **Parameters** | Small demo prime `p = 10007`; `sigma = tau = 16`; covert space = 16. |
| **Big integers** | Uses `uint64_t` instead of a big-integer library. |
| **RNG** | `std::mt19937` instead of a CSPRNG. |
| **`r` composition** | Modular-additive simplification (`r = t + m_hat`) rather than the exact algebraic combination from the paper. |
| **`R_tau`** | Implemented as simple modular reduction (`group_element % tau`). |
| **Robustness** | With small parameters, the false-positive rate is higher than a production system using a 2048+ bit prime. |

---

## Future Improvements

- Replace the toy PRF with **HMAC-SHA256** or **AES-PRF**.
- Replace `std::mt19937` with a **CSPRNG**.
- Use a **2048-bit (or larger) safe prime** and a big-integer library (e.g., GMP, OpenSSL BIGNUM).
- Explore the paper's exact algebraic combination for composing `r` from `t` and `m_hat`.
- Implement a more sophisticated `R_tau` (e.g., hash-based or algebraic) rather than simple modular reduction.
- Add formal statistical tests for robustness false-positive rates at cryptographic parameter sizes.

---

## Author

Cryptography Course Term Project.
