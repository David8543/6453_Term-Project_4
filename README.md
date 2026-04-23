# Unsynchronized Robust Anamorphic ElGamal

A course-project-level proof-of-concept implementation of the **unsynchronized robustly anamorphic ElGamal** scheme from *"Anamorphic Encryption, Revisited"* (Section 5.2, Construction 9, Figure 13).

This implementation demonstrates how a sender can embed covert messages into standard-looking ElGamal ciphertexts without requiring a shared synchronized counter between sender and receiver, while still enabling the receiver to recover covert messages via state-space enumeration and reject non-anamorphic ciphertexts with high probability.

> **Educational use only.** This code uses small demo parameters and toy cryptographic primitives. It is intended for coursework demonstration, not production security.

---

## Overview

The project consists of a single C++ file (`elgamal.cpp`) that implements:

- **Base ElGamal**: standard key generation, encryption, and decryption over Z_p^*.
- **Anamorphic Extension**: parameter generation (`aGen`), anamorphic encryption (`aEnc`), and anamorphic decryption (`aDec`).
- **Deterministic (x, y) Traversal**: a counter-based heuristic in `aEnc` that approximates the unsynchronized construction under toy parameters by reducing birthday collisions.
- **Validation Suite**: 9 correctness/robustness tests and a lightweight performance benchmark.

All arithmetic fits in `uint64_t`; no big-integer library is used.

---

## Building and Running

Requirements: a C++20-compliant compiler (e.g., g++ 10+, clang++ 12+, MSVC 2019+).

```bash
g++ -std=c++20 -O2 -o anamorphic_elgamal elgamal.cpp
./anamorphic_elgamal
```

On Windows with MinGW/g++:

```powershell
g++ -std=c++20 -O2 -o anamorphic_elgamal.exe elgamal.cpp
.\anamorphic_elgamal.exe
```

---

## Parameters

Parameters are centralized in `DemoConfig`:

| Parameter      | Value   | Description                              |
|----------------|---------|------------------------------------------|
| `p`            | 999983  | Prime modulus (~10^6)                    |
| `g`            | 5       | Generator of Z_p^*                       |
| `covert_space` | 16      | Covert message space [0, 15]             |
| `sigma`        | 32      | Sender-side x-state space size           |
| `tau`          | 32      | R_tau extraction buckets                 |
| `max_attempts` | 100000  | Safety cap for aEnc repeat-until loop    |

These values were chosen to keep arithmetic inside `uint64_t` while suppressing collision-induced false positives and recovery failures in stress tests. The modulus is ~100x larger than a minimal toy example, reducing the probability of spurious T-table hits by roughly two orders of magnitude.

---

## Components

### Base ElGamal Layer

- `keygen(params)` — generates a private key `x` and public key `h = g^x mod p`.
- `encrypt(params, pk, m)` — standard ElGamal encryption with random `r`.
- `encrypt_with_randomness(params, pk, m, r)` — encryption with caller-supplied `r`.
- `decrypt(params, sk, ct)` — recovers `m = c2 / (c1^x)`.

### Anamorphic Extension Layer

- `R_tau(group_element, tau)` — public extraction function mapping group elements to `[0, tau-1]` using a MurmurHash-style 64-bit finalizer.
- `prf(key, input)` — lightweight PRF (SplitMix64-style). **Not cryptographically secure.**
- `aGen(params, cfg)` — generates the anamorphic double key `dk = (K, sigma, tau, T)`, where `T` is a lookup table mapping `g^{m_hat}` to `m_hat`.
- `aEnc(params, pk, m, m_hat, dk)` — embeds `m_hat` into a ciphertext encrypting `m`. Uses a deterministic counter to cycle through `(x, y)` pairs, accepts when `R_tau(g^r) == y`, where `r` is derived from the PRF output and `m_hat`.
- `aDec(params, dk, ct)` — recovers `m_hat` from `c1` (Figure 13 notation). Extracts `y = R_tau(c1)`, enumerates `x`, removes masking, looks up `T`, and applies a secondary consistency check (`g^r == c1`). Returns the covert message only if exactly one consistent hit is found.

### Key Structures

- `DoubleKey` — holds `prf_key`, `sigma`, `tau`, `covert_space`, and `T`.
- `AnamorphicEncResult` — encapsulates `success`, ciphertext, `attempts`, and internal state fields (`x`, `y`, `t_exp`, `r`) for diagnostic use.

---

## Code Structure

```
elgamal.cpp
|-- DemoConfig (centralized parameters)
|-- Structures
|   |-- PublicParams, PublicKey, PrivateKey
|   |-- Ciphertext
|   |-- DoubleKey
|   |-- AnamorphicEncResult
|-- Helper Functions
|   |-- mod_pow, extended_gcd, mod_inverse
|-- Base ElGamal Layer
|   |-- keygen, encrypt, encrypt_with_randomness, decrypt
|-- PRF / Tag Extraction
|   |-- prf, R_tau
|-- Anamorphic Extension Layer
|   |-- aGen, aEnc, aDec
|-- Utilities
|   |-- print_separator
|-- Tests
|   |-- run_tests (Test A through Test I)
|-- Benchmark
|   |-- bench_normal_encrypt
|   |-- bench_anamorphic_encrypt
|   |-- bench_normal_decrypt
|   |-- bench_anamorphic_decrypt
|   |-- run_benchmark
|-- main
```

---

## Test Coverage

| Test | Description |
|------|-------------|
| **A** | Normal ElGamal encryption/decryption round-trip. |
| **B** | Anamorphic mode: encrypt `m=123` with `m_hat=7`, verify both normal decryption and covert recovery. Reports `aEnc` attempt count. |
| **C** | Robustness: feed a normally encrypted ciphertext to `aDec`; expect `nullopt`. |
| **D** | Visual comparison of a normal ciphertext vs. an anamorphic ciphertext. |
| **E** | Multiple covert messages (`m_hat ∈ {0, 1, 3, 7, 15}`): ensure correct recovery for each. |
| **F** | Encrypt the same covert message twice and verify independent ciphertexts both recover correctly. |
| **G** | **Robustness Stress Test**: 100 normal ciphertexts fed to `aDec`. Expect 0 false positives. |
| **H** | **Recovery Stress Test**: 50 random covert messages; verify both normal decryption and anamorphic recovery for each. |
| **I** | **Statistics**: 100 anamorphic encryptions reporting min, max, and average attempt counts. |

### Benchmark

Measures average time per operation over 1000 iterations:

- Normal encrypt
- Anamorphic encrypt
- Normal decrypt
- Anamorphic decrypt

Note: the anamorphic encrypt benchmark averages over all calls (including failures), while the anamorphic decrypt benchmark only uses successfully generated ciphertexts.

---

## How It Works

### Anamorphic Encryption (`aEnc`)

1. Cycle through `(x, y)` pairs using a counter (`x = (counter/tau) % sigma`, `y = counter % tau`).
2. Compute `t = PRF(K, (x, y))` and derive `t_exp` in `[1, p-2]`.
3. Compose `r = (t_exp - 1 + m_hat) mod (p-2) + 1`.
4. Accept if `R_tau(g^r) == y`; otherwise continue.
5. Return the standard ElGamal ciphertext encrypting `m` with the structured `r`.

This deterministic traversal reduces short-term state collisions that would otherwise cause divergent hits during `aDec` under small parameters.

### Anamorphic Decryption (`aDec`)

1. Extract `y = R_tau(c1)` from the ciphertext.
2. For each `x ∈ [0, sigma-1]`:
   - Recompute `t_exp` from `PRF(K, (x, y))`.
   - Remove masking: `s = c1 * g^{-t_exp} mod p`.
   - Lookup `s` in `T`.
   - If found, perform a secondary consistency check (`g^r == c1` and `R_tau(g^r) == y`).
3. Return `m_hat` only if **exactly one** consistent hit exists; otherwise return `nullopt`.

The uniqueness check (`hit_count == 1`) and the secondary consistency check together provide robustness against accidental matches from random ciphertexts.

---

## Simplifications and Limitations

This is a **proof-of-concept** with the following simplifications:

| Aspect | Simplification |
|--------|----------------|
| **Modulus size** | `p = 999983` (~20 bits) instead of a 2048+ bit prime. |
| **Arithmetic** | `uint64_t` modular arithmetic; no big-integer library. |
| **PRF** | SplitMix64-style hash instead of AES or a cryptographic PRF. |
| **State model** | Counter-based `(x, y)` traversal instead of independent random sampling per the paper's formal unsynchronized model. This is a practical heuristic for small-parameter demos. |
| **Group operation** | Modular addition for `r` composition instead of the formal group operation `⊕`. |
| **Security** | Not intended for production use. Parameters and primitives are chosen for demonstration and coursework. |

---

## References

- *Anamorphic Encryption, Revisited* — Section 5.2, Construction 9, Figure 13.
