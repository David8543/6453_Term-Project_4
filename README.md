# Robust Anamorphic Extension for RSA-OAEP

## Project Overview

This project implements the **anamorphic extension for RSA-OAEP** described in Section 5.3 of *Anamorphic Encryption, Revisited*. The implementation also incorporates the robustness transformation from Section 4.5 so that normally encrypted ciphertexts are not falsely interpreted as carrying covert messages.

The project supports:

- **Normal mode**
  - `Gen`: generate RSA key pair
  - `Enc`: encrypt a normal message using RSA-OAEP
  - `Dec`: decrypt a normal ciphertext

- **Anamorphic mode**
  - `aGen`: generate a double key for covert communication
  - `aEnc`: encrypt a normal message while embedding a covert message
  - `aDec`: recover the covert message from an anamorphic ciphertext

This implementation is designed as a **secure proof-of-concept** rather than a performance-optimized system.

---

## Design Summary

### Normal RSA-OAEP

The normal mode uses RSA-OAEP public-key encryption. A plaintext message is OAEP-encoded and then encrypted with RSA. Decryption reverses the RSA step and decodes the OAEP structure to recover the original message.

### Anamorphic RSA-OAEP

In anamorphic mode, the sender and receiver share a **double key** containing a secret PRF key and synchronized counter state.

To embed a covert message `m_hat`, the sender:

1. computes a pseudorandom mask `t = F(K, ctr)`
2. derives the OAEP seed as a function of `m_hat` and `t`
3. performs standard OAEP encoding using that seed
4. applies RSA encryption as usual

The ciphertext remains a standard RSA-OAEP ciphertext for the normal receiver.

The receiver:

1. decrypts the ciphertext as normal RSA-OAEP
2. recovers the OAEP seed
3. recomputes the PRF mask using the shared counter
4. extracts the covert message candidate
5. accepts it only if it lies in the valid covert-message space; otherwise returns `⊥`

### Robustness

To make the scheme robust, the covert-message space is intentionally restricted to a smaller valid subset. This ensures that a normally generated RSA-OAEP ciphertext is overwhelmingly likely to decode to `⊥` under anamorphic decryption.

---

## Security Choices

The focus of this implementation is security and correctness.

- RSA key generation uses a cryptographically secure random source
- OAEP uses **SHA-256**
- The PRF is implemented with **HMAC-SHA256**
- Randomness is generated with Python's **`secrets`** module
- The covert-message space is smaller than the OAEP seed space to support robustness
- The implementation avoids insecure non-cryptographic randomness

---

## Repository Structure

```text
rsa_oaep_anamorphic/
├── Makefile
├── requirements.txt
├── README.md
├── src/
│   ├── __init__.py
│   ├── anamorphic_rsa_oaep.py
│   ├── benchmark.py
│   ├── oaep.py
│   ├── prf.py
│   └── rsa_core.py
└── tests/
    ├── conftest.py
    ├── test_anamorphic_mode.py
    ├── test_normal_mode.py
    └── test_robustness.py
```

## Requirements

- Python 3.10+
- `pytest` for testing

All required Python packages are listed in `requirements.txt`.

## Build / Setup

### On Linux / CSE lab machines

Run:

```bash
make
```

This will:

- create a virtual environment in `.venv`
- install all required dependencies

### Manual setup

If `make` is unavailable, run:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

## Running Tests

### Using Makefile

```bash
make test
```

### Manual

```bash
.venv/bin/pytest -q
```

The test suite includes:

- normal mode tests
- key generation, encryption, decryption
- repeated encryption randomness checks
- anamorphic mode tests
- covert message embedding and recovery
- multiple sequential counter-based transmissions
- robustness tests
  - normal ciphertext should return `⊥` under `aDec`
  - wrong counter should fail
  - wrong double key should fail
  - tampered ciphertext should fail

## Running Benchmark

### Using Makefile

```bash
make bench
```

### Manual

```bash
.venv/bin/python -m src.benchmark
```

The benchmark compares:

- `Enc`
- `Dec`
- `aEnc`
- `aDec`

and reports:

- mean
- standard deviation
- minimum
- maximum runtime

## Example Benchmark Result

```text
Benchmark results (milliseconds):
 Enc | mean=0.164 ms | stdev=0.006 ms | min=0.159 ms | max=0.212 ms
 Dec | mean=6.242 ms | stdev=0.271 ms | min=6.154 ms | max=8.632 ms
aEnc | mean=0.169 ms | stdev=0.005 ms | min=0.165 ms | max=0.195 ms
aDec | mean=6.266 ms | stdev=0.428 ms | min=6.159 ms | max=10.182 ms
```

These results show that the anamorphic extension adds only a small overhead compared to normal RSA-OAEP, while RSA decryption remains the dominant cost.

## Notes and Limitations

- This implementation is synchronized: sender and receiver must maintain the same counter state.
- It is a coursework proof-of-concept, not a production-ready cryptographic library.
- The focus is on correctness and secure implementation rather than optimization.
- No side-channel hardening is claimed.

## Authors

- Name / zID: Weidu Song / z5515190

## References

Fabio Banfi, Konstantin Gegier, Martin Hirt, Ueli Maurer, Guilherme Rito.  
*Anamorphic Encryption, Revisited.* EUROCRYPT 2024.

- Section 5.3: *Instantiation of Σ4: RSA-OAEP*
- Section 4.5: *Making Robust any (Non-Robust) Anamorphic Extension*