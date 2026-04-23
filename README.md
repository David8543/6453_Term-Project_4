# Implementation of Unsynchronized Robustly Anamorphic Cramer-Shoup

This project implements a proof-of-concept version of **Unsynchronized Robustly Anamorphic Cramer-Shoup**, based on Section 5.2, Construction 10 and Figure 14 of the paper *Anamorphic Encryption, Revisited*.

The implementation is written in Python and focuses on correctness, clear structure, and secure implementation practices where possible, such as using cryptographically secure randomness through Python's `secrets` module.

## Implemented Components

This repository includes two main parts.

### 1. Normal Cramer-Shoup Encryption

The normal public-key encryption scheme includes:

- `keygen()`
- `encrypt()`
- `decrypt()`

These correspond to the standard Cramer-Shoup algorithms:

- `Gen`
- `Enc`
- `Dec`

### 2. Anamorphic Cramer-Shoup Extension

The anamorphic extension includes:

- `aGen()`
- `aEnc()`
- `aDec()`

These correspond to the unsynchronized robustly anamorphic extension from Construction 10 / Figure 14 of the paper.

In anamorphic mode, a ciphertext contains:

- a normal message, recoverable using the ordinary Cramer-Shoup secret key
- a covert message, recoverable using the double key

If a normal ciphertext is processed by `aDec()`, the expected output is `None`, which represents the bottom symbol `⊥`.

## Project Structure

```text
.
├── src/
│   ├── __init__.py
│   ├── utils.py
│   ├── cramer_shoup.py
│   └── anamorphic_cs.py
│
├── tests/
│   └── test_basic.py
│
├── main.py
├── benchmark.py
├── requirements.txt
├── Makefile
├── pytest.ini
└── README.md