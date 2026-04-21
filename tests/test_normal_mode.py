from __future__ import annotations

import secrets

import pytest

from src.anamorphic_rsa_oaep import AnamorphicParams, decrypt, encrypt
from src.oaep import oaep_max_message_length
from src.rsa_core import generate_rsa_keypair


@pytest.fixture(scope="module")
def keypair():
    # Use 1024 bits in tests for speed; benchmark uses 2048 bits.
    private_key = generate_rsa_keypair(bits=1024)
    return private_key, private_key.public_key


@pytest.fixture(scope="module")
def params():
    return AnamorphicParams(max_covert_len=8)



def test_normal_encrypt_decrypt_roundtrip(keypair, params):
    private_key, public_key = keypair
    message = b"hello normal mode"
    ciphertext = encrypt(public_key, message, params=params)
    assert decrypt(private_key, ciphertext, params=params) == message



def test_normal_encryption_is_probabilistic(keypair, params):
    private_key, public_key = keypair
    message = b"same plaintext twice"
    c1 = encrypt(public_key, message, params=params)
    c2 = encrypt(public_key, message, params=params)
    assert c1 != c2
    assert decrypt(private_key, c1, params=params) == message
    assert decrypt(private_key, c2, params=params) == message



def test_normal_supports_max_length_message(keypair, params):
    private_key, public_key = keypair
    max_len = oaep_max_message_length(public_key.size_bytes, hash_name=params.hash_name)
    message = secrets.token_bytes(max_len)
    ciphertext = encrypt(public_key, message, params=params)
    assert decrypt(private_key, ciphertext, params=params) == message
