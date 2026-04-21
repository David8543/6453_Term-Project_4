from __future__ import annotations

import pytest

from src.anamorphic_rsa_oaep import (
    AnamorphicParams,
    anamorphic_decrypt,
    anamorphic_encrypt,
    encrypt,
    generate_double_key,
)
from src.rsa_core import generate_rsa_keypair


@pytest.fixture(scope="module")
def setup_objects():
    private_key = generate_rsa_keypair(bits=1024)
    public_key = private_key.public_key
    params = AnamorphicParams(max_covert_len=8)
    double_key = generate_double_key(private_key, public_key, params)
    return private_key, public_key, double_key, params



def test_normal_ciphertext_anamorphic_decrypt_returns_none(setup_objects):
    private_key, public_key, double_key, params = setup_objects
    ciphertext = encrypt(public_key, b"plain only", params=params)
    assert anamorphic_decrypt(private_key, double_key, ciphertext, counter=0) is None



def test_wrong_counter_returns_none(setup_objects):
    private_key, public_key, double_key, params = setup_objects
    ciphertext = anamorphic_encrypt(
        public_key,
        double_key,
        b"cover",
        b"secret",
        counter=5,
    )
    assert anamorphic_decrypt(private_key, double_key, ciphertext, counter=4) is None
    assert anamorphic_decrypt(private_key, double_key, ciphertext, counter=6) is None



def test_wrong_double_key_returns_none(setup_objects):
    private_key, public_key, _, params = setup_objects
    sender_key = generate_double_key(private_key, public_key, params)
    receiver_key = generate_double_key(private_key, public_key, params)

    ciphertext = anamorphic_encrypt(
        public_key,
        sender_key,
        b"cover",
        b"secret",
        counter=11,
    )
    assert anamorphic_decrypt(private_key, receiver_key, ciphertext, counter=11) is None



def test_tampered_ciphertext_returns_none(setup_objects):
    private_key, public_key, double_key, params = setup_objects
    ciphertext = bytearray(
        anamorphic_encrypt(public_key, double_key, b"cover", b"secret", counter=9)
    )
    ciphertext[-1] ^= 0x01
    assert anamorphic_decrypt(private_key, double_key, bytes(ciphertext), counter=9) is None
