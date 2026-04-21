from __future__ import annotations

import pytest

from src.anamorphic_rsa_oaep import (
    AnamorphicParams,
    anamorphic_decrypt,
    anamorphic_encrypt,
    decrypt,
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



def test_anamorphic_roundtrip_preserves_both_channels(setup_objects):
    private_key, public_key, double_key, params = setup_objects
    normal_message = b"cover message"
    covert_message = b"secret!!"
    counter = 0

    ciphertext = anamorphic_encrypt(
        public_key,
        double_key,
        normal_message,
        covert_message,
        counter,
    )

    assert decrypt(private_key, ciphertext, params=params) == normal_message
    assert anamorphic_decrypt(private_key, double_key, ciphertext, counter) == covert_message



def test_anamorphic_multiple_counters(setup_objects):
    private_key, public_key, double_key, params = setup_objects
    normals = [b"msg0", b"msg1", b"msg2", b"msg3"]
    coverts = [b"aaaa", b"bbbb", b"cccc", b"dddd"]

    ciphertexts = [
        anamorphic_encrypt(public_key, double_key, n, c, counter=i)
        for i, (n, c) in enumerate(zip(normals, coverts))
    ]

    for i, (ciphertext, normal, covert) in enumerate(zip(ciphertexts, normals, coverts)):
        assert decrypt(private_key, ciphertext, params=params) == normal
        assert anamorphic_decrypt(private_key, double_key, ciphertext, counter=i) == covert
