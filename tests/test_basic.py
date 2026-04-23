from src.cramer_shoup import keygen, encrypt, decrypt # Automatic testing of the normal mode and the anamorphic mode
from src.params import build_demo_params
from src.anamorphic_cs import AnamorphicParams, aGen, aEnc, aDec

# The test uniformly provides a set of demo parameters
def toy_params():
    """
    Build deterministic demo parameters.
    These are still not production-secure,
    but they are much better than very tiny hand-written values.
    """
    return build_demo_params(start_q=1000) # Generate parameters using a fixed starting point


def test_normal_cramer_shoup_mode():
    params = toy_params()
    sk, pk = keygen(params)

    message = 7

    # In the normal mode, it should be satisfied that Dec(sk, Enc(pk, m)) = m
    ct = encrypt(params, pk, message)
    recovered = decrypt(params, sk, ct)

    assert recovered == message


def test_anamorphic_cramer_shoup_mode():
    params = toy_params()
    sk, pk = keygen(params)

    ap = AnamorphicParams(
        sigma=4,
        tau=8,
    )
    
    # Allowed covert message space
    covert_space = [1, 3, 5]
    dk = aGen(params, pk, covert_space)

    normal_message = 7
    covert_message = 3

    ct = aEnc(params, ap, dk, normal_message, covert_message)

    recovered_normal = decrypt(params, sk, ct)
    recovered_covert = aDec(params, ap, dk, ct)

    assert recovered_normal == normal_message
    assert recovered_covert == covert_message


def test_tampered_ciphertext_rejected_by_normal_decryption():
    params = toy_params()
    sk, pk = keygen(params)

    message = 7
    ct = encrypt(params, pk, message)

    # Tamper with v.
    ct.v = (ct.v * 2) % params.p

    recovered = decrypt(params, sk, ct)

    assert recovered is None # Decryption should fail and return None


def test_robustness_for_normal_ciphertext():
    params = toy_params()
    sk, pk = keygen(params)

    # Reduce the instability caused by incorrect judgments under small parameters
    ap = AnamorphicParams(
        sigma=2,
        tau=8,
    )

    # Allowed covert message space
    covert_space = [1]
    dk = aGen(params, pk, covert_space)

    normal_message = 7
    normal_ct = encrypt(params, pk, normal_message)

    recovered_covert = aDec(params, ap, dk, normal_ct)

    assert recovered_covert is None