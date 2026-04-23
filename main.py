from src.cramer_shoup import PublicParams, keygen, encrypt, decrypt
from src.anamorphic_cs import AnamorphicParams, aGen, aEnc, aDec
from src.params import build_demo_params


def main():
    # Small demo parameters.
    # NOT secure. Only for development/testing.
    params = build_demo_params(start_q=1000)

    sk, pk = keygen(params)

    print("=== Normal Cramer-Shoup mode ===")
    message = 7

    ct = encrypt(params, pk, message)
    recovered = decrypt(params, sk, ct)

    print("message:  ", message)
    print("recovered:", recovered)
    print("success:  ", message == recovered)

    print()
    print("=== Anamorphic Cramer-Shoup mode ===")

    # Covert message space.
    # For demo, keep it small.
    covert_space = [0, 1, 2, 3, 4, 5]

    ap = AnamorphicParams(
        sigma=20,
        tau=5,
    )

    dk = aGen(params, pk, covert_space)

    normal_message = 7
    covert_message = 3

    act = aEnc(params, ap, dk, normal_message, covert_message)

    recovered_normal = decrypt(params, sk, act)
    recovered_covert = aDec(params, ap, dk, act)

    print("normal message:    ", normal_message)
    print("recovered normal:  ", recovered_normal)
    print("normal success:    ", normal_message == recovered_normal)

    print("covert message:    ", covert_message)
    print("recovered covert:  ", recovered_covert)
    print("covert success:    ", covert_message == recovered_covert)

    print()
    print("=== Robustness test ===")
    normal_ct = encrypt(params, pk, normal_message)
    wrong_covert = aDec(params, ap, dk, normal_ct)

    print("aDec(normal ciphertext):", wrong_covert)
    print("robustness success:     ", wrong_covert is None)


if __name__ == "__main__":
    main()