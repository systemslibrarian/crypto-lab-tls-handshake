def predict(scenario) -> list[bool]:
    info = scenario.info()

    answers = []
    for one in info["connections"]:
        print(one["connection"])
        print("   ServerHello comes from the", one["server_hello"])
        print("   EncryptedExtensions arrive", one["encrypted_extensions"])
        print("   Certificate comes from the", one["certificate"])
        print("   CertificateVerify is", one["certificate_verify"])
        print("   the client trusts the root of the attacker:", one["client_trusts_attacker_root"])
        # TODO: go through the checks of the client in their order: Certificate, CertificateVerify, Finished.
        # For now this says that no client accepts.
        answers.append(False)

    # One answer for each connection, in this order: True if the client accepts the session.
    return answers
