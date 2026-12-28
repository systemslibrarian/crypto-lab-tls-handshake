def predict(scenario) -> list[bool]:
    info = scenario.info()

    answers = []
    for one in info["connections"]:
        own_hello = one["server_hello"] == "attacker"
        own_certificate = one["certificate"] == "attacker"
        untouched = not own_hello and not own_certificate and one["encrypted_extensions"] == "unchanged"

        # 1. Certificate: it must end at a root that this client trusts.
        chain_good = not own_certificate or one["client_trusts_attacker_root"]

        # 2. CertificateVerify: the right key must sign the messages that the client received.
        if one["certificate_verify"] == "copied":
            # The server signed its own messages. One changed byte before it, and the signature is wrong.
            signature_good = untouched
        elif one["certificate_verify"] == "attacker_key":
            signature_good = own_certificate
        else:  # stolen_server_key
            signature_good = not own_certificate

        # 3. Finished: only somebody who did the key exchange can make a new one.
        finished_good = untouched or own_hello

        answers.append(chain_good and signature_good and finished_good)
    return answers
