"""The TLS game: eight clients open a session, and an attacker sits between each client and the server.

Your job is to predict which clients accept the session.

This file is a separate Python version of the game on the page. The page uses X25519 and Ed25519.
Python's standard library has neither, so this kit does a textbook Diffie-Hellman exchange and a
small Schnorr signature. SHA-256, HMAC and the HKDF key schedule of TLS 1.3 are the real ones. A
signature still verifies only under the right key, and only for the messages that were signed.
"""

import hashlib
import hmac
import itertools
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, yes_or_no

EXERCISES = ("does-the-client-accept",)
CONNECTIONS = ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"]
LEAST = 2  # at least this many clients accept, and at least this many do not
NAME = b"example.com"

RULES = yes_or_no("connection", "True if the client accepts the session, False if not.",
                  "that the client accepts the session", "that the client rejects the session")


# ---------- Diffie-Hellman and a small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1: P and Q = (P - 1) / 2 are prime, and 2 has order Q.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2


def _bytes(number):
    return number.to_bytes(96, "big")


def new_key():
    """Return (private, public)."""
    private = 1 + secrets.randbelow(Q - 1)
    return private, pow(G, private, P)


def sign(private, message):
    nonce = 1 + secrets.randbelow(Q - 1)
    commitment = pow(G, nonce, P)
    digest = hashlib.sha256(_bytes(commitment) + _bytes(pow(G, private, P)) + message).digest()
    return commitment, (nonce + int.from_bytes(digest, "big") * private) % Q


def verify(public, message, signature):
    commitment, answer = signature
    digest = hashlib.sha256(_bytes(commitment) + _bytes(public) + message).digest()
    return pow(G, answer, P) == commitment * pow(public, int.from_bytes(digest, "big"), P) % P


# ---------- The parts of TLS 1.3 that the checks need ----------

def transcript_hash(*messages):
    return hashlib.sha256(b"".join(len(one).to_bytes(3, "big") + one for one in messages)).digest()


def expand_label(secret, label, context):
    """HKDF-Expand-Label of TLS 1.3 for one block of 32 bytes."""
    label = b"tls13 " + label
    info = (32).to_bytes(2, "big") + bytes([len(label)]) + label + bytes([len(context)]) + context
    return hmac.digest(secret, info + b"\x01", "sha256")


def server_finished(shared, hello_hash, transcript):
    """The Finished message of the server. Only somebody who knows the X25519 secret can make it."""
    early = hmac.digest(bytes(32), bytes(32), "sha256")
    handshake = hmac.digest(expand_label(early, b"derived", hashlib.sha256(b"").digest()), _bytes(shared), "sha256")
    traffic = expand_label(handshake, b"s hs traffic", hello_hash)
    return hmac.digest(expand_label(traffic, b"finished", b""), transcript, "sha256")


def signed_content(transcript):
    """What CertificateVerify signs: 64 spaces, a fixed text, a zero byte and the transcript hash."""
    return b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" + transcript


def issue_chain():
    """A root and a leaf certificate that the root signed. Return the private leaf key and the chain."""
    (root_private, root), (leaf_private, leaf) = new_key(), new_key()
    return leaf_private, {"root": root, "leaf": leaf, "signature": sign(root_private, NAME + _bytes(leaf))}


def certificate_message(chain):
    return b"".join(_bytes(one) for one in (chain["leaf"], *chain["signature"], chain["root"]))


# ---------- Drawing a scenario ----------

def read_connection(one):
    """Work one connection out on paper: the right answer, and four careless ones."""
    own_hello, own_certificate = one["server_hello"] == "attacker", one["certificate"] == "attacker"
    untouched = not own_hello and not own_certificate and one["encrypted_extensions"] == "unchanged"
    chain = not own_certificate or one["client_trusts_attacker_root"]
    right_key = {"copied": not own_certificate, "attacker_key": own_certificate, "stolen_server_key": not own_certificate}
    right_key = right_key[one["certificate_verify"]]
    signature = right_key and (untouched or one["certificate_verify"] != "copied")
    finished = untouched or own_hello
    return (chain and signature and finished,
            chain and right_key and finished,                     # forgets that the signature covers all messages
            chain,                                                # looks only at the certificate
            untouched and one["certificate_verify"] == "copied",  # says that every interference is noticed
            chain and signature)                                  # forgets the Finished message


FIELDS = {
    "server_hello": ("server", "attacker"),
    "encrypted_extensions": ("unchanged", "changed"),
    "certificate": ("server", "attacker"),
    "certificate_verify": ("copied", "attacker_key", "stolen_server_key"),
    "client_trusts_attacker_root": (False, True),
}
# Every combination except one: an attacker who changes nothing has no reason to sign again.
CASES = [case for case in (dict(zip(FIELDS, values)) for values in itertools.product(*FIELDS.values()))
         if not (case["server_hello"] == case["certificate"] == "server" and case["encrypted_extensions"] == "unchanged"
                 and case["certificate_verify"] == "stolen_server_key")]
# Cases with the same answers, the right one and the careless ones, belong to one kind.
KINDS = {kind: [case for case in CASES if read_connection(case) == kind] for kind in map(read_connection, CASES)}


def draw_scenario():
    """Draw the answers first, then eight different connections that have them and catch every careless answer."""
    answers = draw_answers(len(CONNECTIONS), LEAST)
    while True:
        picked = []
        for answer in answers:
            # Choose the kind first, so that the rare kinds are not rare in the game.
            kind = secrets.choice([kind for kind in KINDS if kind[0] == answer])
            picked.append(secrets.choice(KINDS[kind]))
        columns = [list(column) for column in zip(*map(read_connection, picked))]
        if answers in columns[1:] or any(picked.count(case) > 1 for case in picked):
            continue
        return [{"connection": name, **case} for name, case in zip(CONNECTIONS, picked)]


# ---------- Running it ----------

def run_connections(connections):
    """Send every message, and let every client do its three checks on what it received."""
    server_leaf, server_chain = issue_chain()
    attacker_leaf, attacker_chain = issue_chain()
    return [_connect(one, server_leaf, server_chain, attacker_leaf, attacker_chain) for one in connections]


def _connect(one, server_leaf, server_chain, attacker_leaf, attacker_chain):
    # What the client and the real server send.
    client_private, client_share = new_key()
    server_private, server_share = new_key()
    client_hello = secrets.token_bytes(32) + _bytes(client_share)
    server_hello = secrets.token_bytes(32) + _bytes(server_share)
    extensions, certificate = b"\x00\x00", certificate_message(server_chain)
    genuine = transcript_hash(client_hello, server_hello, extensions, certificate)
    signature = sign(server_leaf, signed_content(genuine))
    genuine_messages = client_hello, server_hello, extensions, certificate, b"".join(map(_bytes, signature))

    # What the attacker puts in the place of single messages.
    chain = server_chain
    if one["server_hello"] == "attacker":
        attacker_private, attacker_share = new_key()
        server_hello = secrets.token_bytes(32) + _bytes(attacker_share)
    if one["encrypted_extensions"] == "changed":
        extensions = b"\x00\x01"
    if one["certificate"] == "attacker":
        chain = attacker_chain
        certificate = certificate_message(chain)
    messages = client_hello, server_hello, extensions, certificate
    if one["certificate_verify"] != "copied":
        key = attacker_leaf if one["certificate_verify"] == "attacker_key" else server_leaf
        signature = sign(key, signed_content(transcript_hash(*messages)))
    messages = *messages, b"".join(map(_bytes, signature))

    hello_hash, transcript = transcript_hash(*messages[:2]), transcript_hash(*messages)
    if one["server_hello"] == "attacker":
        # The attacker did the key exchange itself, so it knows the session keys.
        finished = server_finished(pow(client_share, attacker_private, P), hello_hash, transcript)
    else:
        # The attacker can only pass on the Finished message that the server made for its own messages.
        finished = server_finished(pow(client_share, server_private, P), hello_hash, transcript_hash(*genuine_messages))

    # The three checks of the client. It sees only the messages, and its own list of trusted roots.
    name = one["connection"]
    trusted = [server_chain["root"]] + [attacker_chain["root"]] * one["client_trusts_attacker_root"]
    if chain["root"] not in trusted or not verify(chain["root"], NAME + _bytes(chain["leaf"]), chain["signature"]):
        return Outcome(False, f"The client of {name} stopped at the certificate. It comes from the root of the attacker, and this client does not trust that root.")
    if not verify(chain["leaf"], signed_content(transcript_hash(*messages[:4])), signature):
        if verify(chain["leaf"], signed_content(genuine), signature):
            reason = "The signature is from the server, but it was made for other messages than the client received."
        else:
            reason = "The signature was not made with the key in the certificate."
        return Outcome(False, f"The client of {name} stopped at CertificateVerify. {reason}")
    share = int.from_bytes(messages[1][32:], "big")
    if not hmac.compare_digest(finished, server_finished(pow(share, client_private, P), hello_hash, transcript)):
        return Outcome(False, f"The client of {name} stopped at Finished. The attacker changed a message, but it does not know the session keys and could not make a new Finished message.")
    holder = ("The attacker did the key exchange, so it holds the session keys." if one["server_hello"] == "attacker" else
              "All messages came from the server unchanged, and the attacker does not know the session keys.")
    return Outcome(True, f"The client of {name} accepted, because the certificate, CertificateVerify and Finished were all good. {holder}")


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    connections = scenario or draw_scenario()
    names = [f"connection {one['connection']}" for one in connections]
    return Game(RULES, Round({"connections": connections}, names, lambda: run_connections(connections)))
