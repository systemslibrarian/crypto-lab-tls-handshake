# TLS Handshake Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-tls-handshake/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/does_the_client_accept.py` and read it. It prints what every client received.
2. Run it. It says that no client accepts, so it wins no games yet.

   ```sh
   python3 run_game.py starters/does_the_client_accept.py
   ```

3. Finish the program, so that it names exactly the clients that accept the session.

On Windows, type `py` instead of `python3`.

## The exercise

Eight clients each open a TLS 1.3 session with the server `example.com`. An attacker sits on every
connection. It can pass a message on, or put its own message in the place. Which clients accept the
session?

`scenario.info()` returns a dictionary with one name, `connections`. It is a list of eight connections,
each a dictionary:

| Name | Value |
| --- | --- |
| `connection` | the name, `C1` to `C8` |
| `server_hello` | `server` or `attacker`: who made the ServerHello, with its key share, that the client receives |
| `encrypted_extensions` | `unchanged`, or `changed` when the attacker changed one byte of this message |
| `certificate` | `server` or `attacker`: whose certificate chain the client receives |
| `certificate_verify` | how the attacker got the signature in CertificateVerify, see below |
| `client_trusts_attacker_root` | `True` if somebody added the root of the attacker to the trusted roots of this client |

`certificate_verify` is one of these:

| Value | The signature |
| --- | --- |
| `copied` | the signature that the server made in this session, passed on without a change |
| `attacker_key` | a new signature with the attacker's own key, for the messages that the client received |
| `stolen_server_key` | a new signature with the stolen private key of the server's certificate, for the messages that the client received |

The certificate of the attacker belongs to the attacker's own key and ends at the attacker's own
root. It has the right server name in it. Every client trusts the real root. For the last message,
Finished, the attacker makes a new one when it knows the session keys. Otherwise it passes on the
Finished message of the server.

`predict(scenario)` must return a list of eight answers, in the same order: `True` if the client
accepts the session, `False` if not. It does not matter who holds the session keys in the end.

This model leaves out the encryption of the handshake. In real TLS 1.3 every message after ServerHello is
encrypted, so an attacker who did not do the key exchange could not read or change these messages
unnoticed.

You win a game when all eight answers are right. At least two clients accept and at least two do not.
Guessing wins about 1 game in 238. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the handshakes run only after your answer is in. Your program
may use 4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and
the stopped game is not a win and not a loss.

## One difference from the page

The page uses X25519 and Ed25519. Python has neither of its own, so this kit uses a textbook
Diffie-Hellman exchange and a small Schnorr signature. They are too small to be secure. A signature
still verifies only under the right key and only for the messages that were signed, so the right
answers are the same. SHA-256, HMAC and the key schedule of the Finished message are the real ones. The
messages have a simpler form than on the page.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the connections, the attacker and the checks of the client.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real connections. Real
systems should use a maintained and reviewed TLS library.
