# crypto-lab-tls-handshake

> **TLS 1.3 Handshake** — an interactive, step-by-step walkthrough of how a modern
> HTTPS connection is established. Real WebCrypto + real primitives, no backend.

## What It Is

A browser demo of a complete **TLS 1.3** (RFC 9846) full handshake and PSK resumption,
run entirely in the page with no server. It uses genuine cryptographic primitives — **X25519** ephemeral
key exchange, **Ed25519** certificate-chain and `CertificateVerify` signatures, the
**HKDF** key schedule (`HKDF-Extract` / `HKDF-Expand-Label` / `Derive-Secret`), HMAC
`Finished` MACs, and **AES-128-GCM** record protection. It surfaces the running
**transcript hash** as a first-class value so you can see exactly what each signature and
MAC is bound to. The extension derives a ticket PSK, computes and verifies the truncated-
ClientHello binder, compares `psk_dhe_ke` with the deliberately weak `psk_ke`, protects real
0-RTT records, and lets you replay a bill payment against five server policies. It is an honest
educational simulation, not a hardened TLS stack: it deliberately omits HelloRetryRequest,
client authentication, X.509 encoding, and every name/validity/revocation check a real client
performs. A separate service-routing exercise uses declared DNS-name and ALPN fixtures
to teach application admission without adding those extensions to the cryptographic
handshake. The page states those boundaries itself, in a Scope panel.

## Curve status · Dec 2026

Reviewed **31 December 2026**. These entries record policy and advisory status. They do not disclose an attack.

### OFFICIAL ACTION

- **U.S. joint statement · 30 December:** ODNI, ONCD, NSA, CISA and NIST list what to move to post-quantum cryptography first. **Mitigate immediately:** DSA, deprecated Diffie–Hellman groups (such as IKE groups 22, 23 and 24) and **pairing-based cryptography**. **Transition quickly:** prime-field elliptic curves other than **P-384 and P-521**, such as P-256 and Ed25519. The statement publishes no attack, cost, or security level, and does not mention RSA. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- **NIST transition dates · 30 December:** These replace the dates in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are **deprecated now** and **disallowed after 2027**, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are **deprecated after 2028**. NIST plans to disallow quantum-vulnerable public-key algorithms generally **after 2032**. The tables do not list X25519, secp256k1, pairings or hybrids by name. [NIST overview](https://csrc.nist.gov/projects/crypto-transitions) · [timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- **NSA · 2 December:** National Security Systems must accelerate their move to post-quantum cryptography. The advisory's inventory step flags elliptic curves other than **P-384 and P-521** for ECDH or ECDSA, and separately flags EdDSA and pairing-based cryptography. Those two exceptions apply to that inventory wording; they are not post-quantum protection. **RSA-3072 or P-384** are named as interim classical roots. [NSA press release][nsa] · [advisory, §§1–3][nsa-pdf]
- **Chrome · 3 December, clarified 11 December:** From **15 March 2027**, Chrome intends to reject chains to a **Chrome Root Store** root if **any CA key**, including an intermediate, uses **ECDSA P-256 (secp256r1)**. Affected sites will show a full-page certificate warning. Replacement chains must have no P-256 CA key; CNSA 1.0 compliance is preferred. **Leaf P-256 keys are encouraged to migrate but are not blocked by this rule. Locally trusted private PKIs are excluded.** Chrome recommends hybrid **X25519MLKEM768** and plans Merkle Tree Certificate support in early 2027. It identifies no specific finding behind this policy. [Chrome announcement][chrome] · [Root Program scope][chrome-scope]
- **Ethereum Foundation · 6 December:** “BN254 should now be treated as insecure, including against classical, non-quantum attackers.” The warning publishes no attack, cost, or security level. It states that Ethereum L1 and ordinary wallets are unaffected. [EF warning][ef]

### REPORTED

The **New York Times** reported on 7 December that an unnamed source described a weakness in a weaker form of elliptic-curve cryptography. The curve was not named. Neither AI lab has confirmed that detail. [Original report][nyt] · [NYT reporting republished by the Inquirer, 8 December][nyt-copy]

### NOT NAMED

**Anthropic and OpenAI's 5 December joint statement** says tests of unreleased models found weaknesses in some internet cryptography. It names no affected curve or algorithm. **secp256k1 and BLS12-381 are not named as affected curves in that statement or the EF warning.** The 30 December statement names neither, but its categories cover both: BLS12-381 is a pairing curve, and secp256k1 is a prime-field curve other than P-384 or P-521. “Not named” is not a security guarantee. [Joint statement][joint]

[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[nsa-pdf]: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
[chrome]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[chrome-scope]: https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
[ef]: https://blog.ethereum.org/2026/12/06/bn254-security-warning
[nyt]: https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
[nyt-copy]: https://www.inquirer.com/news/nation-world/ai-national-security-break-encryption-elliptic-curve-cryptography-anthropic-openai-china-20261208.html
[joint]: https://www.anthropic.com/news/joint-statement-cryptography

## Exhibits

1. **What TLS 1.3 Gives You** — confidentiality, integrity, authentication, and the message flow.
2. **Interactive Handshake Simulator** — the eight-message 1-RTT trace and break-it-yourself faults.
3. **Key Exchange** — both X25519 computations shown byte for byte.
4. **Authentication** — the model chain, `CertificateVerify`, and three live MITM strategies.
5. **Key Derivation & Forward Secrecy** — the no-PSK full-handshake schedule and one worked HKDF expansion.
6. **Record Layer** — an AES-128-GCM application record and tamper rejection.
7. **Resumption & 0-RTT** — ticket-to-PSK derivation, binder failure, STEK compromise, and replay policies.
8. **A Valid Handshake — For Which Service?** — independent certificate-name, SNI, and ALPN checks against eight declared service routes.
9. **TLS 1.3 vs 1.2 & Takeaways** — the protocol cleanup in context.
10. **Scope** — what is faithful, compressed, or deliberately absent.
11. **Challenge** — a Python program that predicts which clients accept, checked by real handshakes.

## Challenge: Does the Client Accept?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-tls-handshake/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| eight connections, each with the messages that the attacker replaced, the kind of signature in `CertificateVerify`, and whether the client trusts the root of the attacker | a list of eight answers: `True` if the client accepts the session, and `False` if not |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then runs a real handshake for each client, puts the attacker's messages in, and does the client's three checks: the certificate chain, `CertificateVerify` and the server's `Finished`.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It does the three checks in order, and it knows what each of them covers. |
| The starter, which answers `False` for everything | none | In every game at least two clients accept. |
| A program that lets the attacker copy the server's signature into its own handshake | none | The signature covers all earlier messages, and every game has a connection that shows it. |
| The best guess without the facts | 1 in 238 | The answers are drawn first, and the 238 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about the teaching model of this lab. A client that accepts is not always safe: with a stolen key, or with the attacker's root in its list, it accepts the attacker.

The rules of the game are in `src/challenge/does-the-client-accept.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `tls-handshake-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Python's standard library has neither X25519 nor Ed25519, so the kit uses a textbook Diffie-Hellman exchange and a small Schnorr signature. Its key schedule is the real one. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **0-RTT is replayable.** A valid ticket and binder authenticate the recorded first flight; they do not prove freshness. The broken policy executes the modelled bill payment twice.
- **`psk_ke` has no fresh (EC)DHE input.** Leaking the STEK later recovers the ticket PSK and opens recorded resumed 1-RTT data. The default `psk_dhe_ke` keeps that 1-RTT data sealed, though its PSK-derived 0-RTT data is still exposed.
- **A local replay cache is local.** ClientHello recording refuses a duplicate in region A while region B, sharing the STEK but not the recording store, accepts it.
- **Every ticket-based early-data policy checks ticket age.** Single-use tickets and ClientHello recording add duplicate tracking. Freshness alone rejects late copies but permits replays inside the tolerance.
- **Failed full handshakes cannot establish resumption.** A failed chain, signature, Finished check, or shared-secret agreement prevents ticket issuance and retires the resumption panel's previous results.
- **Ticket authentication precedes binder verification.** Flipping opaque ticket bytes fails ticket AEAD; flipping only the binder fails the binder check. Neither failure releases early plaintext.
- **A valid handshake can reach the wrong service.** A certificate covering the requested hostname does not identify an application protocol. In the service-routing model, a mail service on the same hostname passes strict SNI; requiring matched ALPN blocks it. Conversely, ALPN alone does not distinguish two names offering the same protocol.

## When to Use It

- **Teaching how a real handshake fits together** — students who learned Diffie–Hellman, signatures, and AEAD in isolation can see them combine into one protocol.
- **Showing why authentication, not key exchange, stops a MITM** — the attack panel runs three different attacker strategies against the *current session's* real chain and real transcript, and shows which check each one trips: reusing the server's certificate fails the signature, signing with the attacker's own key fails the trust anchor, and relaying unchanged passes every check while gaining the attacker nothing.
- **Explaining forward secrecy concretely** — the server's Ed25519 certificate key persists across sessions while the X25519 keys are generated per session and discarded, so you can press *New session* and watch the long-term key stay put while every derived secret changes.
- **Walking the TLS 1.3 key schedule** — every secret in the RFC 9846 §7.1 tree is shown as the real HKDF output for the current session.
- **Demonstrating the latency/security tradeoff in resumption** — record and replay the exact ClientHello + early-data bytes, then compare five computed admission policies.
- **Do NOT use it as a TLS library.** It is an educational tool; JavaScript here is not constant-time and the chain validation is intentionally minimal. For production, use a vetted TLS implementation.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-tls-handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)**

Step through the eight steps — the seven handshake messages plus the first application
record — one flight at a time (Step / Back / Auto-play, arrow keys, or click any message);
a labelled packet flies along the wire, tinted by its encryption layer (cleartext /
handshake-key / app-key). Each step shows what cryptographic
operation runs, which keys are derived, and — as a **live transcript-hash chip** — the
exact SHA-256 that `CertificateVerify` signs and the `Finished` MACs cover, so transcript
binding is a value you watch change rather than a claim. The chip names the run it is a
hash of (`SHA-256(ClientHello..Certificate)`) rather than the step's ordinal, because a
signature or MAC necessarily covers the transcript ending just *before* its own message.
A **Break this handshake** panel under the ladder re-runs the whole real handshake with a
fault you choose and reports the four verifier booleans it produced — *break the ECDHE
agreement* (one bit of the client's X25519 output flipped) or *flip a byte in flight* (one
byte of `EncryptedExtensions` altered between server and client). The separation is the
lesson: under the ECDHE fault the chain and `CertificateVerify` still verify — authentication
proves *who* the peer is, not that you share keys with them — and both `Finished` MACs are
what catch it; under the in-flight byte flip the client hashes what it received, so the
server's real signature no longer fits the client's transcript and every transcript-bound
check fails at once. Each verdict is the return value of the same `verifyFinished` /
`verifyCertificateVerify` calls the honest run makes. The **key-exchange panel** shows
both sides fully: each combines its own (masked) private key with the peer's public key,
and the two independently-computed 32-byte secrets are stacked with a **byte-level match
highlight** — different private inputs, byte-identical output, the Diffie–Hellman "aha".
The authentication panel validates the certificate chain and lets you choose the
attacker's move in a **MITM panel** — *reuse the server's certificate*, *sign with its own
key*, or *relay unchanged*. Each runs against this session's own ClientHello, chain, and
`CertificateVerify` signature, so the "genuine session" transcript it compares against is
literally the value the Certificate step shows above; every verdict is the output of the
same chain and signature verification the honest handshake runs, and the panel reports
separately whether the client accepted and whether the attacker ended up holding the
session secret. The key-schedule panel renders
the live HKDF tree plus an expandable **"show one derivation in full"** view — inputs →
`HKDF-Expand-Label(secret, label, context)` → output, with byte-length bars. The
record-layer panel encrypts a real HTTP request with AES-128-GCM and proves tampering is
rejected. Inline dotted-underline definitions cover ECDHE, AEAD, AAD, IV/nonce, and the
transcript hash. Press **New session** for fresh ephemeral keys — the server's long-term
leaf key stays the same. A **Resumption &amp; 0-RTT** panel then issues an RFC-shaped
NewSessionTicket, derives the PSK and binder, toggles both PSK establishment modes, and runs a
recorded-wire STEK compromise. The resumption ClientHello advertises X25519 in `supported_groups`
and Ed25519 for certificate fallback, with `pre_shared_key` last. Its replay console processes the
original only in region A, then one replay in each region; each region displays its own admission
log and payment count. Certificate handshakes and `psk_dhe_ke` provide forward secrecy through
fresh (EC)DHE; `psk_ke` and 0-RTT do not. A closing **Scope** panel states
in the page itself what is
modelled faithfully and what is not: the certificate chain is not X.509 (so the
`Certificate` step's byte count is this demo's encoding), no hostname/SAN, validity, or
revocation check exists in that cryptographic handshake, HelloRetryRequest and client authentication are omitted, nothing is negotiated on a network,
and only application-data records (including 0-RTT) are actually AEAD-sealed.

## Application Service Binding

The **A Valid Handshake — For Which Service?** panel is a bounded, synthetic admission
exercise. It keeps four checks separate: the current simulator's real cryptographic
handshake result; whether declared certificate DNS names include the requested hostname;
whether the endpoint recognizes the requested SNI name; and whether an ALPN selection was
offered, is supported, matches the client's intended protocol, and is honored by the
receiving application handler.

Try **Same hostname, mail service** with **Add strict SNI**: the name matches but the
wrong service is admitted. Switch to **Require SNI + ALPN**: the disjoint protocol lists
cause rejection. **Other hostname, web service** provides the converse control—ALPN
matches while strict server-name policy fails. The remaining controls include the
intended endpoint, another hostname's mail endpoint, a certificate for the wrong name,
missing ALPN, an unoffered selection, and an HTTP selection delivered to a mail handler.
A failed cryptographic handshake blocks all routes under every policy; the synthetic
name/protocol observations remain independent.

SNI is a server-side name/routing policy, not the client's certificate hostname check.
The client-name comparison here handles only declared exact ASCII DNS names; it is not
X.509/SAN validation and includes no wildcards, IDNA, DNS resolution, or port identity.
ALPN identifiers are compared exactly. Requiring an ALPN selection is the exercise's
explicit application policy, not a claim that every TLS application must reject absent
ALPN. Policies that omit checks are deliberately incomplete controls.

No SNI/ALPN bytes are added to ClientHello or EncryptedExtensions, and no network TLS,
HTTP/SMTP parsing, traffic redirection, or real ALPACA exploit occurs. Wrong-service
admission demonstrates the missing binding; it does not establish data theft or an
exploitable application parser. The cryptographic transcript and existing vector tests
remain unchanged. In actual TLS 1.3, the server's ALPN response belongs in
EncryptedExtensions.

Primary sources: [Brinkmann et al., ALPACA (USENIX Security 2021)](https://www.usenix.org/conference/usenixsecurity21/presentation/brinkmann),
[RFC 9325 §§3.7–3.9](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.7),
[RFC 7301 §3.2](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.2), and
[RFC 9846 §4.3](https://www.rfc-editor.org/info/rfc9846/) (TLS 1.3 extension locations).

## Hybrid confidentiality and separate authentication

**Reviewed 12 December 2026.** Chrome recommends **X25519MLKEM768**, a hybrid of X25519 and ML-KEM-768. With a suitable combiner and correct implementation, the shared secret can remain confidential if at least one component remains secure. That can protect recorded traffic against later decryption. It does not make the entire TLS session post-quantum: certificate authentication and transcript checks remain separate requirements. See [RFC 9954 §§1.3–1.4](https://www.rfc-editor.org/rfc/rfc9954.html#section-1.3), [its combiner assumptions](https://www.rfc-editor.org/rfc/rfc9954.html#section-6), and [Chrome’s recommendation][chrome].

This lab continues to run **X25519** key exchange and **Ed25519** model certificate-chain and `CertificateVerify` signatures. It does not implement a hybrid exchange. Its Ed25519 teaching chain is not a direct example of Chrome’s P-256 CA-key rule. That rule targets P-256 **CA keys**, intermediates included, in chains to a Chrome Root Store root. It does not target the X25519 exchange. A different algorithm name does not establish security. The dated notice records the March 2027 policy and its leaf/private-PKI exceptions; the synthetic handshake does not implement Chrome’s trust policy.

## Curve status sources

- [Curve status · Dec 2026](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md) — the shared dated notice and source record.
- [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html) — hybrid shared-secret protection, its conditions, and authentication scope.
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) — X25519MLKEM768 and the component exchanges.
- [Chrome’s HTTPS announcement][chrome] and [Root Program scope][chrome-scope] — CA-key policy and its exceptions.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-tls-handshake
cd crypto-lab-tls-handshake
npm install
npm run dev
```

Verification:

```bash
npm run typecheck   # tsc strict, no emit
npm test            # Python kit, Challenge unit tests, then RFC 8448 vectors + schedules, auth/MITM, AEAD, replay gates
npm run verify:service-binding # 32 route/policy outcomes + independent failure controls
npm run build       # type-check + production bundle
npm run test:a11y   # claims + WCAG A/AA drive, including the new panel at 320px
npm run test:mutations # 14 replayable behavioural mutations; requires a clean committed tree
```

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 17 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

`npm test` also runs `scripts/phase-checks.ts`: the RFC 8448 `HKDF-Expand-Label`/Early-Secret
vectors, a deterministic distinct-secrets key-schedule check, certificate-chain
accept/reject and `CertificateVerify` forge-rejection, a long-term-identity check (the leaf
key survives a new session, the session secrets do not), per-strategy MITM invariants —
including that each strategy is run against the session's own CertificateVerify transcript
— AES-128-GCM round-trip + tamper rejection + per-record nonce uniqueness, a 40-session
end-to-end agreement loop, a check that each step's transcript chip names (and displays)
the run of messages its signature or MAC actually covers, a check that `Finished`
verification fails when the two sides derived from different ECDHE secrets, a gate on each
"Break this handshake" fault asserting both which verdicts it must flip *and* which it must
leave alone (the ECDHE fault must not disturb `CertificateVerify`; the in-flight byte flip
must not disturb chain validation), and a source
scan that rejects `Math.random`. The resumption phase adds 13 published values from RFC 8448
§§3–4 (resumption secret, PSK, binder derivation, early/handshake/main secrets, and the
encrypted early record), plus a generated multi-block AEAD round-trip and every replay,
fallback, and ticket-key-compromise outcome. The same gates
gate the GitHub Pages deploy (`.github/workflows/deploy.yml`). The protocol regressions also check
stale first arrivals under all five policies, zero-lifetime and exact-deadline expiry, invalid
lifetime encodings, missing/mismatched groups, and each failed full-handshake precondition.
The service-binding phase checks the full eight-route/four-policy matrix, every
cryptographic failure independently, name-versus-SNI separation, missing/disjoint/invalid
ALPN, exact protocol identifiers, and handler consistency. Browser tests verify the
rendered matrix, live handshake-fault propagation, keyboard focus, and reachable verdict
states through the existing accessibility/contrast/reflow gate at desktop and 320px.

The mutation ledger in `scripts/mutation-ledger.json` changes binder admission, replay stores,
freshness enforcement, PSK/DHE derivation, fallback, handshake eligibility, group advertisement,
expiry, and regional results. For each entry the runner proves baseline green, a non-empty source
diff, a successful build with a changed JavaScript bundle hash, failure of the single named owning
assertion, and restored source/hash/test success. Compilation, startup, navigation, skipped tests,
and test timeouts cannot count as kills. This gate runs before the Pages artifact is uploaded.

## License

[MIT](LICENSE) © Paul Clark (systemslibrarian)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **TLS version 1.3.** E. Rescorla. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 9846, RFC Editor, 2026. [doi:10.17487/RFC9846](https://doi.org/10.17487/RFC9846). The protocol specification for the handshake walkthrough.
- **Security analysis of the TLS 1.3 handshake.** B. Dowling, M. Fischlin, F. Günther, D. Stebila. A Cryptographic Analysis of the TLS 1.3 Handshake Protocol. Journal of Cryptology 34(4), 2021. [doi:10.1007/s00145-021-09384-1](https://doi.org/10.1007/s00145-021-09384-1). Analyzes the full 1-RTT handshake and the resumption (PSK) handshake, with optional (EC)DHE and 0-RTT, in a multi-stage key-exchange model that tags each of the many session keys with its properties, such as authentication, forward security and replay protection, and proves the intended properties under standard assumptions: the formal account of which of those properties the full-handshake keys of Exhibit 5 and the psk_ke, psk_dhe_ke and 0-RTT keys of Exhibit 7 have.
- **Man-in-the-middle through broken certificate validation.** M. Georgiev, S. Iyengar, S. Jana, R. Anubhai, D. Boneh, V. Shmatikov. The Most Dangerous Code in the World: Validating SSL Certificates in Non-Browser Software. Proceedings of the 2012 ACM Conference on Computer and Communications Security (CCS), pp. 38-49, 2012. [doi:10.1145/2382196.2382204](https://doi.org/10.1145/2382196.2382204). Shows that certificate validation was completely broken in many security-critical applications and libraries, leaving every connection they made open to a man-in-the-middle, and traces the cause to confusing TLS library APIs: what the MITM panel of Exhibit 4 becomes when a client skips the trust-anchor check that stops the attacker's own certificate there.
- **HKDF key derivation.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Defines the extract-and-expand building block used by the key-schedule panel; TLS specifies its protocol-specific labels and transcript contexts.
- **Session tickets and resumption against forward secrecy.** D. Springall, Z. Durumeric, J. A. Halderman. Measuring the Security Harm of TLS Crypto Shortcuts. Proceedings of the 2016 Internet Measurement Conference (IMC), pp. 33-47, 2016. [doi:10.1145/2987443.2987480](https://doi.org/10.1145/2987443.2987480). A nine-week measurement of HTTPS sites in the Alexa Top Million that finds Diffie-Hellman value reuse, session resumption and session tickets widely deployed, so that connections to 38% of the sites could be decrypted by an attacker who compromised the server up to 24 hours later, and finds TLS secrets and session state shared across domains: the leaked ticket key of Exhibit 7, Act C, measured on real servers.
- **Replay attacks on 0-RTT.** M. Fischlin, F. Günther. Replay Attacks on Zero Round-Trip Time: The Case of the TLS 1.3 Handshake Candidates. 2017 IEEE European Symposium on Security and Privacy (EuroS&P), pp. 60-75, 2017. [doi:10.1109/eurosp.2017.18](https://doi.org/10.1109/eurosp.2017.18). Studies what replay attacks, possible because the server contributes nothing to a 0-RTT key, mean for key secrecy in the 0-RTT handshakes of the TLS 1.3 drafts, which accept such replays as inevitable rather than keeping server state, and extends the security models to capture them: the background to the replayed bill payment of Exhibit 7, Act D.
- **Application protocol negotiation.** S. Friedl, A. Popov, A. Langley, E. Stephan. Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension. RFC 7301, RFC Editor, 2014. [doi:10.17487/RFC7301](https://doi.org/10.17487/RFC7301). The ALPN specification behind the service-binding discussion. That exercise uses declared protocol fixtures rather than adding ALPN extension bytes to the handshake.
- **Secure TLS deployment guidance.** Y. Sheffer, P. Saint-Andre, T. Fossati. Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS). RFC 9325, RFC Editor, 2022. [doi:10.17487/RFC9325](https://doi.org/10.17487/RFC9325). Secure deployment guidance for the existing SNI, ALPN and resumption discussion, especially Sections 3.7–3.10. The browser simulation is not a production TLS stack.
- **Hybrid key agreement.** K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila. Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3. RFC 10024, 2026. [doi:10.17487/RFC10024](https://doi.org/10.17487/RFC10024). The published hybrid key-agreement reference cited by the lab.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)
- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)

<!-- END GENERATED RELATED DEMOS -->

## Part of the Crypto-Lab Suite

Browse related teaching labs at
[systemslibrarian.github.io/crypto-lab](https://systemslibrarian.github.io/crypto-lab/).

---

*"Whether you eat or drink, or whatever you do, do all to the glory of God." — 1 Corinthians 10:31*
