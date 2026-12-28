import starter from '../python/starters/does_the_client_accept.py?raw';
import solution from '../python/solutions/does_the_client_accept.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createClientAcceptsGame } from './challenge/does-the-client-accept';

export function mountTlsHandshakeChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'tls-handshake',
    level: 'Intermediate',
    goal: 'Predict which clients accept a TLS session when an attacker replaces some of the messages.',
    intro:
      'In the Authentication exhibit the attacker had three moves. Now it can choose for every single message whether to pass it on or to send its own. In some sessions it also has a stolen key, or it has found a client that trusts the wrong root. You write the rule that says when the client accepts, and then the lab runs all eight handshakes with real keys and real signatures.',
    rules:
      'Every game has 8 new connections. At least 2 clients accept and at least 2 do not. There are 238 possible lists of answers and all are equally likely, so guessing wins about 1 game in 238. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'does-the-client-accept',
      label: 'Go through the three checks of the client',
      description:
        'Eight clients each open a session with the same server. An attacker sits between each client and the server and replaces some messages. The client checks the certificate, then CertificateVerify, then Finished. Your program must say for each connection whether the client accepts the session.',
      inputHint:
        'Return a list of 8 answers, in the order of the connections: True if the client accepts the session, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "connections", a list of eight dictionaries. "connection" is the name. "server_hello" and "certificate" say whose message the client receives, "server" or "attacker". "encrypted_extensions" is "unchanged" or "changed". "certificate_verify" is "copied", "attacker_key" or "stolen_server_key". "client_trusts_attacker_root" is True or False.',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all eight predictions were right. It is a result about the three checks in this teaching model. The model does not check host names, dates or revocation, and it says nothing about how likely it is that a key is stolen. It also leaves out the encryption of the handshake: in real TLS 1.3 every message after ServerHello is encrypted, so an attacker who did not do the key exchange could not read or change these messages unnoticed.',
      card: {
        construction:
          'Every session is the handshake from the exhibits above. The ServerHello carries the key share, so whoever made it did the key exchange with the client. The certificate of the attacker has the right server name, but it belongs to the attacker’s own key and ends at the attacker’s own root. Every client trusts the real root. A few clients also trust the root of the attacker, because somebody installed it there.',
        game: '"copied" means that the attacker passes on the signature that the server made in this session. "attacker_key" and "stolen_server_key" mean that the attacker makes a new signature for the messages that this client received, with its own key or with the stolen key of the server’s certificate. The attacker makes a new Finished message when it knows the session keys. Otherwise it passes on the one from the server.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that the attacker sends its own ServerHello, and then passes on the real certificate and the real signature of the server. Before you run anything, decide which check of the client notices it, if any does.',
        notes: [
          'The question is whether the client accepts. Who holds the session keys afterwards is a different question.',
          'A stolen certificate key does not reveal the session keys of a handshake that the attacker only watches.',
        ],
        links: [
          { href: 'https://doi.org/10.17487/RFC9846', label: 'RFC 9846: TLS 1.3, with CertificateVerify and Finished' },
          { href: 'https://doi.org/10.1145/2382196.2382204', label: 'Georgiev and others: clients that do not check certificates properly' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Ask three questions for each connection.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program asks what the client asks. Does the certificate end at a root that this client trusts? Was CertificateVerify made with the key in this certificate, and for exactly the messages that the client received? Does Finished fit the session keys and all the messages before it? A copied signature is good only when nothing was changed, because the server signed the hash of its own messages. A new signature is good when it was made with the key that belongs to the certificate. An attacker who left the key exchange to the server cannot make a new Finished message, so it cannot change anything. The attacker wins only with its own key exchange together with a stolen server key, or with a client that trusts its root.',
      createGame: () => createClientAcceptsGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, False, True, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to each connection which of the three checks is good.',
        'Write down your eight answers before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that a copied signature is always good when the certificate is the real one. Find a connection that it gets wrong and say what the server had signed.',
        'Find a session that a client accepted although the attacker holds the keys. Say what the owner of the server or of the client must do now.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
