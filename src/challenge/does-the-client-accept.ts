/**
 * Challenge game: which clients accept the session?
 *
 * Eight clients each open a TLS 1.3 session, and an attacker sits between each client and the
 * server. The attacker passes some messages on and replaces others. The student predicts which
 * clients accept. Then the lab runs a real handshake for each client, puts the attacker's messages
 * in, and does the three checks of the client: the certificate, CertificateVerify and Finished.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { issueChain, signCertificateVerify, verifyCertificateVerify, verifyChain, type CertChain } from '../certs';
import { runFullHandshake, serializeCertificate, serializeCertificateVerify, serializeServerHello } from '../handshake';
import { deriveKeySchedule, finishedMac, verifyFinished } from '../keyschedule';
import { concatBytes, randomBytes, sha256, x25519Keygen, x25519SharedSecret } from '../primitives';
import { createScenarioGame, drawAnswers, pick, yesOrNo, type Outcome } from './scenario-game';

const NAMES = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8'] as const;
/** At least this many clients accept, and at least this many do not. */
const LEAST = 2;
/** The default name of the page. The lab keeps one long-term server key for the last name in use. */
const SERVER = 'example.com';

export type Case = {
  server_hello: 'server' | 'attacker';
  encrypted_extensions: 'unchanged' | 'changed';
  certificate: 'server' | 'attacker';
  certificate_verify: 'copied' | 'attacker_key' | 'stolen_server_key';
  client_trusts_attacker_root: boolean;
};
export type Connection = { connection: string } & Case;

export const rules = yesOrNo({
  exercise: 'does-the-client-accept',
  noun: 'connection',
  shape: 'True if the client accepts the session, False if not.',
  yes: 'that the client accepts the session',
  no: 'that the client rejects the session',
});

export type Reading = { right: boolean; careless: Record<string, boolean> };

/** Work one connection out on paper: the right answer, and those of four careless readers. */
export function readCase(one: Case): Reading {
  const ownHello = one.server_hello === 'attacker';
  const ownCertificate = one.certificate === 'attacker';
  const untouched = !ownHello && !ownCertificate && one.encrypted_extensions === 'unchanged';
  const chain = !ownCertificate || one.client_trusts_attacker_root;
  const rightKey = one.certificate_verify === 'attacker_key' ? ownCertificate : !ownCertificate;
  const signature = rightKey && (untouched || one.certificate_verify !== 'copied');
  const finished = untouched || ownHello;
  return {
    right: chain && signature && finished,
    careless: {
      theSignatureCanBeCopied: chain && rightKey && finished,
      onlyTheCertificateCounts: chain,
      everyChangeIsNoticed: untouched && one.certificate_verify === 'copied',
      finishedIsForgotten: chain && signature,
    },
  };
}

/* ---------- Drawing a scenario ---------- */

/** Every combination except one: an attacker who changes nothing has no reason to sign again. */
const CASES: readonly Case[] = (['server', 'attacker'] as const).flatMap((server_hello) =>
  (['unchanged', 'changed'] as const).flatMap((encrypted_extensions) =>
    (['server', 'attacker'] as const).flatMap((certificate) =>
      (['copied', 'attacker_key', 'stolen_server_key'] as const).flatMap((certificate_verify) =>
        [false, true].map((client_trusts_attacker_root) => ({ server_hello, encrypted_extensions, certificate, certificate_verify, client_trusts_attacker_root })))))
).filter((one) => !(one.server_hello === 'server' && one.certificate === 'server' && one.encrypted_extensions === 'unchanged' && one.certificate_verify === 'stolen_server_key'));

/** Cases with the same answers, the right one and the careless ones, belong to one kind. */
const KINDS = new Map<string, { right: boolean; cases: Case[] }>();
for (const one of CASES) {
  const { right, careless } = readCase(one);
  const key = [right, ...Object.values(careless)].join();
  const kind = KINDS.get(key) ?? { right, cases: [] };
  kind.cases.push(one);
  KINDS.set(key, kind);
}

/** Draw the answers first, then eight different connections that have them and catch every careless reader. */
export function drawConnections(): Connection[] {
  const answers = drawAnswers(NAMES.length, LEAST);
  for (;;) {
    // Choose the kind first, so that the rare kinds are not rare in the game.
    const picked = answers.map((answer) => pick(pick([...KINDS.values()].filter((kind) => kind.right === answer)).cases));
    if (new Set(picked).size < picked.length) continue;
    const readings = picked.map(readCase);
    const caught = Object.keys(readings[0]!.careless).every((reader) => readings.some((one) => one.careless[reader] !== one.right));
    if (caught) return picked.map((one, place) => ({ connection: NAMES[place]!, ...one }));
  }
}

/* ---------- Running one connection ---------- */

const hash = (...messages: Uint8Array[]) => sha256(concatBytes(...messages));

/** The key under the server's Finished, from the X25519 secret and Hash(ClientHello..ServerHello). */
async function finishedKey(shared: Uint8Array, helloHash: Uint8Array): Promise<Uint8Array> {
  return (await deriveKeySchedule(shared, helloHash, helloHash)).serverHandshakeTrafficSecret;
}

export async function runConnection(one: Connection, attacker: CertChain): Promise<Outcome<boolean>> {
  const { sessionMaterials: real } = await runFullHandshake(SERVER);
  const realVerify = serializeCertificateVerify(real.certVerifySignature);

  // What the client receives: the server's messages, and the attacker's in the place of some.
  const ownKeys = one.server_hello === 'attacker' ? x25519Keygen() : null;
  const serverHello = ownKeys ? serializeServerHello(randomBytes(32), ownKeys.publicKey) : real.serverHello;
  const extensions = Uint8Array.from(real.encryptedExtensions);
  if (one.encrypted_extensions === 'changed') extensions[3] = extensions[3]! ^ 1;
  const chain = one.certificate === 'attacker' ? attacker : real.chain;
  const certificate = one.certificate === 'attacker' ? serializeCertificate(attacker) : real.certificate;
  const signed = await hash(real.clientHello, serverHello, extensions, certificate);
  const signature = one.certificate_verify === 'copied'
    ? real.certVerifySignature
    : signCertificateVerify(signed, (one.certificate_verify === 'attacker_key' ? attacker : real.chain).leafSecretKey);
  const helloHash = await hash(real.clientHello, serverHello);
  const transcript = await hash(real.clientHello, serverHello, extensions, certificate, serializeCertificateVerify(signature));
  const clientSecret = x25519SharedSecret(real.clientKeys.secretKey, ownKeys ? ownKeys.publicKey : real.serverPublicKey);
  const finished = ownKeys
    // The attacker did the key exchange itself, so it can make a Finished for what it sent.
    ? await finishedMac(await finishedKey(x25519SharedSecret(ownKeys.secretKey, real.clientKeys.publicKey), helloHash), transcript)
    // Otherwise it can only pass on the Finished that the server made for its own messages.
    : await finishedMac(
      await finishedKey(clientSecret, helloHash),
      await hash(real.clientHello, real.serverHello, real.encryptedExtensions, real.certificate, realVerify),
    );

  // The three checks of the client. It sees only the messages and its own list of trusted roots.
  const roots = [real.trustedRootPublicKey, ...(one.client_trusts_attacker_root ? [attacker.rootPublicKey] : [])];
  const chainValid = roots.some((root) => verifyChain(chain, root).valid);
  const signatureValid = verifyCertificateVerify(signed, signature, chain.leaf.publicKey);
  const finishedValid = await verifyFinished(await finishedKey(clientSecret, helloHash), transcript, finished);

  const stopped = `The client of ${one.connection} stopped at`;
  let why: string;
  if (!chainValid) why = `${stopped} the certificate. It comes from the root of the attacker, and this client does not trust that root.`;
  else if (!signatureValid) {
    const genuine = await hash(real.clientHello, real.serverHello, real.encryptedExtensions, real.certificate);
    why = `${stopped} CertificateVerify. ${verifyCertificateVerify(genuine, signature, chain.leaf.publicKey)
      ? 'The signature is from the server, but it was made for other messages than the client received.'
      : 'The signature was not made with the key in the certificate.'}`;
  } else if (!finishedValid) why = `${stopped} Finished. The attacker changed a message, but it does not know the session keys and could not make a new Finished message.`;
  else {
    why = `The client of ${one.connection} accepted, because the certificate, CertificateVerify and Finished were all good. ${ownKeys
      ? 'The attacker did the key exchange, so it holds the session keys.'
      : 'All messages came from the server unchanged, and the attacker does not know the session keys.'}`;
  }
  return {
    answer: chainValid && signatureValid && finishedValid,
    why,
    evidence: { chain_valid: chainValid, certificate_verify_valid: signatureValid, finished_valid: finishedValid, attacker_has_session_secret: ownKeys !== null },
  };
}

/** One server identity and one attacker for the whole game. The page gets a turn between two clients. */
export async function runConnections(connections: readonly Connection[]): Promise<Outcome<boolean>[]> {
  const attacker = issueChain(SERVER);
  const outcomes: Outcome<boolean>[] = [];
  for (const one of connections) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    outcomes.push(await runConnection(one, attacker));
  }
  return outcomes;
}

/** One fresh game for the browser Challenge. */
export function createClientAcceptsGame(connections: readonly Connection[] = drawConnections()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { connections: connections.map((one) => ({ ...one })) },
    names: connections.map((one) => `connection ${one.connection}`),
    run: () => runConnections(connections),
  });
}
