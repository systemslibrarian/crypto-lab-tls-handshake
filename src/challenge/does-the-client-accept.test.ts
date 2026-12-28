import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/connections.json';
import { createClientAcceptsGame, drawConnections, readCase, runConnections, type Connection } from './does-the-client-accept';

/** Connections with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as { why: string; connections: Connection[]; accepts: boolean[] }[];

/** A student's program, written again here from the rules of the game. */
const judge = (connections: readonly Connection[], theSignatureCoversTheMessages = true): boolean[] =>
  connections.map((one) => {
    const changes = [one.server_hello === 'attacker', one.encrypted_extensions === 'changed', one.certificate === 'attacker'];
    const anyChange = changes.includes(true);
    if (one.certificate === 'attacker' && !one.client_trusts_attacker_root) return false;
    // Whose key made the signature has to fit the certificate.
    const signer = one.certificate_verify === 'attacker_key' ? 'attacker' : 'server';
    if (signer !== one.certificate) return false;
    if (one.certificate_verify === 'copied' && anyChange && theSignatureCoversTheMessages) return false;
    // Only the side that did the key exchange can make a new Finished.
    return !anyChange || one.server_hello === 'attacker';
  });

describe('Does the client accept Challenge', () => {
  it('reproduces every connection that was worked out by hand, with real handshakes', async () => {
    expect(byHand).toHaveLength(5);
    for (const { why, connections, accepts } of byHand) {
      expect((await runConnections(connections)).map((one) => one.answer), why).toEqual(accepts);
      expect(connections.map((one) => readCase(one).right), why).toEqual(accepts);
    }
  });

  it('gives the program the connections and nothing about the outcome', async () => {
    const { connections } = byHand[0]!;
    expect(await createClientAcceptsGame(connections).oracles.info!(null)).toEqual({ connections });
  });

  it('is won in fresh games by doing the three checks, and never by letting the signature be copied', async () => {
    for (let trial = 0; trial < 4; trial += 1) {
      const connections = drawConnections();
      const game = createClientAcceptsGame(connections);
      const info = await game.oracles.info!(null) as unknown as { connections: Connection[] };
      expect(await game.finish(game.parseResult(judge(info.connections)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createClientAcceptsGame(connections);
      const lost = await careless.finish(careless.parseResult(judge(info.connections, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the client accepts the session\. The client of C[1-8] stopped at CertificateVerify\. The signature is from the server, but/);
    }
  }, 30_000);

  it('draws all 238 lists of answers, and all four careless rules fail every time', () => {
    const lists = new Set<string>();
    const cases = new Set<string>();
    for (let draw = 0; draw < 5000; draw += 1) {
      const connections = drawConnections();
      const readings = connections.map(readCase);
      const right = readings.map((one) => one.right);
      const accepted = right.filter(Boolean).length;
      expect(accepted >= 2 && accepted <= 6).toBe(true);
      for (const reader of Object.keys(readings[0]!.careless)) expect(readings.map((one) => one.careless[reader]), reader).not.toEqual(right);
      lists.add(right.join());
      for (const { connection, ...one } of connections) cases.add(`${connection.slice(0, 1)}${Object.values(one).join()}`);
    }
    // Each list is missing after 5,000 draws with a chance of about 1 in 1,400 million.
    expect(lists.size).toBe(238);
    expect(cases.size).toBe(46);
  }, 30_000);

  it('says at which check each client stopped', async () => {
    const whys = (await runConnections(byHand.flatMap((one) => one.connections))).map((one) => one.why);
    expect(whys[0]).toBe('The client of C1 accepted, because the certificate, CertificateVerify and Finished were all good. All messages came from the server unchanged, and the attacker does not know the session keys.');
    const all = whys.join('\n');
    expect(all).toContain('stopped at the certificate. It comes from the root of the attacker, and this client does not trust that root.');
    expect(all).toContain('stopped at CertificateVerify. The signature is from the server, but it was made for other messages than the client received.');
    expect(all).toContain('stopped at CertificateVerify. The signature was not made with the key in the certificate.');
    expect(all).toContain('stopped at Finished. The attacker changed a message, but it does not know the session keys and could not make a new Finished message.');
    expect(all).toContain('The attacker did the key exchange, so it holds the session keys.');
  });
});
