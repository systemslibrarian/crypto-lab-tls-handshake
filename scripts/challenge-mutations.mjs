/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/does-the-client-accept.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every connection that was worked out by hand, with real handshakes";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "a changed EncryptedExtensions is sent as it was", owner: byHand,
    before: "extensions[3] = extensions[3]! ^ 1;",
    after: "extensions[3] = extensions[3]! ^ 0;" },
  { name: "the client does not check Finished", owner: byHand,
    before: "answer: chainValid && signatureValid && finishedValid,",
    after: "answer: chainValid && signatureValid," },
  { name: "no client trusts the root of the attacker", owner: byHand,
    before: "...(one.client_trusts_attacker_root ? [attacker.rootPublicKey] : [])",
    after: "...(one.client_trusts_attacker_root ? [real.trustedRootPublicKey] : [])" },
];
