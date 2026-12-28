"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "connections.json").read_text(encoding="utf-8"))["cases"]


class TlsHandshakeTests(FrameChecks, unittest.TestCase):
    EXERCISE = "does-the-client-accept"
    SOLUTION = STARTER = "does_the_client_accept.py"
    # This program believes that a real signature of the server is good in every handshake.
    CONTROL = ("signature_good = untouched", "signature_good = not own_certificate")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_connections_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_connections(one["connections"])], one["accepts"])
                self.assertEqual([oracle.read_connection(case)[0] for case in one["connections"]], one["accepts"])
                game = oracle.create_game(self.EXERCISE, one["connections"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["accepts"])

    def test_the_messages_decide_every_possible_connection(self):
        connections = [{"connection": f"C{place}", **case} for place, case in enumerate(oracle.CASES)]
        self.assertEqual(len(connections), 46)
        self.assertEqual([outcome.answer for outcome in oracle.run_connections(connections)],
                         [oracle.read_connection(case)[0] for case in oracle.CASES])

    def test_three_more_careless_programs_never_win(self):
        for change in (("chain_good and signature_good and finished_good", "chain_good"),
                       ("chain_good and signature_good and finished_good", 'untouched and one["certificate_verify"] == "copied"'),
                       ("chain_good and signature_good and finished_good", "chain_good and signature_good")):
            careless = self.program(*change)
            self.assertFalse(any(run_game.play(careless, self.EXERCISE).won for _ in range(8)))

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        lists = Counter()
        for _ in range(4000):
            connections = oracle.draw_scenario()
            self.assertEqual([one["connection"] for one in connections], oracle.CONNECTIONS)
            cases = [{name: one[name] for name in oracle.FIELDS} for one in connections]
            self.assertTrue(all(case in oracle.CASES and cases.count(case) == 1 for case in cases))
            right, *careless = zip(*map(oracle.read_connection, connections))
            self.assertNotIn(right, careless)
            lists[right] += 1
        # 238 lists with at least two True and at least two False, 17 games each on average.
        self.assertGreater(len(lists), 230)
        self.assertLess(max(lists.values()), 45)

    def test_a_signature_verifies_only_for_its_key_and_its_messages(self):
        (private, public), (_, other) = oracle.new_key(), oracle.new_key()
        signature = oracle.sign(private, b"messages")
        self.assertTrue(oracle.verify(public, b"messages", signature))
        self.assertFalse(oracle.verify(other, b"messages", signature))
        self.assertFalse(oracle.verify(public, b"Messages", signature))

    def test_the_key_schedule_starts_with_the_published_values(self):
        # RFC 8448, section 3: the Early Secret without a PSK, and the value derived from it.
        early = oracle.hmac.digest(bytes(32), bytes(32), "sha256")
        self.assertEqual(early.hex(), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        derived = oracle.expand_label(early, b"derived", oracle.hashlib.sha256(b"").digest())
        self.assertEqual(derived.hex(), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")


if __name__ == "__main__":
    unittest.main()
