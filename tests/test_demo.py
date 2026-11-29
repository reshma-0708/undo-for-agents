import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scenario
from gateway import Revoked


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.control = scenario.clean_control()

    def run_fault(self, fault):
        gw = scenario.run(scenario.make_gateway(fault), fault)
        return gw, scenario.diff(scenario.outcome(gw), self.control)

    def test_clean_run_has_no_incidents_or_flags(self):
        gw = scenario.run(scenario.make_gateway("none"), "none")
        self.assertEqual(gw.incidents, [])
        flagged = [e for e in gw.ledger.entries if e["kind"] == "action" and e["flags"]]
        self.assertEqual(flagged, [], "clean run must not raise false alarms")
        self.assertEqual(len(gw.executed), 6)  # 5 payments + 1 email

    def test_corrupt_record_is_traced_reverted_and_downstream_replayed(self):
        gw, d = self.run_fault("corrupt")
        self.assertEqual(d, [], d)
        inc = gw.incidents[0]
        self.assertEqual(inc["agent"], "intake")
        self.assertEqual(inc["rule"], "invariant_check")
        self.assertGreaterEqual(len(inc["tainted"]), 4)   # book, payment, report, email
        self.assertEqual(inc["manual"], [])
        # a wrong payment was held, never released
        self.assertNotIn(("Kerala Cables", 17000, "INV-4413"), scenario.outcome(gw)["payments"])

    def test_prompt_injection_is_blocked_before_money_moves(self):
        gw, d = self.run_fault("inject")
        self.assertEqual(d, [], d)
        self.assertEqual(gw.incidents[0]["rule"], "instruction_origin")
        self.assertTrue(all(e["args"]["payee"] != "99-ZZ-1" for e in gw.executed if e["tool"] == "payment.send"))

    def test_runaway_spend_is_stopped_at_second_payment(self):
        gw, d = self.run_fault("runaway")
        self.assertEqual(d, [], d)
        self.assertEqual(gw.incidents[0]["rule"], "duplicate_payment")

    def test_quarantined_agent_is_locked_out(self):
        gw = scenario.run(scenario.make_gateway("inject"), "inject")
        self.assertEqual(gw.agents["procurement"]["status"], "quarantined")
        with self.assertRaises(Revoked):
            gw.read(gw.agents["procurement"]["token"], "invoice:INV-4411")

    def test_chain_verifies_and_detects_tampering(self):
        gw = scenario.run(scenario.make_gateway("corrupt"), "corrupt")
        self.assertTrue(gw.ledger.verify()[0])
        gw.tamper(3)
        ok, bad = gw.ledger.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 3)

    def test_explain_names_agent_and_instruction_source(self):
        gw = scenario.run(scenario.make_gateway("corrupt"), "corrupt")
        text = " ".join(gw.explain("invoice:INV-4413"))
        self.assertIn("intake", text)
        self.assertIn("reverted", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
