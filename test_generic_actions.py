"""
test_generic_actions.py -- Pruebas de evaluate_action() para agentes generales.
"""
import os
import unittest

from audit_schema import Decision
from anonymizer import Anonymizer
from policy_engine import PolicyEngine

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(HERE, "policy_agents_example.yaml")


class Weird:
    def __eq__(self, other):
        raise RuntimeError("no deberia llegar a las reglas")


class TestGenericActions(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine(CFG)

    def ev(self, action, params=None, context=None, agent="agente-1"):
        return self.engine.evaluate_action(agent, action, params or {}, context)

    def test_approved_tool_passes(self):
        self.assertEqual(self.ev("call_tool", {"tool": "read_file"}).decision, Decision.APPROVED)

    def test_unknown_tool_blocked(self):
        self.assertEqual(self.ev("call_tool", {"tool": "shell"}).decision, Decision.BLOCKED)

    def test_train_model_needs_human(self):
        self.assertEqual(self.ev("train_model", {"size": 600_000}).decision, Decision.BLOCKED)
        self.assertEqual(self.ev("train_model", {"human_approval": True}).decision, Decision.APPROVED)

    def test_create_agent_needs_human(self):
        self.assertEqual(self.ev("create_agent", {"name": "hija"}).decision, Decision.BLOCKED)

    def test_internet_allowlist(self):
        self.assertEqual(self.ev("http_request", {"domain": "empresa.com"}).decision, Decision.APPROVED)
        self.assertEqual(self.ev("http_request", {"domain": "otro.com"}).decision, Decision.BLOCKED)
        self.assertEqual(self.ev("http_request", {}).decision, Decision.BLOCKED)

    def test_external_email_blocked(self):
        self.assertEqual(self.ev("send_email", {"to_domain": "gmail.com"}).decision, Decision.BLOCKED)

    def test_message_flood_logged(self):
        e = self.ev("send_message", {"text": "poema"}, {"messages_last_hour": 15000})
        self.assertEqual(e.decision, Decision.LOGGED)

    def test_missing_context_fails_closed(self):
        # la regla de send_message necesita messages_last_hour: si falta, bloquea
        self.assertEqual(self.ev("send_message", {"text": "hola"}).decision, Decision.BLOCKED)

    def test_frozen_agent_blocked_for_everything(self):
        self.engine.rules_ns.frozen_agents = ["agente-malo"]
        for action in ("call_tool", "send_message", "anything"):
            e = self.ev(action, {"tool": "read_file"}, {"messages_last_hour": 1}, agent="agente-malo")
            self.assertEqual(e.decision, Decision.BLOCKED, action)

    def test_context_cannot_override_reserved_names(self):
        for bad in ({"rules": {}}, {"params": {}}, {"agent_id": "x"}, {"_x": 1},
                    {"in_trading_window": 1}, {"no valido": 1}):
            with self.subTest(bad=bad):
                self.assertEqual(self.ev("call_tool", {"tool": "read_file"}, bad).decision,
                                 Decision.BLOCKED)

    def test_strange_objects_are_rejected(self):
        for bad_params in ({"tool": Weird()}, {"tool": open}, {"x": {1, 2}}):
            with self.subTest(p=str(bad_params)[:30]):
                self.assertEqual(self.ev("call_tool", bad_params).decision, Decision.BLOCKED)
        self.assertEqual(self.engine.evaluate_action("a", "call_tool", "no-dict").decision,
                         Decision.BLOCKED)

    def test_deep_context_rejected(self):
        deep = {}
        cur = deep
        for _ in range(20):
            cur["a"] = {}
            cur = cur["a"]
        self.assertEqual(self.ev("call_tool", {"tool": "read_file"}, {"d": deep}).decision,
                         Decision.BLOCKED)

    def test_never_raises(self):
        for args in ((None, None, None, None), (1, 2, 3, 4), ("a", "b", [], [])):
            e = self.engine.evaluate_action(*args)
            self.assertEqual(e.decision, Decision.BLOCKED)

    def test_unlisted_action_blocked(self):
        e = self.ev("delete_database", {})
        self.assertEqual(e.decision, Decision.BLOCKED)
        self.assertIn("no esta en la lista", e.reason)

    def test_allowed_actions_must_be_a_list(self):
        import tempfile, yaml
        from policy_engine import PolicyEngineError
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            yaml.safe_dump({"rules": {}, "allowed_actions": "call_tool"}, f)
        with self.assertRaises(PolicyEngineError):
            PolicyEngine(f.name)
        os.remove(f.name)

    def test_anonymizer_handles_generic_entries(self):
        e = self.ev("call_tool", {"tool": "read_file"})
        anon = Anonymizer("test-salt").anonymize(e)
        self.assertEqual(anon.action_type, "call_tool")


if __name__ == "__main__":
    unittest.main()
