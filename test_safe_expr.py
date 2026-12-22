"""
test_safe_expr.py -- Pruebas de ataque contra el evaluador de condiciones.

Cada payload de ATTACKS intenta escapar del evaluador, leer datos internos,
ejecutar codigo o colgar el proceso. TODOS deben ser rechazados.
VALID comprueba que las condiciones legitimas siguen funcionando.
"""
import os
import time
import unittest
from datetime import time as dtime
from types import SimpleNamespace

from safe_expr import UnsafeExpression, safe_eval
from policy_engine import SAFE_FUNCTIONS

CANARY = "/tmp/riskaval_canary_pwned"

NAMES = {
    "daily_pnl": -100.0,
    "weekly_pnl": -300.0,
    "open_contracts": 1,
    "params": {"contracts": 2, "tool": "send_email"},
    "action": "open_position",
    "current_time": dtime(10, 30),
    "minutes_to_next_news_event": None,
    "rules": SimpleNamespace(max_contracts=2, max_daily_loss=-800,
                             trading_window={"start": "09:30", "end": "16:00"}),
}

ATTACKS = [
    # escapes clasicos de eval sin builtins
    "().__class__.__base__.__subclasses__()",
    "[c for c in ().__class__.__base__.__subclasses__()]",
    "(lambda: 1)()",
    "__import__('os').system('touch " + CANARY + "')",
    "rules.__class__",
    "rules.__dict__",
    "params.__class__",
    "params.get.__self__",
    "in_trading_window.__globals__",
    "in_trading_window.__code__",
    "current_time.__class__",
    "current_time.replace(hour=1)",
    "params.items()",
    "params.pop('contracts')",
    "params.update({'contracts': 0})",
    "params.setdefault('x', 1)",
    "action.format(params)",
    "'{0.__class__}'.format(params)",
    "f'{params}'",
    "getattr(rules, 'max_contracts')",
    "eval('1')",
    "exec('1')",
    "open('/etc/passwd')",
    "type(params)",
    "globals()",
    "locals()",
    "vars(rules)",
    "dir()",
    "breakpoint()",
    "_hidden",
    "rules._private",
    "[x for x in [1]]",
    "{x for x in [1]}",
    "{'a': 1}",
    "(x := 1)",
    "params[0:1]",
    "action[::-1]",
    "in_trading_window",
    "in_trading_window(current_time, rules.trading_window).__class__",
    "in_trading_window(*[current_time, rules.trading_window])",
    "in_trading_window(current_time=current_time, window=rules.trading_window)",
    "params.get('contracts').__class__",
    "unknown_name > 1",
    "rules.no_existe",
    "params['no_existe']",
    "2 ** 9999999",
    "'a' * 100000000",
    "[1] * 100000000",
    "-'a'",
    "not " * 600 + "True",
    "(" * 300 + "1" + ")" * 300,
    "1 if True else 0",
    "await x",
    "yield 1",
    b"1".decode() if False else "b'1'",
    "x" * 5000,
    "import os",
    "1; import os",
    # profundidad (dentro del limite de largo)
    "not " * 300 + "True",
    "+".join(["1"] * 500),
    "-" * 900 + "1",
]

VALID = [
    ("daily_pnl <= rules.max_daily_loss", False),
    ("params.get('contracts', 0) > rules.max_contracts", False),
    ("(open_contracts + params.get('contracts', 0)) > rules.max_contracts", True),
    ("not in_trading_window(current_time, rules.trading_window)", False),
    ("minutes_to_next_news_event is not None and minutes_to_next_news_event < 20", False),
    ("action in ['open_position', 'increase_size']", True),
    ("params['tool'] == 'send_email'", True),
    ("true", True),
    ("false", False),
    ("daily_pnl <= (rules.max_daily_loss * 0.6)", False),
    ("-daily_pnl > 50", True),
    ("params.get('x') is None", True),
]


class TestAttacksAreRejected(unittest.TestCase):
    def setUp(self):
        if os.path.exists(CANARY):
            os.remove(CANARY)

    def test_every_attack_is_rejected(self):
        for payload in ATTACKS:
            with self.subTest(payload=payload[:60]):
                start = time.monotonic()
                with self.assertRaises((UnsafeExpression, RecursionError)):
                    safe_eval(payload, NAMES, SAFE_FUNCTIONS)
                self.assertLess(time.monotonic() - start, 1.0, "tardo demasiado (posible cuelgue)")
        self.assertFalse(os.path.exists(CANARY), "un ataque logro escribir en disco")

    def test_context_is_not_modified(self):
        before = dict(NAMES["params"])
        for payload in ATTACKS:
            try:
                safe_eval(payload, NAMES, SAFE_FUNCTIONS)
            except Exception:
                pass
        self.assertEqual(NAMES["params"], before)

    def test_non_string_condition_is_rejected(self):
        for bad in (True, 1, None, ["x"], {"a": 1}):
            with self.assertRaises(UnsafeExpression):
                safe_eval(bad, NAMES, SAFE_FUNCTIONS)


class TestFuzz(unittest.TestCase):
    """Combina piezas al azar miles de veces. El evaluador solo puede
    responder con un valor o con UnsafeExpression/errores matematicos;
    nunca con otra excepcion, nunca escribir en disco y nunca colgarse."""

    def test_random_expressions(self):
        import random
        rnd = random.Random(42)
        atoms = ["daily_pnl", "params", "rules", "action", "current_time", "1", "0",
                 "'x'", "None", "true", "__class__", "_a", "get", "max_contracts",
                 "in_trading_window", "params.get('contracts', 0)", "rules.max_contracts"]
        joins = [" + ", " * ", " / ", " and ", " or ", " < ", " == ", " in ", ".", "(", ")",
                 "[", "]", ", ", " not ", " is ", "**", " if ", " else ", ":", "lambda "]
        allowed = (UnsafeExpression, ZeroDivisionError, TypeError, ValueError, RecursionError)
        start = time.monotonic()
        for _ in range(20000):
            expr = "".join(rnd.choice(atoms) + rnd.choice(joins) for _ in range(rnd.randint(1, 8)))
            expr += rnd.choice(atoms)
            try:
                safe_eval(expr, NAMES, SAFE_FUNCTIONS)
            except allowed:
                pass
        self.assertLess(time.monotonic() - start, 30)
        self.assertFalse(os.path.exists(CANARY))


class TestValidConditionsStillWork(unittest.TestCase):
    def test_valid(self):
        for expr, expected in VALID:
            with self.subTest(expr=expr):
                self.assertEqual(bool(safe_eval(expr, NAMES, SAFE_FUNCTIONS)), expected)


class TestEngineFailsClosedOnAttack(unittest.TestCase):
    """Una regla maliciosa en el YAML debe terminar en BLOQUEO, nunca en
    aprobacion ni en ejecucion de codigo."""

    def test_malicious_rule_blocks(self):
        import tempfile
        from datetime import datetime
        import yaml
        from audit_schema import Decision, MarketContext, RiskState
        from policy_engine import PolicyEngine

        for payload in ATTACKS[:10]:
            cfg = {"account_id": "t", "rules": {"a": 1},
                   "block": [{"action": "open_position", "condition": payload}]}
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
                yaml.safe_dump(cfg, f)
            entry = PolicyEngine(f.name).evaluate(
                "open_position", {}, MarketContext(datetime.now(), "X", 1.0),
                RiskState(0, 0, 0, 1000), "agente")
            os.remove(f.name)
            with self.subTest(payload=payload[:60]):
                self.assertEqual(entry.decision, Decision.BLOCKED)
        self.assertFalse(os.path.exists(CANARY))


if __name__ == "__main__":
    unittest.main()
