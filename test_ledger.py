"""
test_ledger.py -- Ataques contra los topes acumulados.
La prueba central: muchos procesos a la vez nunca superan el tope.
"""
import multiprocessing as mp
import os
import tempfile
import unittest

from aval_crypto import Signer
from ledger import Ledger, LedgerError
from permits import KeyRegistry, issue_permit, verify_permit

T0 = 1_800_000_000


def make(caps, actions=("pay",)):
    s = Signer()
    reg = KeyRegistry()
    reg.trust(s.kid, s.public_key)
    tok = issue_permit(s, "a1", list(actions), caps, now=T0)
    return verify_permit(tok, reg, "a1", now=T0 + 1), tok, s


def _spender(db, permit, n, out):
    led = Ledger(db)
    ok = 0
    for _ in range(n):
        try:
            led.reserve(permit, {"spend_usd": 1})
            ok += 1
        except LedgerError:
            pass
    out.put(ok)


class TestCaps(unittest.TestCase):
    def setUp(self):
        self.db = os.path.join(tempfile.mkdtemp(), "ledger.db")
        self.led = Ledger(self.db)

    def test_spend_until_cap(self):
        p, _, _ = make({"spend_usd": 10})
        for _ in range(10):
            self.led.reserve(p, {"spend_usd": 1})
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"spend_usd": 0.01})
        self.assertEqual(self.led.usage(p.permit_id)["spend_usd"], 10)

    def test_all_or_nothing(self):
        p, _, _ = make({"spend_usd": 10, "data_bytes": 100})
        self.led.reserve(p, {"spend_usd": 9, "data_bytes": 10})
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"spend_usd": 1, "data_bytes": 1000})
        self.assertEqual(self.led.usage(p.permit_id), {"spend_usd": 9, "data_bytes": 10})

    def test_action_count(self):
        p, _, _ = make({"actions": 3})
        for _ in range(3):
            self.led.reserve(p)
        with self.assertRaises(LedgerError):
            self.led.reserve(p)

    def test_uncapped_metric_forbidden(self):
        p, _, _ = make({"actions": 3})
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"spend_usd": 0.0})

    def test_cannot_request_actions_manually(self):
        p, _, _ = make({"actions": 3})
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"actions": -5})

    def test_bad_amounts(self):
        p, _, _ = make({"spend_usd": 10})
        for bad in (-1, float("nan"), float("inf"), "abc", True, None, [1], "1e400", "-0.5"):
            with self.subTest(bad=bad):
                with self.assertRaises(LedgerError):
                    self.led.reserve(p, {"spend_usd": bad})
        self.assertEqual(self.led.usage(p.permit_id), {})

    def test_rounding_never_underestimates(self):
        p, _, _ = make({"spend_usd": 1})
        # 0.1 + 0.2 en float = 0.30000000000000004; con micro-unidades no se cuela nada
        for _ in range(3):
            self.led.reserve(p, {"spend_usd": 0.333333})
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"spend_usd": 0.0000011})

    def test_tiny_amounts_add_up(self):
        p, _, _ = make({"spend_usd": 0.000005})
        for _ in range(5):
            self.led.reserve(p, {"spend_usd": 0.0000001})  # cada una se redondea a 1 micro hacia arriba
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"spend_usd": 0.0000001})

    def test_request_id_replay(self):
        p, _, _ = make({"spend_usd": 10})
        self.led.reserve(p, {"spend_usd": 1}, request_id="orden-1")
        with self.assertRaises(LedgerError):
            self.led.reserve(p, {"spend_usd": 1}, request_id="orden-1")
        self.assertEqual(self.led.usage(p.permit_id)["spend_usd"], 1)

    def test_release_refunds_once_and_not_more(self):
        p, _, _ = make({"spend_usd": 10, "actions": 5})
        r = self.led.reserve(p, {"spend_usd": 4})
        with self.assertRaises(LedgerError):
            self.led.release(r.reservation_id, {"spend_usd": 5})  # gasto mayor que lo reservado
        self.assertEqual(self.led.release(r.reservation_id, {"spend_usd": 1}), {"spend_usd": 3})
        with self.assertRaises(LedgerError):
            self.led.release(r.reservation_id)
        self.assertEqual(self.led.usage(p.permit_id), {"spend_usd": 1, "actions": 1})

    def test_release_unknown_or_foreign_metric(self):
        p, _, _ = make({"spend_usd": 10})
        with self.assertRaises(LedgerError):
            self.led.release("no-existe")
        r = self.led.reserve(p, {"spend_usd": 1})
        with self.assertRaises(LedgerError):
            self.led.release(r.reservation_id, {"data_bytes": 1})

    def test_amounts_must_be_dict(self):
        p, _, _ = make({"spend_usd": 10})
        for bad in ([("spend_usd", 1)], "x", 5):
            with self.assertRaises(LedgerError):
                self.led.reserve(p, bad)

    def test_survives_restart(self):
        p, _, _ = make({"spend_usd": 5})
        for _ in range(5):
            self.led.reserve(p, {"spend_usd": 1})
        again = Ledger(self.db)
        with self.assertRaises(LedgerError):
            again.reserve(p, {"spend_usd": 1})


class TestConcurrency(unittest.TestCase):
    def test_eight_processes_never_exceed_cap(self):
        db = os.path.join(tempfile.mkdtemp(), "ledger.db")
        Ledger(db)
        p, _, _ = make({"spend_usd": 50})
        q = mp.Queue()
        procs = [mp.Process(target=_spender, args=(db, p, 40, q)) for _ in range(8)]
        for pr in procs:
            pr.start()
        for pr in procs:
            pr.join()
            self.assertEqual(pr.exitcode, 0)
        total = sum(q.get() for _ in procs)
        self.assertEqual(total, 50)  # 320 intentos, exactamente 50 aprobados
        self.assertEqual(Ledger(db).usage(p.permit_id)["spend_usd"], 50)


class TestLedgerIdentity(unittest.TestCase):
    def test_id_is_stable_and_unique(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        a = Ledger(os.path.join(d, "a.db"))
        self.assertEqual(Ledger(os.path.join(d, "a.db")).ledger_id, a.ledger_id)  # reinicio: mismo libro
        self.assertNotEqual(Ledger(os.path.join(d, "b.db")).ledger_id, a.ledger_id)  # otro libro: otro id
        os.remove(os.path.join(d, "a.db"))
        self.assertNotEqual(Ledger(os.path.join(d, "a.db")).ledger_id, a.ledger_id)  # disco borrado: otro id


if __name__ == "__main__":
    unittest.main()
