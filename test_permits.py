"""
test_permits.py -- Ataques contra los permisos firmados.
Todo permiso alterado, robado, vencido o mal formado debe ser rechazado.
"""
import json
import unittest

from aval_crypto import DOMAIN_AUDIT, Signer, b64e, canonical_json
from permits import KeyRegistry, PermitError, check_scope, issue_permit, verify_permit

T0 = 1_800_000_000


def setup():
    signer = Signer()
    reg = KeyRegistry()
    reg.trust(signer.kid, signer.public_key)
    tok = issue_permit(signer, "agente-1", ["call_tool", "http_request"],
                       {"spend_usd": 50, "actions": 100},
                       {"domains": ["empresa.com"], "tools": ["read_file"]},
                       valid_for_s=3600, now=T0)
    return signer, reg, tok


def tamper(tok, **changes):
    doc = json.loads(tok)
    doc["payload"].update(changes)
    return json.dumps(doc)


class TestValid(unittest.TestCase):
    def test_valid_permit(self):
        _, reg, tok = setup()
        p = verify_permit(tok, reg, "agente-1", "call_tool", now=T0 + 10)
        self.assertEqual(p.caps["spend_usd"], 50)
        check_scope(p, "domains", "empresa.com")

    def test_whitespace_and_key_order_do_not_matter(self):
        _, reg, tok = setup()
        doc = json.loads(tok)
        reordered = json.dumps({"sig": doc["sig"], "payload": dict(reversed(list(doc["payload"].items())))}, indent=2)
        verify_permit(reordered, reg, "agente-1", now=T0 + 10)


class TestForgery(unittest.TestCase):
    def setUp(self):
        self.signer, self.reg, self.tok = setup()

    def rejects(self, token, agent="agente-1", action=None, now=T0 + 10, reg=None):
        with self.assertRaises(PermitError):
            verify_permit(token, reg or self.reg, agent, action, now=now)

    def test_every_field_change_breaks_signature(self):
        changes = {
            "agent_id": "agente-2", "issued_at": T0 - 1, "not_before": T0 - 1,
            "expires_at": T0 + 7200, "actions": ["call_tool", "delete_db", "http_request"],
            "scope": {"domains": ["*"]}, "caps": {"spend_usd": 5000, "actions": 100},
            "permit_id": "otro",
        }
        for k, v in changes.items():
            with self.subTest(field=k):
                self.rejects(tamper(self.tok, **{k: v}), agent=v if k == "agent_id" else "agente-1")

    def test_number_type_tricks(self):
        # 50 -> 50.0 cambia los bytes canonicos: firma rota
        self.rejects(tamper(self.tok, caps={"spend_usd": 50.0, "actions": 100}))
        self.rejects(tamper(self.tok, caps={"spend_usd": 5e1, "actions": 100}))

    def test_signed_by_unknown_key(self):
        evil = Signer()
        tok = issue_permit(evil, "agente-1", ["call_tool"], {"actions": 1}, now=T0)
        self.rejects(tok)

    def test_attacker_claims_trusted_issuer(self):
        evil = Signer()
        doc = json.loads(self.tok)
        doc["payload"]["caps"] = {"spend_usd": 10**9}
        doc["sig"] = evil.sign(b"riskaval/permit/v1\x00", canonical_json(doc["payload"]))
        self.rejects(json.dumps(doc))

    def test_signature_from_other_domain_is_useless(self):
        doc = json.loads(self.tok)
        doc["sig"] = self.signer.sign(DOMAIN_AUDIT, canonical_json(doc["payload"]))
        self.rejects(json.dumps(doc))

    def test_bad_signatures(self):
        doc = json.loads(self.tok)
        s = doc["sig"]
        flipped = s[:40] + ("B" if s[40] != "B" else "C") + s[41:]
        for bad in ("", "AAAA", flipped, s + "=", s + "AA",
                    "x" * 5000, 123, None, b64e(b"\x00" * 64)):
            with self.subTest(sig=str(bad)[:20]):
                d = dict(doc, sig=bad)
                self.rejects(json.dumps(d))

    def test_structure_tricks(self):
        doc = json.loads(self.tok)
        self.rejects(json.dumps({"payload": doc["payload"]}))
        self.rejects(json.dumps({**doc, "extra": 1}))
        self.rejects(json.dumps([doc]))
        self.rejects("null")
        self.rejects("no json")
        self.rejects(json.dumps(doc)[:-5])
        self.rejects(" " * 70000)
        # clave duplicada: un lector toma la primera, otro la ultima
        raw = json.dumps(doc)
        self.rejects(raw.replace('"agent_id"', '"agent_id": "agente-1", "agent_id"', 1))
        self.rejects(raw.replace('"actions": 100', '"actions": NaN'))

    def test_extra_or_missing_fields(self):
        doc = json.loads(self.tok)
        p = dict(doc["payload"], admin=True)
        self.rejects(json.dumps({"payload": p, "sig": doc["sig"]}))
        p = dict(doc["payload"])
        del p["caps"]
        self.rejects(json.dumps({"payload": p, "sig": doc["sig"]}))


class TestStateAndTime(unittest.TestCase):
    def setUp(self):
        self.signer, self.reg, self.tok = setup()

    def test_expired(self):
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-1", now=T0 + 3600)

    def test_not_yet_valid(self):
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-1", now=T0 - 3600)

    def test_clock_skew_tolerated(self):
        verify_permit(self.tok, self.reg, "agente-1", now=T0 - 10)

    def test_stolen_by_other_agent(self):
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-2", now=T0 + 10)

    def test_action_not_in_permit(self):
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-1", "train_model", now=T0 + 10)

    def test_revoke_permit(self):
        pid = json.loads(self.tok)["payload"]["permit_id"]
        self.reg.revoke_permit(pid)
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-1", now=T0 + 10)

    def test_revoke_key_kills_all_its_permits(self):
        self.reg.revoke_key(self.signer.kid)
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-1", now=T0 + 10)

    def test_freeze_agent(self):
        self.reg.freeze_agent("agente-1")
        with self.assertRaises(PermitError):
            verify_permit(self.tok, self.reg, "agente-1", now=T0 + 10)
        self.reg.unfreeze_agent("agente-1")
        verify_permit(self.tok, self.reg, "agente-1", now=T0 + 10)

    def test_too_long_validity_rejected(self):
        tok = issue_permit(self.signer, "agente-1", ["x"], {"actions": 1}, valid_for_s=30 * 86400, now=T0)
        with self.assertRaises(PermitError):
            verify_permit(tok, self.reg, "agente-1", now=T0 + 10)

    def test_scope_is_closed(self):
        p = verify_permit(self.tok, self.reg, "agente-1", now=T0 + 10)
        with self.assertRaises(PermitError):
            check_scope(p, "domains", "otro.com")
        with self.assertRaises(PermitError):
            check_scope(p, "emails", "a@b.com")


class TestMutationFuzz(unittest.TestCase):
    """Cambia, borra o inserta bytes al azar en un permiso valido.
    Solo se acepta si el contenido firmado no cambio de verdad."""

    def test_random_mutations(self):
        import random
        _, reg, tok = setup()
        original = json.loads(tok)["payload"]
        rnd = random.Random(7)
        accepted_changed = 0
        for _ in range(5000):
            b = bytearray(tok.encode())
            for _ in range(rnd.randint(1, 3)):
                op, i = rnd.random(), rnd.randrange(len(b))
                if op < 0.4:
                    b[i] = rnd.randrange(256)
                elif op < 0.7:
                    del b[i]
                else:
                    b.insert(i, rnd.randrange(32, 127))
            try:
                p = verify_permit(bytes(b).decode("utf-8", "replace"), reg, "agente-1", now=T0 + 10)
            except PermitError:
                continue
            payload = json.loads(p.raw)["payload"]
            if payload != original:
                accepted_changed += 1
        self.assertEqual(accepted_changed, 0)


class TestIssuerRefusesGarbage(unittest.TestCase):
    def test_bad_inputs(self):
        s = Signer()
        bad = [
            dict(actions=[], caps={"actions": 1}),
            dict(actions=["*"], caps={"actions": 1}),
            dict(actions=["ok"], caps={}),
            dict(actions=["ok"], caps={"actions": -1}),
            dict(actions=["ok"], caps={"actions": float("inf")}),
            dict(actions=["ok"], caps={"unknown": 1}),
            dict(actions=["ok"], caps={"actions": True}),
            dict(actions=["a b"], caps={"actions": 1}),
        ]
        for kw in bad:
            with self.subTest(kw=str(kw)):
                with self.assertRaises(Exception):
                    issue_permit(s, "agente-1", now=T0, **kw)


class TestSignatureFirst(unittest.TestCase):
    """La firma se comprueba antes de interpretar el contenido del permiso."""

    def test_forged_absurd_permit_fails_at_signature(self):
        _, reg, tok = setup()
        forged = tamper(tok, expires_at=T0 + 10 ** 9)
        with self.assertRaises(PermitError) as cm:
            verify_permit(forged, reg, "agente-1", now=T0 + 10)
        self.assertIn("Firma", str(cm.exception))

    def test_genuinely_signed_but_too_long_is_still_refused(self):
        from aval_crypto import DOMAIN_PERMIT
        signer, reg, tok = setup()
        doc = json.loads(tok)
        doc["payload"]["expires_at"] = T0 + 10 ** 9
        doc["sig"] = signer.sign(DOMAIN_PERMIT, canonical_json(doc["payload"]))
        with self.assertRaises(PermitError) as cm:
            verify_permit(json.dumps(doc), reg, "agente-1", now=T0 + 10)
        self.assertNotIn("Firma", str(cm.exception))

    def test_missing_or_weird_issuer(self):
        _, reg, tok = setup()
        for bad in (None, 5, "", ["x"]):
            with self.assertRaises(PermitError):
                verify_permit(tamper(tok, issuer=bad), reg, "agente-1", now=T0 + 10)


if __name__ == "__main__":
    unittest.main()
