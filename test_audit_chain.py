"""
test_audit_chain.py -- Ataques contra el registro encadenado.
"""
import json
import multiprocessing as mp
import os
import tempfile
import unittest

from aval_crypto import Signer, canonical_json
from audit_chain import AuditChain, ChainError, verify_chain


def _writer(path, pem, n):
    s = Signer.from_pem(pem)
    c = AuditChain(path, s)
    for i in range(n):
        c.append({"proc": os.getpid(), "i": i})


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "audit.jsonl")
        self.signer = Signer()
        self.keys = {self.signer.kid: self.signer.public_key}
        self.chain = AuditChain(self.path, self.signer)
        for i in range(10):
            self.chain.append({"agent": "a1", "action": "call_tool", "n": i})

    def lines(self):
        with open(self.path, "rb") as f:
            return f.read().split(b"\n")[:-1]

    def write(self, lines):
        with open(self.path, "wb") as f:
            f.write(b"\n".join(lines) + (b"\n" if lines else b""))

    def broken(self, msg_part=None, checkpoint=None):
        with self.assertRaises(ChainError) as cm:
            verify_chain(self.path, self.keys, checkpoint)
        if msg_part:
            self.assertIn(msg_part, str(cm.exception))


class TestIntact(Base):
    def test_valid(self):
        head = verify_chain(self.path, self.keys)
        self.assertEqual(head.seq, 9)

    def test_reopen_and_continue(self):
        AuditChain(self.path, self.signer).append({"x": 1})
        self.assertEqual(verify_chain(self.path, self.keys).seq, 10)


class TestTampering(Base):
    def test_modify_data(self):
        ls = self.lines()
        e = json.loads(ls[4])
        e["data"]["action"] = "nada"
        ls[4] = canonical_json(e)
        self.write(ls)
        self.broken("alterado")

    def test_modify_and_rehash_without_key(self):
        from audit_chain import _entry_hash
        ls = self.lines()
        e = json.loads(ls[4])
        e["data"]["action"] = "nada"
        e["hash"] = _entry_hash(e["seq"], e["ts"], e["prev"], e["data"])
        ls[4] = canonical_json(e)
        self.write(ls)
        self.broken("firma")

    def test_attacker_resigns_with_own_key(self):
        from audit_chain import _entry_hash
        evil = Signer()
        ls = self.lines()
        e = json.loads(ls[4])
        e["data"]["action"] = "nada"
        e["hash"] = _entry_hash(e["seq"], e["ts"], e["prev"], e["data"])
        e["kid"], e["sig"] = evil.kid, evil.sign(b"riskaval/audit-entry/v1\x00", e["hash"].encode())
        ls[4] = canonical_json(e)
        self.write(ls)
        self.broken("clave desconocida")

    def test_delete_middle(self):
        ls = self.lines()
        del ls[3]
        self.write(ls)
        self.broken("seq")

    def test_reorder(self):
        ls = self.lines()
        ls[2], ls[3] = ls[3], ls[2]
        self.write(ls)
        self.broken()

    def test_duplicate_line(self):
        ls = self.lines()
        ls.insert(5, ls[5])
        self.write(ls)
        self.broken()

    def test_insert_from_other_chain(self):
        other_path = os.path.join(self.dir, "other.jsonl")
        other = AuditChain(other_path, self.signer)
        for i in range(10):
            other.append({"fake": i})
        with open(other_path, "rb") as f:
            foreign = f.read().split(b"\n")[5]
        ls = self.lines()
        ls[5] = foreign
        self.write(ls)
        self.broken()

    def test_non_canonical_rewrite(self):
        ls = self.lines()
        ls[2] = json.dumps(json.loads(ls[2]), indent=1).replace("\n", " ").encode()
        self.write(ls)
        self.broken("canonico")

    def test_partial_last_line(self):
        with open(self.path, "ab") as f:
            f.write(b'{"seq": 10')
        self.broken("incompleta")
        with self.assertRaises(ChainError):
            AuditChain(self.path, self.signer)

    def test_refuses_to_append_on_broken_chain(self):
        ls = self.lines()
        del ls[3]
        self.write(ls)
        with self.assertRaises(ChainError):
            AuditChain(self.path, self.signer)

    def test_garbage(self):
        for junk in (b"null", b"[]", b"{}", b"\xff\xfe", b'{"seq":1,"seq":2}'):
            with self.subTest(junk=junk):
                ls = self.lines()
                ls[1] = junk
                self.write(ls)
                self.broken()
                self.setUp()


class TestLimits(Base):
    def test_huge_entry_refused_and_chain_intact(self):
        with self.assertRaises(ChainError):
            self.chain.append({"x": "a" * 100_000})
        self.assertEqual(verify_chain(self.path, self.keys).seq, 9)

    def test_unserializable_refused(self):
        with self.assertRaises(Exception):
            self.chain.append({"x": object()})
        with self.assertRaises(Exception):
            self.chain.append({"x": float("nan")})
        self.assertEqual(verify_chain(self.path, self.keys).seq, 9)


class TestCheckpoint(Base):
    def test_truncation_detected_only_with_checkpoint(self):
        cp = self.chain.checkpoint()
        self.write(self.lines()[:6])
        verify_chain(self.path, self.keys)  # sin punto de control no se nota
        self.broken("recorte", checkpoint=cp)

    def test_history_rewritten_from_scratch(self):
        cp = self.chain.checkpoint()
        os.remove(self.path)
        c = AuditChain(self.path, self.signer)  # el atacante tiene la clave del servidor
        for i in range(12):
            c.append({"falso": i})
        self.broken("reescrita", checkpoint=cp)

    def test_forged_checkpoint(self):
        cp = json.loads(self.chain.checkpoint())
        cp["checkpoint"]["seq"] = 3
        self.write(self.lines()[:4])
        self.broken(checkpoint=json.dumps(cp))

    def test_checkpoint_keys_can_be_separate(self):
        cp_signer = Signer()
        c = AuditChain(self.path, self.signer)
        c.signer = cp_signer  # puntos de control con otra clave, guardada en otro lado
        cp = c.checkpoint()
        verify_chain(self.path, self.keys, cp, {cp_signer.kid: cp_signer.public_key})
        with self.assertRaises(ChainError):
            verify_chain(self.path, self.keys, cp)  # con la clave equivocada


class TestConcurrency(Base):
    def test_many_processes(self):
        pem = self.signer.to_pem()
        procs = [mp.Process(target=_writer, args=(self.path, pem, 50)) for _ in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join()
            self.assertEqual(p.exitcode, 0)
        self.assertEqual(verify_chain(self.path, self.keys).seq, 10 + 200 - 1)


if __name__ == "__main__":
    unittest.main()
