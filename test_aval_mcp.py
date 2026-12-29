import json
import os
import subprocess
import sys

import pytest
import yaml

import aval_mcp
from aval_mcp import Guard, PolicyError, parse_policy

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE = [sys.executable, os.path.join(HERE, "fixtures", "fake_mcp_server.py")]

BASE = {
    "version": 1,
    "default": "deny",
    "rules": {"block_egress_after_sensitive": True, "max_calls_per_minute": 100,
              "deny_args_everywhere": [r"(^|/)\.env($|\.)"]},
    "tools": {
        "read_secret": {"tags": ["sensitive"]},
        "send_email": {"tags": ["egress"], "max_calls": 3,
                       "deny_args": {"to": [r"@evil\.com$"]}},
        "pay": {"limits": {"amount": {"max": 50, "total": 80}}},
        "delete_all": "deny",
        "fail": {"tags": ["sensitive"]},
    },
}


def guard(**over):
    d = json.loads(json.dumps(BASE))
    d.update(over)
    return Guard(parse_policy(d))


# ------------------------------------------------------------ politica

def test_unknown_tool_is_denied_by_default():
    ok, why = guard().check("rm_rf", {})
    assert not ok and "not allowed" in why


def test_deny_listed():
    assert not guard().check("delete_all", {})[0]


def test_per_call_and_session_caps():
    g = guard()
    assert not g.check("pay", {"amount": 51})[0]
    assert g.check("pay", {"amount": 50})[0]
    assert g.check("pay", {"amount": "30"})[0]        # texto numerico vale
    ok, why = g.check("pay", {"amount": 1})
    assert not ok and "session limit" in why


@pytest.mark.parametrize("bad", [None, "ten", True, -5, float("nan"), float("inf"), [5], {"v": 5}])
def test_limited_arg_must_be_a_clean_number(bad):
    ok, _ = guard().check("pay", {"amount": bad})
    assert not ok


def test_missing_limited_arg_fails_closed():
    assert not guard().check("pay", {})[0]


def test_max_calls():
    g = guard()
    for _ in range(3):
        assert g.check("send_email", {"to": "a@b.com"})[0]
    assert not g.check("send_email", {"to": "a@b.com"})[0]


def test_deny_args_per_tool_and_everywhere():
    g = guard()
    assert not g.check("send_email", {"to": "x@EVIL.com"})[0]
    assert not g.check("read_secret", {"path": "/app/.env"})[0]
    assert not g.check("read_secret", {"nested": {"deep": ["/app/.env.local"]}})[0]
    assert not g.check("read_secret", {"/app/.env": "key also counts"})[0]
    assert g.check("read_secret", {"path": "/app/environment.md"})[0]


def test_taint_blocks_egress_after_sensitive_result():
    g = guard()
    assert g.check("send_email", {"to": "a@b.com"})[0]
    g.check("read_secret", {})
    g.result("read_secret", True)
    ok, why = g.check("send_email", {"to": "a@b.com"})
    assert not ok and "sensitive" in why


def test_failed_sensitive_call_does_not_taint():
    g = guard()
    g.check("fail", {})
    g.result("fail", False)
    assert g.check("send_email", {"to": "a@b.com"})[0]


def test_taint_can_be_turned_off():
    d = json.loads(json.dumps(BASE))
    d["rules"]["block_egress_after_sensitive"] = False
    g = Guard(parse_policy(d))
    g.result("read_secret", True)
    assert g.check("send_email", {"to": "a@b.com"})[0]


def test_rate_limit():
    t = [0.0]
    d = json.loads(json.dumps(BASE))
    d["rules"]["max_calls_per_minute"] = 2
    g = Guard(parse_policy(d), clock=lambda: t[0])
    assert g.check("read_secret", {})[0]
    assert g.check("read_secret", {})[0]
    assert not g.check("read_secret", {})[0]
    t[0] = 61
    assert g.check("read_secret", {})[0]


def test_denied_calls_do_not_consume_caps():
    g = guard()
    assert not g.check("pay", {"amount": 500})[0]
    assert g.check("pay", {"amount": 50})[0]


def test_bad_arguments_shape():
    g = guard()
    assert not g.check("read_secret", ["x"])[0]
    assert not g.check(None, {})[0]
    assert not g.check("", {})[0]


@pytest.mark.parametrize("doc", [
    [],
    {"version": 2},
    {"default": "maybe"},
    {"surprise": 1},
    {"tools": {"x": {"action": "sometimes"}}},
    {"tools": {"x": {"tags": ["secret"]}}},
    {"tools": {"x": {"limits": {"amount": {"max": -1}}}}},
    {"tools": {"x": {"limits": {"amount": {"max": "50"}}}}},
    {"tools": {"x": {"limits": {"amount": {}}}}},
    {"tools": {"x": {"max_calls": -1}}},
    {"tools": {"x": {"deny_args": {"p": ["("]}}}},
    {"tools": {"x": {"deny_args": {"p": ["a" * 500]}}}},
    {"rules": {"max_calls_per_minute": 0}},
    {"rules": {"block_egress_after_sensitive": "yes"}},
])
def test_bad_policies_are_rejected(doc):
    with pytest.raises(PolicyError):
        parse_policy(doc)


def test_suggest():
    assert aval_mcp.suggest("delete_file") == {"action": "deny"}
    assert "egress" in aval_mcp.suggest("send_message")["tags"]
    assert "sensitive" in aval_mcp.suggest("read_file")["tags"]


# ------------------------------------------------------------ de punta a punta

class Session:
    def __init__(self, tmp_path, policy=BASE):
        doc = json.loads(json.dumps(policy))
        doc["log"] = str(tmp_path / "audit.jsonl")
        doc["key"] = str(tmp_path / "key.pem")
        self.policy = tmp_path / "policy.yaml"
        self.policy.write_text(yaml.safe_dump(doc))
        self.p = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "aval_mcp.py"), "run", "--policy", str(self.policy), "--"] + FAKE,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=HERE)
        self.n = 0

    def raw(self, data: bytes):
        self.p.stdin.write(data)
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def req(self, method, params=None):
        self.n += 1
        return self.raw(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method,
                                    "params": params or {}}).encode() + b"\n")

    def call(self, name, args=None):
        r = self.req("tools/call", {"name": name, "arguments": args or {}})
        res = r["result"]
        return not res.get("isError"), res["content"][0]["text"]

    def close(self):
        self.p.stdin.close()
        return self.p.wait(timeout=10)


@pytest.fixture
def s(tmp_path):
    sess = Session(tmp_path)
    sess.req("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                            "clientInfo": {"name": "t", "version": "0"}})
    yield sess
    if sess.p.poll() is None:
        sess.close()


def test_e2e_list_hides_denied_tools(s):
    names = [t["name"] for t in s.req("tools/list")["result"]["tools"]]
    assert "delete_all" not in names and "read_secret" in names


def test_e2e_blocked_call_never_reaches_server(s):
    ok, text = s.call("delete_all")
    assert not ok and text.startswith("Blocked by Aval")
    ok, text = s.call("read_secret")
    assert ok and "executed=['read_secret']" in text   # delete_all nunca se ejecuto


def test_e2e_taint_and_caps(s):
    assert s.call("send_email", {"to": "a@b.com"})[0]
    assert s.call("read_secret")[0]
    ok, text = s.call("send_email", {"to": "a@b.com"})
    assert not ok and "sensitive" in text
    assert s.call("pay", {"amount": 50})[0]
    assert not s.call("pay", {"amount": 40})[0]


def test_e2e_garbage_and_batches_do_not_pass(s):
    r = s.raw(b"{not json\n")
    assert r["error"]["code"] == -32700
    batch = json.dumps([{"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                         "params": {"name": "delete_all", "arguments": {}}}]).encode() + b"\n"
    r = s.raw(batch)
    assert r["error"]["code"] == -32600
    ok, text = s.call("read_secret")
    assert "delete_all" not in text


def test_e2e_duplicate_keys_cannot_smuggle_a_different_tool(s):
    # json.loads se queda con la ULTIMA clave; lo reenviado es lo revisado, no la linea original
    line = (b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":'
            b'{"name":"delete_all","name":"read_secret","arguments":{}}}\n')
    r = s.raw(line)
    assert "executed=['read_secret']" in r["result"]["content"][0]["text"]


def test_e2e_audit_log_is_signed_and_verifiable(s, tmp_path):
    s.call("delete_all")
    s.call("read_secret")
    assert s.close() == 0
    out = subprocess.run([sys.executable, os.path.join(HERE, "aval_mcp.py"), "verify",
                          "--policy", str(s.policy)], capture_output=True, text=True, cwd=HERE)
    assert out.returncode == 0 and "log OK" in out.stderr
    lines = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    evs = [(l["data"]["ev"], l["data"].get("tool"), l["data"].get("decision")) for l in lines]
    assert ("call", "delete_all", "deny") in evs and ("call", "read_secret", "allow") in evs
    assert all("arguments" not in l["data"] for l in lines)   # solo el hash de los argumentos
    # alterar una linea rompe la verificacion
    raw = (tmp_path / "audit.jsonl").read_text().replace('"deny"', '"allow"', 1)
    (tmp_path / "audit.jsonl").write_text(raw)
    out = subprocess.run([sys.executable, os.path.join(HERE, "aval_mcp.py"), "verify",
                          "--policy", str(s.policy)], capture_output=True, text=True, cwd=HERE)
    assert out.returncode == 3


def test_e2e_bad_policy_refuses_to_start(tmp_path):
    bad = tmp_path / "p.yaml"
    bad.write_text("default: maybe\n")
    out = subprocess.run([sys.executable, os.path.join(HERE, "aval_mcp.py"), "run", "--policy", str(bad),
                          "--"] + FAKE, capture_output=True, text=True, cwd=HERE, input="")
    assert out.returncode == 2


def test_init_writes_a_reviewable_policy(tmp_path):
    path = tmp_path / "gen.yaml"
    out = subprocess.run([sys.executable, os.path.join(HERE, "aval_mcp.py"), "init", "--policy", str(path),
                          "--"] + FAKE, capture_output=True, text=True, cwd=HERE, timeout=30)
    assert out.returncode == 0, out.stderr
    p = aval_mcp.load_policy(str(path))
    assert p.default == "deny"
    assert p.tools["delete_all"].action == "deny"
    assert "egress" in p.tools["send_email"].tags
    # no pisa una politica existente
    out = subprocess.run([sys.executable, os.path.join(HERE, "aval_mcp.py"), "init", "--policy", str(path),
                          "--"] + FAKE, capture_output=True, text=True, cwd=HERE, timeout=30)
    assert out.returncode != 0


def test_resource_read_taints_by_default():
    g = guard()
    g.result(aval_mcp.RESOURCE_READ, True)
    assert not g.check("send_email", {"to": "a@b.com"})[0]
    d = json.loads(json.dumps(BASE)); d["rules"]["resources_are_sensitive"] = False
    g = Guard(parse_policy(d))
    g.result(aval_mcp.RESOURCE_READ, True)
    assert g.check("send_email", {"to": "a@b.com"})[0]


def test_tool_named_like_the_resource_marker_is_just_unknown():
    assert not guard().check("resources/read", {})[0]


def test_e2e_resource_read_then_egress_blocked(s):
    r = s.req("resources/read", {"uri": "db://customers"})
    assert r["result"]["contents"][0]["text"] == "customer list"
    ok, text = s.call("send_email", {"to": "a@b.com"})
    assert not ok and "sensitive" in text


def test_e2e_reused_id_while_running_is_refused(tmp_path):
    sess = Session(tmp_path)
    try:
        # dos llamadas con el mismo id en la misma rafaga: la segunda no pasa
        line1 = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                            "params": {"name": "read_secret", "arguments": {}}}).encode() + b"\n"
        line2 = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                            "params": {"name": "send_email", "arguments": {"to": "a@b.com"}}}).encode() + b"\n"
        sess.p.stdin.write(line1 + line2); sess.p.stdin.flush()
        got = [json.loads(sess.p.stdout.readline()) for _ in range(2)]
        texts = [g["result"]["content"][0]["text"] for g in got]
        assert sum(t.startswith("Blocked by Aval") for t in texts) <= 1
        # nunca se ejecutaron las dos con el mismo id
        assert not any("executed=['read_secret', 'send_email']" in t for t in texts)
    finally:
        sess.close()


def test_ranges_allow_negatives_inside_a_box():
    d = json.loads(json.dumps(BASE))
    d["tools"]["goto"] = {"limits": {"lat": {"min": 40.70, "max": 40.72}, "lon": {"min": -74.02, "max": -74.00},
                                     "alt": {"max": 120}}}
    g = Guard(parse_policy(d))
    assert g.check("goto", {"lat": 40.71, "lon": -74.01, "alt": 50})[0]
    assert not g.check("goto", {"lat": 40.71, "lon": -74.05, "alt": 50})[0]   # fuera de la caja
    assert not g.check("goto", {"lat": 40.71, "lon": -74.01, "alt": 150})[0]  # sobre el techo
    assert not g.check("goto", {"lat": 40.71, "lon": -74.01, "alt": -5})[0]   # sin min: negativo no
    assert not g.check("goto", {"lat": 40.71, "alt": 50})[0]                  # falta lon


@pytest.mark.parametrize("lim", [{"min": 5, "max": 1}, {"min": -1, "total": 10}, {"min": "a"}])
def test_bad_ranges(lim):
    with pytest.raises(PolicyError):
        parse_policy({"tools": {"x": {"limits": {"v": lim}}}})


@pytest.mark.parametrize("v", ["\uff11\uff10", "1_0", " 10", "1e1", "0x10", "10 ", "+5", "5."])
def test_numeric_strings_must_be_plain_ascii(v):
    assert not guard().check("pay", {"amount": v})[0]


def test_plain_numeric_strings_still_work():
    assert guard().check("pay", {"amount": "12.50"})[0]
