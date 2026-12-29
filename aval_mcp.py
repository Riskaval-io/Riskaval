"""
aval_mcp.py -- Free Aval guard for any MCP server (stdio).

Sits between your MCP client (Claude Code, Claude Desktop, Cursor, ...)
and any MCP server. Every tools/call is checked against a local policy
BEFORE it reaches the server:

  * allow / deny per tool; tools not listed follow `default` (deny by default)
  * caps per call and per session on numeric arguments (amount, qty, ...)
  * max calls per tool and per minute
  * argument patterns that are always blocked (.env, ~/.ssh, ...)
  * taint: after a tool tagged `sensitive` returns data, tools tagged
    `egress` are blocked for the rest of the session
  * every decision goes to a hash-chained, Ed25519-signed audit log

Fail-closed: if the policy can't be loaded, a limited argument is missing
or isn't a number, or a message can't be parsed, the call does not go out.

Usage:
    aval-mcp init   --policy aval-policy.yaml -- <server command...>
    aval-mcp run    --policy aval-policy.yaml -- <server command...>
    aval-mcp verify --policy aval-policy.yaml

Example (Claude Code):
    claude mcp add files -- aval-mcp run --policy aval-policy.yaml -- \
        npx -y @modelcontextprotocol/server-filesystem ~/projects
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field

import yaml

from audit_chain import AuditChain, verify_chain
from aval_crypto import Signer

VERSION = "0.4.0"
MAX_LINE = 4 * 1024 * 1024
MAX_PATTERN = 200
ACTIONS = {"allow", "deny"}
TAGS = {"sensitive", "egress"}
_PLAIN_NUMBER = re.compile(r"-?[0-9]+(\.[0-9]+)?")
RESOURCE_READ = "\x00resources/read"   # no puede chocar con un nombre de herramienta real


class PolicyError(Exception):
    pass


# ---------------------------------------------------------------- politica

@dataclass
class Limit:
    max: float | None = None      # tope por llamada
    total: float | None = None    # tope acumulado por sesion
    min: float | None = None      # piso por llamada; con min se aceptan negativos (coordenadas)


@dataclass
class ToolRule:
    action: str = "allow"
    tags: set = field(default_factory=set)
    max_calls: int | None = None
    limits: dict = field(default_factory=dict)          # arg -> Limit
    deny_args: dict = field(default_factory=dict)       # arg -> [regex]


@dataclass
class Policy:
    default: str = "deny"
    tools: dict = field(default_factory=dict)           # nombre -> ToolRule
    block_egress_after_sensitive: bool = True
    max_calls_per_minute: int | None = 60
    deny_args_everywhere: list = field(default_factory=list)  # regex sobre cualquier texto
    resources_are_sensitive: bool = True   # resources/read cuenta como lectura sensible
    log: str = "~/.aval/audit.jsonl"
    key: str = "~/.aval/key.pem"

    def rule(self, name: str) -> ToolRule:
        r = self.tools.get(name)
        if r is None:
            return ToolRule(action=self.default)
        return r


def _num(v, where, signed=False):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or (v < 0 and not signed):
        raise PolicyError(f"{where}: must be a {'' if signed else 'non-negative '}number")
    return float(v)


def _regexes(items, where):
    if not isinstance(items, list) or not all(isinstance(p, str) for p in items):
        raise PolicyError(f"{where}: must be a list of patterns")
    out = []
    for p in items:
        if len(p) > MAX_PATTERN:
            raise PolicyError(f"{where}: pattern too long")
        try:
            out.append(re.compile(p, re.IGNORECASE))
        except re.error as e:
            raise PolicyError(f"{where}: bad pattern {p!r}: {e}")
    return out


def parse_policy(doc) -> Policy:
    if not isinstance(doc, dict):
        raise PolicyError("policy must be a mapping")
    known = {"version", "default", "tools", "rules", "log", "key"}
    extra = set(doc) - known
    if extra:
        raise PolicyError(f"unknown keys: {sorted(extra)}")
    if doc.get("version", 1) != 1:
        raise PolicyError("only version: 1 is supported")
    p = Policy()
    p.default = doc.get("default", "deny")
    if p.default not in ACTIONS:
        raise PolicyError("default must be allow or deny")
    for k in ("log", "key"):
        if k in doc:
            if not isinstance(doc[k], str) or not doc[k]:
                raise PolicyError(f"{k} must be a path")
            setattr(p, k, doc[k])
    rules = doc.get("rules") or {}
    if not isinstance(rules, dict):
        raise PolicyError("rules must be a mapping")
    extra = set(rules) - {"block_egress_after_sensitive", "max_calls_per_minute", "deny_args_everywhere",
                          "resources_are_sensitive"}
    if extra:
        raise PolicyError(f"unknown rules: {sorted(extra)}")
    if "block_egress_after_sensitive" in rules:
        if not isinstance(rules["block_egress_after_sensitive"], bool):
            raise PolicyError("block_egress_after_sensitive must be true/false")
        p.block_egress_after_sensitive = rules["block_egress_after_sensitive"]
    if "resources_are_sensitive" in rules:
        if not isinstance(rules["resources_are_sensitive"], bool):
            raise PolicyError("resources_are_sensitive must be true/false")
        p.resources_are_sensitive = rules["resources_are_sensitive"]
    if "max_calls_per_minute" in rules:
        v = rules["max_calls_per_minute"]
        if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 1):
            raise PolicyError("max_calls_per_minute must be a positive integer or null")
        p.max_calls_per_minute = v
    p.deny_args_everywhere = _regexes(rules.get("deny_args_everywhere", []), "deny_args_everywhere")

    tools = doc.get("tools") or {}
    if not isinstance(tools, dict):
        raise PolicyError("tools must be a mapping")
    for name, spec in tools.items():
        where = f"tools.{name}"
        if spec is None:
            spec = {}
        if isinstance(spec, str):
            spec = {"action": spec}
        if not isinstance(spec, dict):
            raise PolicyError(f"{where}: must be a mapping")
        extra = set(spec) - {"action", "tags", "max_calls", "limits", "deny_args"}
        if extra:
            raise PolicyError(f"{where}: unknown keys {sorted(extra)}")
        r = ToolRule()
        r.action = spec.get("action", "allow")
        if r.action not in ACTIONS:
            raise PolicyError(f"{where}.action must be allow or deny")
        tags = spec.get("tags", [])
        if not isinstance(tags, list) or not set(tags) <= TAGS:
            raise PolicyError(f"{where}.tags must be a list of {sorted(TAGS)}")
        r.tags = set(tags)
        if "max_calls" in spec:
            v = spec["max_calls"]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise PolicyError(f"{where}.max_calls must be a non-negative integer")
            r.max_calls = v
        limits = spec.get("limits", {}) or {}
        if not isinstance(limits, dict):
            raise PolicyError(f"{where}.limits must be a mapping")
        for arg, lim in limits.items():
            if not isinstance(lim, dict) or not lim or set(lim) - {"max", "total", "min"}:
                raise PolicyError(f"{where}.limits.{arg} needs min, max and/or total")
            signed = "min" in lim
            if signed and "total" in lim:
                raise PolicyError(f"{where}.limits.{arg}: total can't be combined with min")
            r.limits[arg] = Limit(
                max=_num(lim["max"], f"{where}.limits.{arg}.max", signed) if "max" in lim else None,
                total=_num(lim["total"], f"{where}.limits.{arg}.total") if "total" in lim else None,
                min=_num(lim["min"], f"{where}.limits.{arg}.min", True) if signed else None)
            if signed and r.limits[arg].max is not None and r.limits[arg].min > r.limits[arg].max:
                raise PolicyError(f"{where}.limits.{arg}: min is above max")
        deny_args = spec.get("deny_args", {}) or {}
        if not isinstance(deny_args, dict):
            raise PolicyError(f"{where}.deny_args must be a mapping")
        for arg, pats in deny_args.items():
            r.deny_args[arg] = _regexes(pats, f"{where}.deny_args.{arg}")
        p.tools[str(name)] = r
    return p


def load_policy(path: str) -> Policy:
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)
    except OSError as e:
        raise PolicyError(f"can't read policy: {e}")
    except yaml.YAMLError as e:
        raise PolicyError(f"policy is not valid YAML: {e}")
    return parse_policy(doc)


# ---------------------------------------------------------------- decision

def _strings(obj, depth=0):
    """Todos los textos dentro de los argumentos (claves incluidas)."""
    if depth > 32:
        yield "\x00too-deep"
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _strings(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v, depth + 1)


class Guard:
    """Estado de una sesion: contadores, acumulados y marca de contaminacion."""

    def __init__(self, policy: Policy, clock=time.monotonic):
        self.p = policy
        self.clock = clock
        self.calls = collections.Counter()
        self.totals = collections.defaultdict(float)
        self.recent = collections.deque()
        self.tainted_by: str | None = None
        self.lock = threading.Lock()

    def check(self, name, args) -> tuple[bool, str]:
        """Decide y, si permite, reserva (cuenta la llamada y suma topes)."""
        if not isinstance(name, str) or not name:
            return False, "missing tool name"
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return False, "arguments must be an object"
        r = self.p.rule(name)
        with self.lock:
            if r.action != "allow":
                return False, f"tool '{name}' is not allowed by policy"
            if self.tainted_by and "egress" in r.tags and self.p.block_egress_after_sensitive:
                return False, (f"'{name}' can send data out and this session already read "
                               f"sensitive data ('{self.tainted_by}')")
            if r.max_calls is not None and self.calls[name] >= r.max_calls:
                return False, f"'{name}' reached its limit of {r.max_calls} calls"
            now = self.clock()
            while self.recent and now - self.recent[0] > 60:
                self.recent.popleft()
            if self.p.max_calls_per_minute is not None and len(self.recent) >= self.p.max_calls_per_minute:
                return False, f"more than {self.p.max_calls_per_minute} calls per minute"
            for pat in self.p.deny_args_everywhere:
                for s in _strings(args):
                    if pat.search(s):
                        return False, f"argument matches blocked pattern '{pat.pattern}'"
            for arg, pats in r.deny_args.items():
                for s in _strings(args.get(arg)):
                    for pat in pats:
                        if pat.search(s):
                            return False, f"argument '{arg}' matches blocked pattern '{pat.pattern}'"
            add = {}
            for arg, lim in r.limits.items():
                v = args.get(arg)
                if isinstance(v, str):
                    # solo numeros ASCII simples: el servidor no puede leer un valor distinto al revisado
                    if not _PLAIN_NUMBER.fullmatch(v):
                        return False, f"argument '{arg}' is limited and is not a plain number"
                    v = float(v)
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
                    return False, f"argument '{arg}' is limited and is missing or not a number"
                if lim.min is None and v < 0:
                    return False, f"argument '{arg}' can't be negative"
                if lim.min is not None and v < lim.min:
                    return False, f"'{arg}'={v:g} is below the per-call minimum {lim.min:g}"
                if lim.max is not None and v > lim.max:
                    return False, f"'{arg}'={v:g} is above the per-call limit {lim.max:g}"
                if lim.total is not None and self.totals[(name, arg)] + v > lim.total:
                    return False, (f"'{arg}' would reach {self.totals[(name, arg)] + v:g}, "
                                   f"above the session limit {lim.total:g}")
                add[(name, arg)] = v
            # reserva: se cuenta aunque luego falle (peor caso)
            self.calls[name] += 1
            self.recent.append(now)
            for k, v in add.items():
                self.totals[k] += v
            return True, "allowed"

    def result(self, name, ok: bool):
        if name == RESOURCE_READ:
            sensitive = self.p.resources_are_sensitive
        else:
            sensitive = "sensitive" in self.p.rule(name).tags
        if ok and sensitive:
            with self.lock:
                if not self.tainted_by:
                    self.tainted_by = name

    def visible(self, name) -> bool:
        return self.p.rule(name).action == "allow"


def args_digest(args) -> str:
    raw = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- registro

def _expand(path):
    return os.path.abspath(os.path.expanduser(path))


def load_signer(key_path: str) -> Signer:
    key_path = _expand(key_path)
    os.makedirs(os.path.dirname(key_path), mode=0o700, exist_ok=True)
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            return Signer.from_pem(f.read())
    s = Signer()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(s.to_pem())
    return s


class Audit:
    def __init__(self, policy: Policy):
        self.signer = load_signer(policy.key)
        path = _expand(policy.log)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self.chain = AuditChain(path, self.signer)
        self.session = uuid.uuid4().hex[:16]

    def write(self, **data):
        data["session"] = self.session
        self.chain.append(data)


# ---------------------------------------------------------------- proxy

class Proxy:
    def __init__(self, policy: Policy, cmd: list[str], audit: Audit | None,
                 cin=None, cout=None):
        self.guard = Guard(policy)
        self.cmd = cmd
        self.audit = audit
        self.cin = cin or sys.stdin.buffer
        self.cout = cout or sys.stdout.buffer
        self.out_lock = threading.Lock()
        self.pending_calls = {}   # id -> nombre de herramienta
        self.pending_lists = set()
        self.plock = threading.Lock()

    def _log(self, **data):
        if self.audit:
            try:
                self.audit.write(**data)
            except Exception as e:  # el registro no puede tumbar la sesion, pero se avisa
                print(f"aval-mcp: audit log error: {e}", file=sys.stderr)

    def _to_client(self, obj_or_bytes):
        data = obj_or_bytes if isinstance(obj_or_bytes, bytes) else (
            json.dumps(obj_or_bytes, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")
        with self.out_lock:
            self.cout.write(data)
            self.cout.flush()

    @staticmethod
    def _key(mid):
        return json.dumps(mid, sort_keys=True)

    def _deny(self, mid, name, reason):
        self._to_client({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": f"Blocked by Aval: {reason}"}],
            "isError": True}})

    def run(self) -> int:
        self.up = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self._log(ev="start", server=" ".join(self.cmd)[:300], version=VERSION)
        t = threading.Thread(target=self._from_server, daemon=True)
        t.start()
        try:
            self._from_client()
        finally:
            try:
                self.up.stdin.close()
            except Exception:
                pass
            try:
                code = self.up.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.up.terminate()
                code = self.up.wait()
            t.join(timeout=2)
            self._log(ev="end", code=code)
        return code

    # cliente -> servidor
    def _from_client(self):
        while True:
            line = self.cin.readline(MAX_LINE + 1)
            if not line:
                return
            if self.up.poll() is not None:
                return
            if len(line) > MAX_LINE:
                self._to_client({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32600, "message": "message too large"}})
                # descartar el resto de la linea
                while line and not line.endswith(b"\n"):
                    line = self.cin.readline(MAX_LINE + 1)
                continue
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._to_client({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "parse error"}})
                continue
            if not isinstance(msg, dict):
                # los lotes ya no existen en MCP; no pasan sin revisar
                self._to_client({"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32600, "message": "batches are not supported"}})
                continue
            method = msg.get("method")
            if method == "tools/call":
                if "id" not in msg:
                    continue  # una llamada sin id no tiene respuesta: no se ejecuta
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                name, args = params.get("name"), params.get("arguments")
                with self.plock:
                    dup = self._key(msg["id"]) in self.pending_calls
                if dup:
                    ok, reason = False, "a call with this id is still running"
                else:
                    ok, reason = self.guard.check(name, args)
                self._log(ev="call", tool=str(name)[:200], decision="allow" if ok else "deny",
                          reason=reason, args_sha256=args_digest(args))
                if not ok:
                    self._deny(msg["id"], name, reason)
                    continue
                with self.plock:
                    self.pending_calls[self._key(msg["id"])] = name
                # se reenvia lo que se reviso, no la linea original
                line = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            elif method == "resources/read" and "id" in msg:
                with self.plock:
                    if self._key(msg["id"]) in self.pending_calls:
                        self._to_client({"jsonrpc": "2.0", "id": msg["id"], "error": {
                            "code": -32600, "message": "a request with this id is still running"}})
                        continue
                    self.pending_calls[self._key(msg["id"])] = RESOURCE_READ
                self._log(ev="resource", uri_sha256=args_digest((msg.get("params") or {}).get("uri")
                                                                if isinstance(msg.get("params"), dict) else None))
            elif method == "tools/list" and "id" in msg:
                with self.plock:
                    self.pending_lists.add(self._key(msg["id"]))
            try:
                self.up.stdin.write(line if line.endswith(b"\n") else line + b"\n")
                self.up.stdin.flush()
            except (BrokenPipeError, OSError):
                return

    # servidor -> cliente
    def _from_server(self):
        out = self.up.stdout
        while True:
            line = out.readline(MAX_LINE + 1)
            if not line:
                return
            try:
                msg = json.loads(line)
            except ValueError:
                self._to_client(line)  # lo que el servidor diga mal formado no es una llamada
                continue
            if isinstance(msg, dict) and "method" not in msg and "id" in msg:
                k = self._key(msg["id"])
                with self.plock:
                    is_list = k in self.pending_lists
                    self.pending_lists.discard(k)
                    name = self.pending_calls.pop(k, None)
                if is_list and isinstance(msg.get("result"), dict) and isinstance(msg["result"].get("tools"), list):
                    msg["result"]["tools"] = [t for t in msg["result"]["tools"]
                                              if isinstance(t, dict) and self.guard.visible(t.get("name"))]
                    self._to_client(msg)
                    continue
                if name is not None:
                    res = msg.get("result")
                    ok = "error" not in msg and isinstance(res, dict) and not res.get("isError")
                    self.guard.result(name, ok)
                    if name != RESOURCE_READ:
                        self._log(ev="result", tool=str(name)[:200], ok=ok)
            self._to_client(line)


# ---------------------------------------------------------------- init

EGRESS_WORDS = ("send", "post", "email", "mail", "message", "slack", "tweet", "upload", "publish",
                "http", "fetch", "request", "webhook", "push", "share", "pay", "transfer", "create_issue",
                "comment")
SENSITIVE_WORDS = ("read", "get", "list", "search", "query", "select", "download", "secret",
                   "contents", "fetch", "browse", "tree", "find", "lookup")
DANGER_WORDS = ("delete", "drop", "remove", "destroy", "truncate", "wipe", "rm_", "kill", "format")


def suggest(name: str) -> dict:
    n = name.lower()
    if any(w in n for w in DANGER_WORDS):
        return {"action": "deny"}
    tags = []
    if any(w in n for w in SENSITIVE_WORDS):
        tags.append("sensitive")
    if any(w in n for w in EGRESS_WORDS):
        tags.append("egress")
    spec = {"action": "allow"}
    if tags:
        spec["tags"] = tags
    return spec


def list_server_tools(cmd: list[str], timeout=20) -> list[dict]:
    up = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    result = {}

    def reader():
        for line in up.stdout:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if isinstance(m, dict) and m.get("id") == "aval-list":
                result["tools"] = (m.get("result") or {}).get("tools", [])
                return

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    def send(o):
        up.stdin.write(json.dumps(o).encode() + b"\n")
        up.stdin.flush()

    send({"jsonrpc": "2.0", "id": "aval-init", "method": "initialize",
          "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                     "clientInfo": {"name": "aval-mcp", "version": VERSION}}})
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": "aval-list", "method": "tools/list", "params": {}})
    t.join(timeout)
    up.stdin.close()
    try:
        up.wait(timeout=5)
    except subprocess.TimeoutExpired:
        up.kill()
    if "tools" not in result:
        raise SystemExit("aval-mcp: the server did not answer tools/list")
    return result["tools"]


def write_init_policy(path: str, tools: list[dict]):
    if os.path.exists(path):
        raise SystemExit(f"aval-mcp: {path} already exists; not overwriting")
    doc_tools = {t["name"]: suggest(t["name"]) for t in tools if isinstance(t, dict) and t.get("name")}
    header = (
        "# Aval policy -- generated by `aval-mcp init`. Review it before use.\n"
        "# Tools not listed here are DENIED (default: deny).\n"
        "# tags: sensitive = returns private data; egress = can send data out.\n"
        "# After a `sensitive` tool returns data, `egress` tools are blocked for the session.\n"
        "# Add caps like:  limits: {amount: {max: 50, total: 200}}\n"
        "# Ranges (negatives allowed): limits: {lat: {min: 40.70, max: 40.72}}\n"
        "# Block arguments: deny_args: {path: ['\\.env$', '\\.ssh/']}\n\n")
    body = {"version": 1, "default": "deny",
            "rules": {"block_egress_after_sensitive": True, "max_calls_per_minute": 60,
                      "deny_args_everywhere": [r"(^|/)\.env($|\.)", r"(^|/)\.ssh(/|$)", r"id_(rsa|ed25519)"]},
            "log": "~/.aval/audit.jsonl", "key": "~/.aval/key.pem",
            "tools": doc_tools}
    with open(path, "w", encoding="utf-8") as f:
        f.write(header)
        yaml.safe_dump(body, f, sort_keys=False, allow_unicode=True)
    return doc_tools


# ---------------------------------------------------------------- cli

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = []
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(prog="aval-mcp", description="Aval guard for MCP servers")
    ap.add_argument("action", choices=["run", "init", "verify"])
    ap.add_argument("--policy", default="aval-policy.yaml")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args(argv)

    if a.action == "init":
        if not cmd:
            ap.error("init needs the server command after --")
        tools = list_server_tools(cmd)
        out = write_init_policy(a.policy, tools)
        print(f"aval-mcp: wrote {a.policy} with {len(out)} tools", file=sys.stderr)
        for n, s in out.items():
            print(f"  {n}: {s.get('action')} {','.join(s.get('tags', []))}", file=sys.stderr)
        return 0

    try:
        policy = load_policy(a.policy)
    except PolicyError as e:
        print(f"aval-mcp: {e}", file=sys.stderr)
        return 2

    if a.action == "verify":
        signer = load_signer(policy.key)
        path = _expand(policy.log)
        if not os.path.exists(path):
            print("aval-mcp: no log yet", file=sys.stderr)
            return 1
        try:
            head = verify_chain(path, {signer.kid: signer.public_key})
        except Exception as e:
            print(f"aval-mcp: LOG BROKEN: {e}", file=sys.stderr)
            return 3
        print(f"aval-mcp: log OK ({head.seq + 1} entries, signed and chained)", file=sys.stderr)
        return 0

    if not cmd:
        ap.error("run needs the server command after --")
    return Proxy(policy, cmd, Audit(policy)).run()


if __name__ == "__main__":
    sys.exit(main())
