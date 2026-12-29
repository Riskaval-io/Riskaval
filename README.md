# RiskAval

**A signed worst case for every AI agent — enforced before it acts.**

AI agents no longer just chat. They pay suppliers, issue refunds, send emails and touch production systems on their own. Most security tools watch what an agent did and shut it down afterward. RiskAval sets a hard, signed ceiling on what an agent *can* do, and enforces it even if the agent is hijacked by a prompt injection.

"This agent can spend at most $50, only with supplier.com, for one hour" is not a guideline. It is the limit.

## Why I built this

I built RiskAval out of what I learned running an automated trading system on real capital.

In trading, you don't get to manage risk after the trade executes. Every decision has to be evaluated before capital is on the line, because a single bad call produces a real loss immediately, not a lesson for next time. That is why preventive controls are worth more than a dashboard that explains the damage afterward.

The same logic applies once software starts acting on its own. When a system can execute transactions, call external services or make operational decisions without a human approving each step, it needs something that bounds the risk of each action *before* it happens, not a log entry after.

I don't think we need smarter agents. We need agents that know when to stop — and a guarantee that they will, even when they don't.

## How it works

1. **Signed permit.** The owner issues an Ed25519-signed permit: which actions the agent may take, its hard caps (money, actions, data, tokens), its scope (allowed payees, recipients, domains) and how long it is valid. Changing a single byte breaks the signature.
2. **Atomic caps ledger.** Every action reserves against the cap *before* it executes, atomically, across threads and processes. Two parallel requests cannot both slip under the limit, and the same request ID can never be spent twice.
3. **Tamper-evident audit log.** Every decision, approved or denied, is appended to a hash-chained, signed log. Deleting or editing a line is detected.
4. **Fail-closed by default.** If something cannot be verified with confidence, the answer is no. Silence is not approval.

## What's in this repository (open source, Apache 2.0)

| Module | What it does |
| --- | --- |
| `permits.py` | Issue and verify signed permits; signature is checked before any content is interpreted; key and permit revocation; agent freeze |
| `ledger.py` | Atomic, process-safe caps ledger in exact integer micro-units, rounded up; single-use request IDs; permanent ledger identity |
| `audit_chain.py` | Hash-chained, signed append-only log with signed checkpoints |
| `aval_crypto.py` | Ed25519 with domain separation, canonical JSON, strict JSON parsing |
| `policy_engine.py` + `safe_expr.py` | YAML rules (approve / log / block) evaluated by a whitelist-only expression engine — no `eval` |
| `aval_mcp.py` | **Free guard for any MCP server**: allow/deny per tool, caps, blocked arguments, egress blocked after sensitive reads, signed audit log |

165 automated tests, including signature-mutation fuzzing and parallel race tests against the caps.

## Quickstart

```bash
pip install git+https://github.com/Riskaval-io/Riskaval.git
```

```python
from aval_crypto import Signer
from audit_chain import AuditChain, verify_chain
from ledger import Ledger, LedgerError
from permits import KeyRegistry, issue_permit, verify_permit

owner = Signer()                      # the human/company that grants authority
registry = KeyRegistry()
registry.trust(owner.kid, owner.public_key)
ledger = Ledger("caps.db")

# 1. A signed permit: what the agent may do, with hard caps
permit = issue_permit(owner, "buyer-agent", ["pay"],
                      caps={"spend_usd": 50, "actions": 20},
                      scope={"payees": ["supplier.com"], "ledger": [ledger.ledger_id]},
                      valid_for_s=3600)

# 2. Verify before acting (signature first, then contents)
p = verify_permit(permit, registry, "buyer-agent", action="pay")

# 3. Reserve against the cap atomically, before the money moves
ledger.reserve(p, {"spend_usd": 30}, request_id="order-1")      # ok
try:
    ledger.reserve(p, {"spend_usd": 30}, request_id="order-2")  # would exceed $50
except LedgerError as e:
    print("blocked:", e)

# 4. Tamper-evident audit log
signer = Signer()
log = AuditChain("audit.jsonl", signer)
log.append({"agent": "buyer-agent", "action": "pay", "usd": 30})
verify_chain("audit.jsonl", {signer.kid: signer.public_key})
```

## Guard any MCP server (free)

`aval-mcp` sits between your MCP client (Claude Code, Claude Desktop, Cursor…) and any MCP server. Every tool call is checked against a local policy **before** it reaches the server. Nothing leaves your machine.

```bash
pip install -e .

# 1. Generate a policy from the server's own tool list (review it!)
aval-mcp init --policy aval-policy.yaml -- npx -y @modelcontextprotocol/server-filesystem ~/projects

# 2. Plug it into Claude Code
claude mcp add files -- aval-mcp run --policy aval-policy.yaml -- npx -y @modelcontextprotocol/server-filesystem ~/projects

# 3. Check that nobody edited the log
aval-mcp verify --policy aval-policy.yaml
```

A policy looks like this:

```yaml
version: 1
default: deny                      # tools not listed are blocked
rules:
  block_egress_after_sensitive: true   # read private data -> can't send it out this session
  resources_are_sensitive: true
  max_calls_per_minute: 60
  deny_args_everywhere: ['(^|/)\.env($|\.)', '(^|/)\.ssh(/|$)']
tools:
  read_text_file: {tags: [sensitive]}
  send_email:     {tags: [egress], max_calls: 20, deny_args: {to: ['@competitor\.com$']}}
  pay:            {limits: {amount: {max: 50, total: 200}}}
  delete_repo:    deny
```

What it does:

- **Allow / deny per tool.** Denied tools are also hidden from the agent's tool list.
- **Hard caps** per call and per session on numeric arguments, and ranges (`min`/`max`) for things like a geofence box. A limited argument that is missing or not a clean number is refused.
- **Blocked arguments** (`.env`, SSH keys, any pattern you add), checked in every string, nested values and keys included.
- **Egress after sensitive reads.** Once a `sensitive` tool or a resource returns data, `egress` tools are blocked for the rest of the session.
- **Signed audit log.** Every decision is appended to the hash-chained, Ed25519-signed log. Arguments are stored only as a SHA-256 hash.
- **Fail-closed.** A bad policy won't start. Unparseable messages and batches never reach the server. The server receives the call that was checked, re-serialized, never the raw line.

Drones too: [`examples/mavlink-mcp-policy.yaml`](examples/mavlink-mcp-policy.yaml) puts a geofence box, an altitude ceiling, a distance budget and a "never" list (`set_param`, `disarm`) in front of [mavlink-mcp](https://pypi.org/project/mavlink-mcp/). Against its simulated drone, a normal flight passed and 20 out-of-policy commands were blocked.

The free guard decides on tool names and arguments on your machine. RiskAval Pro adds what a local proxy can't give you: the agent never holds the real credentials, caps are signed and enforced on a server the agent can't touch, and data is tracked by what it contains, not just by which tool read it.

## RiskAval Pro

The open core gives you the building blocks. RiskAval Pro (commercial) turns them into a guarantee:

- **Enforcement gateway.** The agent never holds the real credentials (card, email account, API keys); the gateway does. If an action is outside the permit it does not happen — and if the gateway is down, nothing happens at all.
- **Live brake.** Freeze one agent or everything instantly. Releasing requires two people.
- **Worst-case receipt.** Before an agent is released, a signed, plain-language statement of the most it can ever do. Readable by a CFO or an insurer, verifiable by anyone.
- **Data-flow control.** Sensitive data an agent reads cannot leave through email or the web without two-person approval, even when encoded or disguised.
- **Self-protection and anti-rollback.** Signed admin orders, probing detection, and an external anchor that detects a restored, copied or edited ledger.
- **Connectors** for Claude, OpenAI and MCP.

Interested in early access as a design partner? Open an issue or reach out at [@RiskAvaloficial](https://x.com/RiskAvaloficial).

## How we test it

We attack it. RiskAval has gone through four rounds of adversarial testing by different AI models, plus our own attempts to break the caps, including deployment and integration scenarios. Every hole found was closed and turned into a permanent regression test. We publish what breaks, not just what holds.

## Status

The core is working and heavily tested. It is **not yet in production with paying customers**. Next: live payment integration, a hosted version, an external human security review, and a public bounty.

Known open problem: multi-hop delegation (agent A granting authority to agent B) is unsolved industry-wide, and we haven't solved it yet either.

## License

MIT for this repository. RiskAval Pro is proprietary.
