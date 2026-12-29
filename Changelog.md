# Changelog

All notable changes to this project are documented here.

## [0.4.0] - 2026-12-29

### Added
- `aval_mcp.py` / `aval-mcp`: free guard for any MCP server over stdio.
  Allow/deny per tool (default deny, denied tools hidden from `tools/list`),
  per-call and per-session caps on numeric arguments, min/max ranges
  (negatives allowed, e.g. a geofence box), max calls per tool and
  per minute, blocked argument patterns, egress blocked after a sensitive
  read or a resource read, signed hash-chained audit log (arguments hashed
  only), `init` to draft a policy from the server's tool list, `verify` to
  check the log. Fail-closed on bad policies, unparseable messages, batches
  and reused in-flight request IDs. Numeric strings in limited arguments must
  be plain ASCII numbers. Example policy for mavlink-mcp (drones).

## [0.3.0] - 2026-12-22

Phase 1, days 1, 2 and 5 (caps brought forward).

### Added
- `aval_crypto.py`: Ed25519 signing with domain separation, canonical JSON,
  strict JSON reader (rejects duplicate keys, NaN, oversized documents),
  canonical base64url.
- `permits.py`: signed per-agent permits (actions, scope, caps, validity).
  Issuer registry with key revocation, permit revocation and agent freeze.
  Maximum validity enforced by the verifier.
- `audit_chain.py`: append-only, hash-chained, signed audit log. Detects
  modified, deleted, reordered, duplicated or foreign entries; refuses to
  append to a broken chain; signed checkpoints (optionally with a separate
  key) detect truncation and full history rewrites. Safe across processes.
- `ledger.py`: atomic cumulative caps per permit (spend, data, tokens,
  actions) in integer micro-units, rounded up; all-or-nothing reservations,
  single-use request ids, one-time refunds never above the reservation.
- Tests: permit forgery suite and 5,000-case mutation fuzz, audit-chain
  tampering suite, cap tests including 8 concurrent processes.

### Known limits (next days)
- Revocations and frozen agents live in memory; persistence comes with the
  live brake (day 4).
- Caps are per permit; a total per agent across permits is still pending.
- Nothing forces an agent through permits yet; that is the gateway (day 3).

## [0.2.0] - 2026-12-21

### Security
- Replaced `eval()` in rule conditions with a whitelist evaluator
  (`safe_expr.py`). A malicious rule could previously escape the empty
  `__builtins__` sandbox and run system commands. Rules now only accept
  constants, context names, comparisons, logic, arithmetic, `rules.*`,
  dict `.get()`/indexing and whitelisted functions. Anything else blocks.
- Length and depth limits on conditions; `**` removed.

### Added
- `PolicyEngine.evaluate_action()`: general entry point for any agent
  (tools, HTTP, email, messages, model training), not only trading.
- `allowed_actions`: closed list; any other action is blocked.
- `action: "*"` rules that apply to every action (e.g. freeze an agent).
- Context validation: only plain types; reserved names cannot be
  overridden; malformed input is blocked.
- `policy_agents_example.yaml` with rules inspired by the EIM1 incident.
- Attack suite (`test_safe_expr.py`, incl. 20,000-case fuzz) and
  general-agent tests (`test_generic_actions.py`).

### Changed
- `AuditEntry.market_context` / `risk_state` are optional; new
  `created_at` and `context` fields. Trading behavior is unchanged.

## [0.1.0] - 2026-07-30

Initial public release.

### Added
- Fail-closed policy engine (`policy_engine.py`) — YAML-configured rules
  across three tiers (approve / log / block).
- Behavioral audit schema (`audit_schema.py`).
- Anonymization layer for sharing usage data (`anonymizer.py`).
- Aggregated dataset export to CSV/JSONL (`aggregated_dataset.py`).
- End-to-end example (`complete_flow.py`).
- Automated test suite (`test_policy_engine.py`), 9 tests, no external
  dependencies beyond `pyyaml`.
- `pip`-installable via `pyproject.toml`.
- `GETTING_STARTED.md` with a non-trading example.
- `SECURITY.md` vulnerability disclosure policy.

### Fixed (from internal audit before this release)
- Combined exposure check: a new order was checked in isolation against
  the contract cap, missing the case where existing open contracts plus
  a new order together exceed it.
- `increase_size` had the same gap for agents adding to an already-open
  position.
- Trading window check didn't support windows crossing midnight.
- SQL table name was interpolated without validation (allowlist added).
- Postgres connections had no timeout.
- Anthropic API calls had no retry for transient network errors.
