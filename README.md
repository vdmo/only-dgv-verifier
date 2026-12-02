# DGV gate

A gate that sits between an AI agent and the actions it wants to take.

The agent **proposes** an action. The gate **allows or refuses** it against a stored policy and **signs a record** of
the decision. An allowed action gets a **single-use token**, valid for five minutes, that must be presented when the
action runs.

> **Status: early software.** It has automated tests. It has had no independent security review. Read
> [Limits](#limits) before relying on it.

> **Security fixes, 2 December 2026.** If you run a gate built from `21c1a19` or earlier, upgrade now. Back up the database first, then **save every policy that needs approvals again, with its `approvers`**. See [CHANGELOG.md](CHANGELOG.md).

> **Security fixes, 1 December 2026.** If you run a gate built from `0ca1899` or earlier, upgrade now. Some settings and client code need to change, and from `c948d20` or earlier you must also **save your policies again**. See [CHANGELOG.md](CHANGELOG.md).

## How it works

```text
agent ── propose ──▶ gate ── policy ──▶ ALLOW + token ──▶ execute (once) ──▶ receipt
                      │
                      └──────────────▶ refused, with reasons

every decision is signed ──▶ export ──▶ replay offline
```

## What it does

- **Closed by default:** no policy means no approval; no admin key or login setup means those routes are refused.
- **Policies** written in a small rule language, with versions, rollback and per-tenant overrides. With logins, the tenant comes from the
  login's `tenant_id` claim.
- **Offline policy tests:** `dgv-gate check` tells you what a policy would allow before you deploy it.
- **Signed decisions** that can be verified, exported and re-run with `dgv-gate replay`.
- **Single-use tokens** bound to the tool, action and parameters.
- **Delegation:** a token can be handed on with equal or narrower authority. Handing it on uses it up.
- **Approvals** before an action runs, only by the identities the policy lists (`approvers`). The requester cannot
  approve its own request. The gate cannot tell a person from an agent: list the identities you trust.
- **Amount field:** a policy may name the detail that holds the amount (`amount_param`); the gate then checks it
  matches the declared amount.
- **Revocation** of an actor, including across several gates.
- **Logins** with JWT (shared secret, RSA key, JWKS or OpenID Connect discovery).
- **Rate limits and circuit breakers** to stop runaway agents. A closed tool stays closed after a restart and holds
  back approvals given earlier.
- **Storage** in SQLite or Postgres.

## Quick start

You need a stable Rust toolchain and Python 3.10 or newer. Commands are for Linux or macOS.

**1. Build the gate**

```bash
cd native
cargo build --release --locked -p dgv-gate
cd ..
```

**2. Test the example policies, without starting anything**

```bash
native/target/release/dgv-gate check examples/policy_cases.json
```

**3. Start a development gate**

```bash
DGV_ADMIN_KEY=dev-admin-key DGV_ALLOW_UNAUTHENTICATED=1 native/target/release/dgv-gate
```

It listens on `127.0.0.1:7878` and stores data in SQLite. `DGV_ALLOW_UNAUTHENTICATED=1` lets any caller claim to be
any agent: **use it only on your own machine.**

**4. In a second terminal, walk through a decision**

```bash
python examples/quickstart.py
```

It stores a payment policy, then shows an allowed payment run once, a reused token refused, an over-budget payment
refused, an action without a policy refused, and the recorded decision verified.

## Using it from Python

```python
from dgv_sdk import GateClient

gate = GateClient("http://127.0.0.1:7878", admin_key="dev-admin-key")
gate.store_policy("payments", "pay", "harmony(1e-12)\nbudget_limit(100)\nresidual()")

decision = gate.govern(agent_id="demo-agent", workflow="invoices", tool="payments", action="pay",
                       params={"amount": 50}, justification="invoice 1", risk_level="50")
if decision.gate_state == "ALLOW":
    result = gate.execute(decision.token_id, "demo-agent", "payments", "pay", {"amount": 50})
```

The gate decides and records; **your code must refuse to act without a successful `execute`.** `dgv_langchain.py` and
`dgv_crewai.py` wrap tools in those frameworks.

## Main settings

| Variable | Purpose | Default |
|---|---|---|
| `DGV_LISTEN_ADDR` | Address to listen on | `127.0.0.1:7878` |
| `DGV_STORAGE` | `sqlite` or `postgres` | `sqlite` |
| `DGV_DATABASE_URL` | Database location | a local SQLite file |
| `DGV_SIGNING_KEY` | File holding the gate's signing key; back it up | `dgv_signing_key.hex` |
| `DGV_ADMIN_KEY` | Required for admin routes (`X-Admin-Key` header) | unset: admin routes closed |
| `DGV_OIDC_ISSUER` or `DGV_JWT_*` | How agents sign in | unset: agent routes closed |
| `DGV_CORS_ORIGINS` | Web origins allowed to call the gate (`*` allows all) | unset: none |
| `DGV_SEMANTIC_VERIFIER_URL` | Outside checker for justifications | unset: off |
| `DGV_SEMANTIC_FAIL_CLOSED` | `0` lets requests through when the checker cannot be reached; `1`/`true` or unset refuses; any other value stops the start | refuse |
| `DGV_JWT_LEEWAY_SECONDS` | Clock difference tolerated on logins | `5` |

See `.env.example` for the rest, `openapi.yaml` for the HTTP API and `DEPLOYMENT.md` for Postgres and TLS.

## What is in this repository

| Path | What it is |
|---|---|
| `native/dgv-gate` | The gate: HTTP server, `check` and `replay` |
| `native/only-lang` and the `only-*` crates | Policy language and the parts it uses |
| `native/dgv-storage` | SQLite and Postgres storage |
| `dgv_sdk.py`, `dgv_langchain.py`, `dgv_crewai.py` | Python client and adapters |
| `test_*.py`, `run_tests.py` | Gate tests; see `TESTING.md` |

## Gate defaults: closed unless configured

| Missing | What the gate does | Development-only switch |
|---|---|---|
| a policy for the tool and action (or the lookup fails) | denies it (`no_policy_for_tool_action`, `policy_lookup_failed`) | `DGV_ALLOW_UNPOLICIED=1` |
| `DGV_ADMIN_KEY` | refuses every admin route: policies, keys, revocations, rate limit (403) | `DGV_ALLOW_OPEN_ADMIN=1` |
| login setup (`DGV_JWT_*` or `DGV_OIDC_ISSUER`) | refuses `/govern`, `/execute`, `/approve`, `/delegate`, `/resolve`, `/tool-health/report`, evidence registration and evidence checks (401) | `DGV_ALLOW_UNAUTHENTICATED=1` |

A switch counts only when it is exactly `1`, and never overrides a configured admin key or login.

**Upgrading:** earlier gates were open in all three cases. Set the admin key, configure logins and store a policy for every action agents are meant to perform **before** upgrading. Demos and scripts that relied on the old behaviour are now refused.

## Testing policies

```
dgv-gate check examples/policy_cases.json
```

The file holds `policies` (the same fields as `POST /policies`) and `cases`: each a request and the verdict it must get
(`expect`: `ALLOW`, `DENY` or `SILENCE`; optionally `reason_contains`). It runs offline, with the function that replays
live decisions. Exit status 0 means every case holds, 1 that one does not, 2 that the file cannot be used.

- A case that should not be approved but is approved is a **false allow**. It always fails the run.
- Another wrong result can carry `"known_failure": "why"`. It is listed on every run without failing it. Once the case
  passes, the run fails until the mark is removed.
- Not checked: logins, rate limits, circuit breakers, quorum deferrals, outside verifiers, tenant policies and
  approvals.

**Approvals.** A policy that needs approvals lists who may give them:

```json
{"tool": "payments", "action": "pay", "script": "...", "min_approvals": 2,
 "approvers": ["alice", "bob", "carol"], "amount_param": "amount"}
```

- Saving needs at least as many distinct approvers as `min_approvals` (otherwise `400`). An approval from anyone
  else is refused (`403 approver_not_listed`). A policy saved without approvers that needs approvals approves
  nothing (`approvers_not_listed`).
- Changing a policy's rules, required approvals, approvers or justification length cancels approvals not yet used
  (`policy_changed_since_approval`), delegated tokens included. Saving the same rules again does not.
- With `amount_param`, the detail it names must be present and equal the declared amount (`amount_missing`,
  `amount_mismatch`). Without it, only the declared amount is checked.
- A delegated action must keep every detail of the original. A list may only lose whole entries.
- `/policies/load-file` cannot set approvals or approvers; use `POST /policies`.

**Limits and escalation.** A script that passes is still refused when it ran one of these:

| Command | The gate refuses when |
|---|---|
| `budget_limit(L)`, `max_exposure(L)` | `risk_level` is over `L`, or is not a number of 0 or more. A repeated command: the last one run counts |
| `escalate("why")` | always: nothing in the gate can grant the escalation |
| `volatility_limit`, `time_window` | always: the gate has no input to check them against. `check` warns about them |

Inside `if_greater_than`, they apply only when the condition holds. **Earlier gates accepted all five and refused
nothing**, so policies using them now refuse requests they used to approve: run your cases before upgrading. Without a
limit command, a `risk_level` that is not a number is still judged as 1000.

**No files.** A script holding `import` or `report_to` anywhere is refused (`file_access_not_allowed`) before any
of it runs: in the gate, `check` and `replay`. Earlier versions let a
stored script overwrite files and return parts of files it read. A Rust program that trusts its script as much as itself
can call `only_lang::evaluate_script_allowing_files`.

## Replaying decisions

Each recorded decision stores its inputs with a gate signature. `GET /verify/:run_id` reports `basis_verified`, and shows the inputs (`basis`) only with export or admin access.

```
dgv-gate replay export.json --gate-key HEX [--strict]
```

`export.json` is what `GET /decisions/export` returns, without `redact`. Offline, it checks every hash and signature and **runs each policy decision again** on the recorded inputs. Pin the gate key from a source you trust.

- Replay shows the verdict follows from the recorded inputs, not that the inputs were true. Revocation, an outside verifier's answer, a failed policy lookup and an invalid policy signature are taken as recorded.
- Refusals before evaluation (identity, rate limit, circuit breaker), deferrals and delegations are signature-checked only. A repeated "still deferred" answer from `/resolve` is not recorded.
- Records made before inputs were recorded have none; they are counted, not failed. **So is a record whose inputs were
  deleted.** `--strict` fails the run for them.
- A record missing from the export altogether is not detected, unless you saved a **log head** from before it was
  removed (below).
- Requests refused for a missing login are not recorded.
- Each record names the gate build that decided it: the version and a fingerprint of the evaluating source and locked
  dependencies. A different build could judge differently, so replay warns, and `--strict` fails. The fingerprint does
  not cover the compiler or build options, and changes with any edit to the gate, so it errs towards warning.

## Saving a log head

`GET /decisions/head` (export or admin key) returns where the log stands: how many records it holds and the hash of
the newest, signed by the gate. Save it **somewhere the gate's database cannot reach**: another machine, a ticket,
write-once storage.

```bash
curl -s -H "X-Export-Key: $KEY" https://gate.example.com/decisions/head > head-$(date +%Y%m%d-%H%M).json
```

Later, check an export against it:

```bash
python scripts/verify_decision_chain.py export.json --head head.json
dgv-gate replay export.json --gate-key HEX --head head.json
```

Both confirm the head is signed by the gate's key, and that the export still holds the head's newest record at the
position the head counted. That shows **nothing up to the moment the head was taken was removed**, including the
newest record, which the hash chain alone cannot show. Records made after the head are not covered, so save a head
regularly. A head proves nothing about a log you never saved a head for.

## Limits

- No independent security or cryptography review.
- The gate cannot stop code that acts without asking it. Put it where the action can only happen through it.
- The gate cannot tell a person from an agent: it trusts the identities a policy lists as approvers.
- Approvals, uses and revocations are in the log as `EVENT` records. Past 600 early refusals a minute
  (`DGV_EARLY_DENIAL_LOG_MAX_PER_MIN`) the rest are not recorded one by one; the log says how many were left out.
- A decision record shows what the gate was told and decided, not that what it was told was true.
- Tests do not cover every setting or deployment; see `TESTING.md`.

## Tests

```bash
cd native
cargo test --release --locked -p dgv-gate -p dgv-storage -p only-lang -p only-quorum-core -p only-delegation-core --lib --bins --tests
cd ..
pip install "cryptography>=50"
python run_tests.py
```

## Security

Please report vulnerabilities privately to **security@vdmo.live**. See [SECURITY.md](SECURITY.md).

## Licence

Copyright 2026 Grigori Korotkikh. Licensed under the [Apache License 2.0](LICENSE).
