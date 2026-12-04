# Changes

## 4 December 2026: newer bundled SQLite

| What was wrong | Now |
|---|---|
| The bundled SQLite was older than 3.54.0, which can return leftover memory when it opens a crafted database file and write-ahead-log pair ([RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)). It needs someone who can write the gate's database files. | The gate bundles SQLite 3.54.1 (`libsqlite3-sys` 0.40.0, `sqlx` 0.9.1). |

No database change and no setting change.

## 3 December 2026: first requests on a new SQLite database

| What was wrong | Now |
|---|---|
| On a new SQLite database, one of the first policy reads could fail inside the database driver, and the request was refused with `no_policy_for_tool_action` although the policy was stored. Nothing was approved that should not have been. A restart on the same database did not have the fault. | The tables are set up on connections of their own, which are closed before the gate starts serving. |

No database change and no setting change.

## 2 December 2026: signed log head, dependency updates, weekly dependency audit

| What was missing | Now |
|---|---|
| Removing the newest records from the log could not be detected: the chain stays valid. | `GET /decisions/head` returns the log's count and newest hash, signed by the gate. Save it off the gate's machine; `scripts/verify_decision_chain.py --head` and `dgv-gate replay --head` then show that nothing up to that moment was removed. |

| Locked dependencies had advisories: `h2` (HTTP/2 empty DATA frames), `tokio`, `ctutils`, `chacha20`. | Updated to patched versions (`Cargo.lock` only). |
| Nothing checked dependencies against known advisories. | A weekly `cargo audit` runs on GitHub (`security-audit.yml`). `native/.cargo/audit.toml` lists the advisories reviewed and judged not to affect the gate, each with the reason. One is open on purpose: `libsqlite3-sys` (SQLite returns stale memory when a crafted database and write-ahead-log pair is opened, local attack), which needs `sqlx` upgraded. |

If you implement the `Storage` trait yourself, add `log_head`. No database change.

## 2 December 2026: parallel requests, approvals, policy changes, logging. Upgrade now

**Affected:** gates built from commit `21c1a19` or earlier.

**The database changes:** the gate adds a `tool_circuits` table and two policy columns at start-up. Back up the database
first.

| What could happen before | Now |
|---|---|
| On SQLite, requests arriving together were not all recorded: some refusals were missing from the log and some allowed requests were refused. | Every decision is recorded. |
| On SQLite, the rate limit could be passed by sending requests together. | The limit holds. A limit of 0 allows none. |
| A deferred request whose request id had been used before was not recorded. | Recorded under the gate's own identifier. |
| A token approved before a policy change still ran. | Refused: `policy_changed_since_approval`. Saving the same rules again keeps approvals. |
| Any signed-in agent could approve. | Only identities the policy lists: `403 approver_not_listed`. |
| The budget was checked only against the declared amount. | A policy may name the detail holding the amount; it must be there and match. |
| A delegated action could leave a detail out. | Every detail must be kept; a list may only lose whole entries. |
| Anyone could read policy rules. | Needs the export or admin key. |
| An unreachable outside checker was skipped, and values such as `yes` were silently ignored. | It refuses unless `DGV_SEMANTIC_FAIL_CLOSED=0`. Unknown values stop the start. |
| If requests could not be counted, the rate limit was skipped. | Refused. |
| Cross-origin requests were allowed from anywhere. | Allowed only from `DGV_CORS_ORIGINS`. |
| Expired logins were accepted for up to a minute. | Five seconds (`DGV_JWT_LEEWAY_SECONDS`). |
| A closed tool reopened on restart, and earlier approvals for it still ran. | It stays closed and runs nothing until the cooldown passes or an administrator resets it. |
| Approvals, uses and revocations were not in the decision log. | Recorded as `EVENT` records, including refused uses and approvals. A use or approval that cannot be recorded does not count. |
| A request whose action details were a list, text or number was approved. | Refused: `400 params_must_be_an_object`. |
| Reading the exported log a page at a time (`after`, `next_after`) could skip records made in the same millisecond. | A page ends only after the last millisecond it reaches, so it can hold slightly more than `limit` records. |

### Changes your code and setup may need

- Save every policy that requires approvals again, with `approvers` listing at least as many identities as
  `min_approvals`. Until then it approves nothing (`approvers_not_listed`).
- `/policies/load-file` cannot set approvals or approvers.
- Send the export or admin key to read `/policies/...`.
- Set `DGV_CORS_ORIGINS` if a web page calls the gate. `*` restores the old behaviour.
- Delegate with every detail present.
- If you rely on an outside checker being optional, set `DGV_SEMANTIC_FAIL_CLOSED=0`.
- Anything that reads the exported log must accept records whose `gate_state` is `EVENT`.
- The export returns 500 records by default (`limit`, up to 2000). Read longer logs with `next_after`.
- Keep login lifetimes and server clocks in step.
- Approvals not yet used at the moment of upgrade are refused; request them again.
- If you implement the `Storage` trait yourself, add `get_decision_issued_at`, `save_tool_circuit` and
  `list_tool_circuits`, and store `approvers` and `amount_param`.
- Delegations recorded before 1 December 2026 still fail offline verification.


## 1 December 2026: revocation, approvals, read access, evidence, logins, delegation records. Upgrade now

**Affected:** gates built from commit `0ca1899` or earlier.

Rebuild from the current `main`, then replace the running container
(`docker compose -f docker-compose.gate.yml up -d --build gate`), or restart the gate if you run it without Docker.
Read "Changes your code and setup may need" first. No database migration is needed. **Coming from `c948d20` or
earlier, you must also save your policies again:** see the 30 November fourth round below.

| What could happen before | Now |
|---|---|
| Anyone who could reach the gate, with no key or login, could revoke any agent by asking the gate to reconcile with a server of their choosing. The gate connected to whatever address was given. | `POST /revocations/reconcile` needs the admin key. |
| A revoked identity could still approve, and an approval counted after its approver was revoked. | Refused: `403 approver_revoked`. Approvers are checked again when the action runs. |
| With quorum peers set and no `DGV_GOSSIP_KEYS`, a confirmation signed by any key counted. | Only a listed key counts. |
| A revocation record sent with a quorum answer was stored even if it named a different agent. | Stored only if it names the agent asked about. |
| Anyone, without any credential, could read an agent's recent actions, filed evidence including its contents, and who had delegated to whom. | Needs the export or admin key, or the login of an agent that is a party to the record. |
| A signed-in agent could make the evidence check connect to the gate's own machine, and the check followed redirects. | Only public addresses are fetched, without redirects or proxy. The check is limited to the evidence's owner or a key holder. |
| With an issuer or audience configured, a login that left it out was accepted. | Both are required when configured. |
| After any delegation, the exported log failed offline verification and replay. | Delegations are hashed and signed like other decisions. |
| Another signed-in agent that learned a deferred request's identifier could have it decided, and receive the answer. | Only the requester can: `403 requester_mismatch`. |
| A whole number beyond 64 bits was rounded, so an approval for one value also covered its neighbours. | Refused: `number_not_exact`. |

### If you cannot upgrade yet

Block `POST /revocations/reconcile` and requests to `/session/`, `/evidence/` and `/delegations/` at your proxy or
firewall (this also stops agents filing evidence), and set `DGV_GOSSIP_KEYS` if you use quorum peers. These
workarounds follow from the code and have not been tested.

### Changes your code and setup may need

- **Quorum:** list every peer's verifying key in `DGV_GOSSIP_KEYS`. Without it no peer answer counts, so requests that
  need a quorum are deferred or refused.
- **Reconciliation:** send `X-Admin-Key` with `POST /revocations/reconcile`.
- **Reading records:** `GET /session/{agent}`, `GET /evidence/artifacts...` and `GET /delegations/{token}` need
  `X-Export-Key`, `X-Admin-Key`, or the login of a party. A signed-in agent's evidence list holds only its own items.
  Agents that read each other's evidence need a key.
- **Evidence checks:** references to private or internal addresses are refused
  (`content_ref_address_not_allowed`). Check those yourself.
- **Logins:** if `DGV_JWT_ISSUER`, `DGV_JWT_AUDIENCE` or OIDC discovery is in use, every login must carry the matching
  `iss` and `aud`.
- **Numbers:** send whole numbers beyond 64 bits, and decimals beyond 9007199254740991 either side of zero, as text.
  This includes values written like `1e20`.
- If you implement the `Storage` trait yourself, add `list_approvers`.

### Limits

- Delegations recorded before the upgrade stay in the log and still fail verification.
- Decimals with very many digits are still rounded.
- Reconciliation trusts unsigned records from the peers the administrator configures or names.
- Cross-origin requests are allowed unless `DGV_CORS_ORIGINS` is set.

The new checks are in `test_evidence_registration.py`, `test_quorum_revoked_without_record.py`,
`test_revocation_quorum.py` and the gate's `gap_checks` unit tests.

## 30 November 2026, fourth round: tenants, stored policies, tool reports. Upgrade, then save your policies again

> **After upgrading, the gate approves nothing until each policy has been saved again.** Policies saved by an older
> gate are refused with `policy_signature_invalid`. Plan for this before you restart a gate that is in use.

**Affected:** gates built from commit `c948d20` or earlier.

### How to upgrade

1. **Before upgrading, write down every policy you use**, including its script, `min_approvals` and
   `min_justification_length`. `GET /policies/{tool}/{action}` returns a global policy. Take tenant policies from your
   own source.
2. Rebuild from the current `main`, then replace the running container
   (`docker compose -f docker-compose.gate.yml up -d --build gate`), or restart the gate if you run it without Docker.
3. Save each policy again with the new gate: `POST /policies`, or `POST /tenant/{tenant_id}/policies` for a tenant.
   Include its approval and justification requirements.
4. Check with a test request that approvals work again.

`POST /policies/load-file` also signs correctly, but it saves every policy with **no approval or justification
requirement**. Do not use it for policies that have one. Rolling back to a version saved before the upgrade gives a
policy that is refused.

### What changed

| What could happen before | Now |
|---|---|
| A request chose its own tenant, or left it out, so an agent could be judged by more lenient rules than its own. | The tenant comes from the signed login's `tenant_id` claim. A request naming a different one is refused: `tenant_mismatch`. |
| Someone able to write to the database could remove a policy's signature, lower its approval or justification requirement, or copy in rules signed for something else, and the gate still approved. | The signature covers the tenant, tool, action, rules and both requirements. Unsigned or altered policies are refused. |
| Any signed-in agent could report failures for a tool and block it for everyone. | An agent can report only on a run it has just made: `403 no_run_to_report` otherwise. |

### Changes your code and setup may need

- If you use tenants with logins, your login provider must put `tenant_id` in the token. A login without it can no
  longer name a tenant, and gets the global rules.
- Report a tool's outcome as the agent that ran it, once per run, within 10 minutes. The gate keeps this in memory:
  send the report to the same running instance. A restart forgets unreported runs.

### Limits

An agent that does use a tool can still block it with false failure reports about its own runs. The signature does not
stop someone with database access from switching an older signed policy back on, or from removing a tenant policy so
that the global one applies.

The new test is `test_tenant_policy_health.py`.

## 30 November 2026, third round: evidence registration. Upgrade now

**Affected:** gates built from commit `83eccce` or earlier. Rebuild from the current `main`, then replace the running
container (`docker compose -f docker-compose.gate.yml up -d --build gate`), or restart the gate if you run it without
Docker. No database migration or policy change is needed.

| What could happen before | Now |
|---|---|
| A signed-in agent could register evidence under another agent's name. | Refused: `403 registered_by_mismatch`. |
| A signed-in agent could register again under an existing artifact id and replace what was there, including another agent's evidence. | Refused: `409 artifact_already_registered`. |

**Check evidence you already hold.** For artifacts registered before the upgrade, the recorded name and content may
not be what the original registrant stored. Compare them with your own copies if you rely on them.

**Changes your code may need**

- With logins configured, leave `registered_by` out or set it to the signed-in agent. When it is left out, that agent
  is now recorded (before, `anonymous`).
- Register changed content under a new artifact id.
- If you implement the `Storage` trait yourself, add `insert_evidence_artifact`.

The new test is `test_evidence_registration.py`.

## 30 November 2026, second round: authority fixes. Upgrade now

**Affected:** gates built from commit `aa24068` or earlier, including those that already took the first round of fixes
below. Rebuild from the current `main`, then replace the running container
(`docker compose -f docker-compose.gate.yml up -d --build gate`), or restart the gate if you run it without Docker.
No database migration or policy change is needed.

| What could happen before | Now |
|---|---|
| A signed-in agent could run another agent's token, by naming that agent in `/execute` while using its own login. It needed the token and the action's details. | Refused: `403 executor_identity_mismatch`. |
| The agent that asked for an action could approve it, and that approval counted. | Refused: `403 self_approval_not_allowed`. This covers the token's holder and every agent it was delegated from. |
| After delegating, the delegator could still use the token, and could delegate it again, so one approval could run several times. | Delegating uses up the token. |
| A delegation could repeat a list entry, or be checked against another request's details and pass on more than the token held. | Each list entry needs its own entry in the parent. A delegation is checked against its own token's record. |
| If a decision could not be saved, the gate still approved it and the action ran. If a token could not be saved, the gate still answered that it was approved. | Refused: `503` with `decision_not_recorded` or `token_not_stored`. |

**Changes your code may need**

- Whatever calls `/execute` must sign in as the agent named in `executor_id`. A service that runs tokens for other
  agents will be refused.
- An agent that delegates a token can no longer run it, and cannot delegate it to a second agent. Ask for a separate
  approval for each.
- Treat any `503` from `/govern`, `/delegate`, `/approve` or `/execute` as a refusal.
- If you implement the `Storage` trait yourself, add `get_decision_by_hash`.

`DGV_PARTITION_POLICY=fail_open`, for development only, still approves requests that cannot be saved.

The gate has no list of approvers and cannot tell a person from an agent: any other signed-in identity can approve.

The new tests are in `test_authority_checks.py`. Their fault tests use SQLite.

## Container health check

The gate image did not include `curl`, so Docker's health check could not succeed, and it always asked on port 7878.
The image now includes `curl` and asks on the port in `DGV_LISTEN_ADDR`.

## 30 November 2026: security fixes. Upgrade now

**Affected:** gates built from commit `cc2561a` or earlier. Rebuild from the current `main`, then replace the running
container (`docker compose -f docker-compose.gate.yml up -d --build gate`), or restart the gate if you run it without
Docker. Restarting an old container keeps the old code. No database migration or policy change is needed.

| What could happen before | Now |
|---|---|
| If the database failed to record that an approval token was used, `/execute` still allowed the action, and the token stayed usable. | Refused: `503 token_use_not_recorded`. |
| If a parent record of a delegated token could not be read, the gate stopped checking whether earlier agents were revoked, and allowed the action. | Refused: `503 delegation_chain_unverifiable`. |
| With `DGV_MAX_DELEGATION_DEPTH` above 8 (the default is 3), revocation was not checked beyond eight steps. | Every ancestor is checked. |
| With several quorum peers, `/resolve` answered even if it could not record the resolution, and simultaneous calls for one deferred request could each succeed. | One call resolves it. Others get `409 already_resolved`, or `503 resolve_not_recorded` if it cannot be recorded. |

Clients should treat any `503` from `/execute` or `/resolve` as "do not run the action".

The new tests are `test_token_record.py`, `test_delegation_chain_record.py` and `test_resolve_once.py`. They inject
faults into a SQLite database; they have not been run as fault tests against Postgres.

To report a security problem, see [SECURITY.md](SECURITY.md).
