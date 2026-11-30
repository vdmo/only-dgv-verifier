# Changes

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
