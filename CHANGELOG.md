# Changes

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
