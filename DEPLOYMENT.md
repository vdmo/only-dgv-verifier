# Deploying the DGV Gate

This is the reference deployment: one gate, one Postgres, TLS in front,
OIDC-issued identity on the agent routes.

The automated tests cover the gate itself, not this deployment: treat the first real deploy as a test and record
what you find.

## Topology

```
client ──TLS──► nginx :443 ──► dgv-gate :7878 ──► postgres :5432
              (profile tls)    (127.0.0.1 only)   (internal network only)
```

The gate port binds to loopback. Postgres publishes nothing. The only public
surface is nginx on 443. The gate's Ed25519 receipt-signing key lives in the
`gate_data` volume (`/data/dgv_signing_key.hex`), created on first boot —
**back this file up; it is the receipt trust root.**

## Prerequisites

- Docker Engine 24+ with the compose plugin.
- A DNS name pointing at the host (TLS certificates need it).
- TLS keypair in `./certs/` as `fullchain.pem` + `privkey.pem`
  (certbot, your CA, or a cloud load balancer doing TLS instead — in that
  case drop the nginx profile and point the LB at `127.0.0.1:7878`).
- An OIDC issuer or JWKS endpoint that mints tokens for your agents.

## 1. Configure

```bash
cp .env.example .env
$EDITOR .env
```

Fill the REQUIRED block: `POSTGRES_PASSWORD`, `DGV_ADMIN_KEY`, and one
identity mode. Generate secrets with `openssl rand -hex 32`.

Identity modes (pick one):

| Mode | Variable | Use when |
|---|---|---|
| OIDC discovery | `DGV_OIDC_ISSUER` | Auth0, Entra ID, Keycloak, Google — anything with `/.well-known/openid-configuration` |
| Direct JWKS | `DGV_JWT_JWKS_URL` | Issuer has JWKS but nonstandard discovery |
| Pinned RS256 key | `DGV_JWT_PUBLIC_KEY` | Single issuer, manual rotation |
| HS256 secret | `DGV_JWT_SECRET` | **Dev only.** A shared secret is not agent identity. |

Set `DGV_JWT_ISSUER` and `DGV_JWT_AUDIENCE` alongside any mode. Logins tolerate 5 seconds of clock difference
(`DGV_JWT_LEEWAY_SECONDS`): keep server clocks in step. If a web page calls the gate, set `DGV_CORS_ORIGINS`;
by default no cross-origin access is allowed. When any JWT
variable is set, `/govern` and `/execute` require `Authorization: Bearer`
whose `sub` is the acting `agent_id`.

An agent's recent actions, evidence and delegations can be read with `X-Export-Key`, `X-Admin-Key`, or the login of
an agent that is a party to the record.

## 2. Bring it up

```bash
docker compose -f docker-compose.gate.yml up -d --build
# or, with TLS in front:
docker compose -f docker-compose.gate.yml --profile tls up -d --build
```

Startup checks:

```bash
docker compose -f docker-compose.gate.yml logs gate | head -20
curl -s http://127.0.0.1:7878/health          # expect {"status":"ok"}
curl -s https://gate.example.com/health       # through nginx, with TLS
```

In the logs you want to see: `jwt_auth_enabled` (with your mode) or
`jwt_auth_disabled`, `oidc_discovery` with the resolved `jwks_uri`, and no
`postgres` errors — migrations run at boot.

Then run the posture check — it exits non-zero unless the deployment is
actually production-shaped (JWT on, admin key enforced, fail-closed,
reachable evidence endpoints):

```bash
./deploy-check.sh https://gate.example.com "$DGV_ADMIN_KEY"
```

## 3. Provision agents

Agent registration is admin-gated (`X-Admin-Key`):

```bash
curl -X POST https://gate.example.com/agents/keys \
  -H "X-Admin-Key: $DGV_ADMIN_KEY" \
  -H 'content-type: application/json' \
  -d '{"agent_id":"crm:service:agent","public_key_hex":"<ed25519 hex>"}'
```

Retire a key with `DELETE /agents/keys/:agent_id` under the same header.

## 4. Point your agent at it

Send each proposed action to `/govern`, and run it only with the token that
returns, through `/execute`. See `openapi.yaml` and `dgv_sdk.py`.

## 5. Multi-node

`--profile replica` starts a second gate on the same Postgres. For real
multi-node:

- Point every node at the same Postgres (`DGV_DATABASE_URL`) — that is the
  shared consistency boundary.
- Set `DGV_PEERS` on each node to the others' base URLs, and
  `DGV_GOSSIP_KEYS` to each other's verifying keys (printed at startup as
  `Verifying key: <hex>`).
- Set `DGV_QUORUM_PEERS` to enable Quorum-enforced continuing authority at T₁
  (`/execute`). When an agent presents a token, the gate queries cluster peers;
  if an isolated node cannot reach the required quorum (`DGV_QUORUM_SIZE`), it
  fails closed and refuses execution.
- Set `DGV_ANTI_ENTROPY_SECS=30` to enable automated 16-bucket Merkle prefix tree
  reconciliation between peers, eliminating partition divergence automatically.
- A peer's confirmation counts only if its key is in `DGV_GOSSIP_KEYS`. With quorum peers and no listed keys,
  nothing is confirmed.
- `POST /revocations/reconcile` needs the `X-Admin-Key` header.
- `DGV_PARTITION_POLICY=fail_closed` is the default and the production
  answer — a node that cannot reach storage or quorum denies rather than guesses.

## Operations

| Task | How |
|---|---|
| Rotate admin key | Change `.env`, `up -d` — no data impact |
| Rotate signing key | Replace `/data/dgv_signing_key.hex`; old receipts no longer verify against the new key — archive the old public half in your audit records first |
| Rotate agent keys | `DELETE /admin/agents/keys/:id` then re-register; revocation propagates via shared store + gossip |
| Backup | `pg_dump` the `dgv_gate` DB **plus** the signing key file — receipts are worthless without both |
| Log head | Save `GET /decisions/head` regularly (for example hourly) **off the gate's machine**, and check exports against it with `--head`. It is the only way to show that the newest records were not removed |
| Observe | `GET /metrics` (Prometheus), `GET /revocations/digest` (divergence check across nodes), `DGV_LOG_FORMAT=json` logs |
| Upgrade | Back up the database, then `git pull && docker compose -f docker-compose.gate.yml up -d --build`. Migrations run at boot and add the `tool_circuits` table and two policy columns. Then save every policy that needs approvals again with `approvers` |
| Reopen a closed tool | It stays closed across restarts until the cooldown passes or an administrator resets it |

## Failure modes worth knowing

- **Postgres down, `fail_closed`**: gate boots degraded, denies `/govern`
  and `/execute`, retries migrations in the background, self-heals on
  reconnect. `/health` still answers.
- **OIDC discovery fails at boot**: the gate **refuses to start** — an
  explicitly configured issuer that cannot be discovered exits rather than
  run with identity verification silently off. Set `DGV_JWT_JWKS_URL` as a
  fallback if your IdP's discovery doc is flaky.
- **No `DGV_ADMIN_KEY`**: admin routes are refused (403). The compose file also refuses to start without it.
- **Outside checker unreachable**: requests are refused. Set `DGV_SEMANTIC_FAIL_CLOSED=0` only if you accept
  that they pass.
- **Rate limit or tool state cannot be read**: requests are refused.
- **Log cannot be written**: uses and approvals do not count and nothing is approved. A revocation still applies.
- **Receipt signature fails after redeploy**: the signing key did not
  persist — the `gate_data` volume was recreated. Restore from backup.

## Going public — what remains

Verified locally on a production-posture instance (real Postgres storage,
RS256 JWT with a pinned public key, admin key, `fail_closed`):
`deploy-check.sh` passes end to end, forged/missing/malformed tokens are
denied with signed DENY receipts, and `/verify/:run_id` re-derives stored
decision hashes. That is a posture proof on our machines — not a public
deployment. The remaining work, in order:

1. **Host.** A VM or container host with a public IP (GCP Compute Engine,
   Hetzner, any provider). Nothing in the gate requires a specific cloud.
2. **DNS.** An `A` record — e.g. `gate.<your-domain>` — pointing at the
   host. Certificates and OIDC discovery both depend on this resolving.
3. **TLS.** Real certificates — certbot/Let's Encrypt on the host, or the
   provider's managed certs. `nginx.conf` terminates TLS in front of the
   loopback-bound gate. Self-signed is a dev posture, not this.
4. **OIDC issuer.** A real issuer for `DGV_OIDC_ISSUER` — an IdP tenant
   (Auth0/Ory/Keycloak/Google) or a self-issued JWKS document hosted at
   `https://<your-domain>/.well-known/jwks.json` with `DGV_JWT_JWKS_URL`
   pinned at it. Your agent's token must be a token that issuer
   actually signed — its `sub` becomes the verified caller.
5. **Secrets.** Real values for `POSTGRES_PASSWORD`, `DGV_ADMIN_KEY`,
   `DGV_CORS_ORIGINS`; the `gate_data` volume persists the signing key —
   back it up with the database (receipts need both).
6. **Prove it.** `deploy-check.sh https://gate.<your-domain> <admin-key>`
   must exit 0. A deployment that fails it is not production, whatever
   the runbook says.
