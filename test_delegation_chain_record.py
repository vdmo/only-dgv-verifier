#!/usr/bin/env python3
"""A delegated token runs only if every agent above it can be checked for revocation.

    cargo build -p dgv-gate    (in native/)
    python test_delegation_chain_record.py
"""

import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dgv_sdk import GateClient, GateError
from gate_testlib import gate_bin, sqlite_url

ADMIN = "delegation-chain-test-admin"
failures = []


def expect(name, condition, detail=""):
    print("ok  " if condition else "FAIL", name, "" if condition else detail)
    if not condition:
        failures.append(name)


with tempfile.TemporaryDirectory() as work:
    database = os.path.join(work, "chain.db")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_ALLOW_UNAUTHENTICATED": "1",
                "DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(database),
                "DGV_SIGNING_KEY": os.path.join(work, "signing.key"), "DGV_MAX_DELEGATION_DEPTH": "12"})
    gate = subprocess.Popen([gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        client = GateClient(f"http://127.0.0.1:{port}", admin_key=ADMIN)
        for _ in range(80):
            try:
                client.store_policy("payments", "pay", "harmony(1e-12)\nbudget_limit(100)\nresidual()")
                break
            except OSError:
                time.sleep(0.25)
        params = {"invoice": "synthetic-1"}

        def chain(hops):
            """[(agent, token_id)] from the first agent's own token down `hops` delegations."""
            def new_agent():
                key = Ed25519PrivateKey.generate()
                seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                         serialization.NoEncryption()).hex()
                public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
                name = "agent-" + uuid.uuid4().hex[:10]
                client.register_agent_key(name, public)
                return name, seed

            agent, seed = new_agent()
            decision = client.govern(agent_id=agent, workflow=uuid.uuid4().hex, tool="payments", action="pay",
                                     params=params, justification="synthetic invoice for a delegation test",
                                     risk_level="50")
            token, expires = decision.token_id, decision.auth_token["expires_unix_ms"]
            links = [(agent, token)]
            for _ in range(hops):
                child, child_seed = new_agent()
                token = client.delegate(token, agent, child, seed, params, expires)["child_token_id"]
                agent, seed = child, child_seed
                links.append((agent, token))
            return links

        def use(link):
            """(ran, reason)"""
            try:
                result = client.execute(link[1], link[0], "payments", "pay", params)
                return result.allowed, result.deny_reason or ""
            except GateError as error:
                return False, error.body.get("deny_reason") or ""

        intact = chain(2)
        expect("an intact delegated token runs", use(intact[-1])[0])

        revoked = chain(2)
        client.revoke(revoked[0][0], "synthetic revocation")
        ran, reason = use(revoked[-1])
        expect("revoking the first agent stops the delegated token", not ran and "revoked" in reason, reason)

        broken = chain(1)
        client.revoke(broken[0][0], "synthetic revocation")
        db = sqlite3.connect(database, timeout=10)
        with db:
            removed = db.execute("DELETE FROM tokens WHERE token_id = ?", (broken[0][1],)).rowcount
        db.close()
        expect("the parent record was removed", removed == 1)
        ran, reason = use(broken[-1])
        expect("if a parent record cannot be read, nothing runs",
               not ran and "delegation_chain_unverifiable" in reason, f"ran={ran} {reason}")

        long_chain = chain(10)
        client.revoke(long_chain[0][0], "synthetic revocation")
        ran, reason = use(long_chain[-1])
        expect("revocation reaches the end of a ten-step chain", not ran and "revoked" in reason, f"ran={ran} {reason}")

        long_intact = chain(10)
        expect("an intact ten-step chain still runs", use(long_intact[-1])[0])
    finally:
        gate.terminate()
        gate.wait(timeout=10)

sys.exit(1 if failures else 0)
