#!/usr/bin/env python3
"""Nothing runs unless the gate can record that the approval token was used.

A trigger makes the database refuse the update, as a full disk or a lock timeout would. SQLite only.

    cargo build -p dgv-gate    (in native/)
    python test_token_record.py
"""

import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from dgv_sdk import GateClient, GateError
from gate_testlib import gate_bin, sqlite_url

ADMIN = "token-record-test-admin"
failures = []


def expect(name, condition):
    print("ok  " if condition else "FAIL", name)
    if not condition:
        failures.append(name)


def sql(path, statement):
    db = sqlite3.connect(path, timeout=10)
    with db:
        db.execute(statement)
    db.close()


with tempfile.TemporaryDirectory() as work:
    database = os.path.join(work, "fault.db")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_ALLOW_UNAUTHENTICATED": "1",
                "DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(database),
                "DGV_SIGNING_KEY": os.path.join(work, "signing.key")})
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
        decision = client.govern(agent_id="demo-agent", workflow="fault", tool="payments", action="pay", params=params,
                                 justification="synthetic invoice for a fault test", risk_level="50")
        expect("the request is approved", bool(decision.allowed and decision.token_id))

        def use():
            """(ran, reason)"""
            try:
                result = client.execute(decision.token_id, "demo-agent", "payments", "pay", params)
                return result.allowed, result.deny_reason
            except GateError as error:
                return False, error.body.get("deny_reason")

        sql(database, "CREATE TRIGGER fault BEFORE UPDATE ON tokens BEGIN SELECT RAISE(ABORT, 'injected'); END")
        for attempt in (1, 2):
            ran, reason = use()
            expect(f"attempt {attempt} while use cannot be recorded is refused", not ran and reason == "token_use_not_recorded")
        sql(database, "DROP TRIGGER fault")
        expect("after recovery the unused token runs once", use()[0])
        expect("and only once", use() == (False, "token_already_consumed"))
    finally:
        gate.terminate()
        gate.wait(timeout=10)

sys.exit(1 if failures else 0)
