#!/usr/bin/env python3
"""Which tenant rules apply, whether a stored policy can be altered, and who may report on a tool.

    cargo build -p dgv-gate    (in native/)
    python test_tenant_policy_health.py
"""

import base64
import hashlib
import hmac
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from gate_testlib import gate_bin, sqlite_url

ADMIN = "tenant-test-admin"
SECRET = "tenant-test-shared-secret-not-for-real-use"
failures = []


def expect(name, condition, detail=""):
    print("ok  " if condition else "FAIL", name, "" if condition else str(detail)[:300])
    if not condition:
        failures.append(name)


def login(agent, tenant=None):
    def part(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    claims = {"sub": agent, "exp": int(time.time()) + 600, **({"tenant_id": tenant} if tenant else {})}
    head = part(b'{"alg":"HS256","typ":"JWT"}') + "." + part(json.dumps(claims).encode())
    return head + "." + part(hmac.new(SECRET.encode(), head.encode(), hashlib.sha256).digest())


with tempfile.TemporaryDirectory() as work:
    database = os.path.join(work, "tenant.db")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_JWT_SECRET": SECRET,
                "DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(database),
                "DGV_SIGNING_KEY": os.path.join(work, "signing.key")})
    gate = subprocess.Popen([gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)

    def call(path, body, agent=None, tenant=None, admin=False):
        headers = {"Content-Type": "application/json"}
        if agent:
            headers["Authorization"] = "Bearer " + login(agent, tenant)
        if admin:
            headers["X-Admin-Key"] = ADMIN
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method="POST", headers=headers,
                                         data=json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                return error.code, json.loads(raw)
            except ValueError:
                return error.code, {"raw": raw.decode(errors="replace")}

    def sql(statement, *values):
        db = sqlite3.connect(database, timeout=10)
        with db:
            rows = db.execute(statement, values).fetchall()
        db.close()
        return rows

    params = {"ref": "r1"}

    def rules(limit):
        return f"harmony(1e-12)\nbudget_limit({limit})\nresidual()"

    def propose(agent="worker", amount="5", member=None, named=None, action="pay"):
        body = {"request_id": uuid.uuid4().hex, "agent_id": agent, "workflow": uuid.uuid4().hex, "tool": "payments",
                "action": action, "params": params, "identity": {}, "risk_level": amount,
                "justification": "synthetic invoice for a tenant test"}
        if named:
            body["tenant_id"] = named
        decision = call("/govern", body, agent, member)[1].get("decision", {})
        token = (decision.get("auth_token") or {}).get("token_id")
        return decision.get("gate_state"), decision.get("reason_codes", []), token

    try:
        policy = {"tool": "payments", "action": "pay", "script": rules(100), "min_justification_length": 10}
        for _ in range(80):
            try:
                call("/policies", policy, admin=True)
                break
            except OSError:
                time.sleep(0.25)
        call("/tenant/strict/policies", {**policy, "script": rules(10)}, admin=True)
        call("/tenant/lax/policies", {**policy, "script": rules(100000)}, admin=True)

        # ── tenants ──
        expect("a member is judged by its tenant's rules", propose(member="strict")[0] == "ALLOW"
               and propose(amount="50", member="strict")[0] == "DENY")
        expect("it may name its own tenant", propose(member="strict", named="strict")[0] == "ALLOW")
        for named in ("lax", "invented"):
            state, reasons, token = propose(amount="50", member="strict", named=named)
            expect(f"it cannot name the tenant {named}", not token and "tenant_mismatch" in reasons, (state, reasons))
        expect("leaving the tenant out changes nothing", propose(amount="50", member="strict")[2] is None)
        state, reasons, token = propose(amount="5000", named="lax")
        expect("a login without a tenant cannot name one", not token and "tenant_mismatch" in reasons, (state, reasons))
        expect("a login without a tenant gets the global rules",
               propose(amount="50")[0] == "ALLOW" and propose(amount="500")[0] == "DENY")
        expect("a lax member gets the lax rules", propose(amount="5000", member="lax")[0] == "ALLOW")

        # ── stored policies ──
        where = "WHERE tool = 'payments' AND action = 'pay' AND active = 1"
        columns = "script, signature, min_approvals, min_justification_length"
        original = sql(f"SELECT {columns} FROM policies {where}")[0]
        call("/policies", {**policy, "action": "other", "script": rules(100000)}, admin=True)
        borrowed = sql("SELECT script, signature FROM policies WHERE action = 'other' AND active = 1")[0]
        lax = sql("SELECT script, signature FROM tenant_policies WHERE tenant_id = 'lax' AND active = 1")[0]
        changes = {
            "rewritten rules": {"script": "residual()"},
            "a removed signature": {"script": "residual()", "signature": None},
            "a changed approval count": {"min_approvals": 1},
            "a removed justification requirement": {"min_justification_length": 0},
            "another action's signed rules": {"script": borrowed[0], "signature": borrowed[1]},
            "a tenant's signed rules": {"script": lax[0], "signature": lax[1]},
        }
        for label, change in changes.items():
            sql(f"UPDATE policies SET {', '.join(c + ' = ?' for c in change)} {where}", *change.values())
            state, reasons, token = propose()
            expect(f"{label}: refused", not token and "policy_signature_invalid" in reasons, (state, reasons))
            sql(f"UPDATE policies SET script = ?, signature = ?, min_approvals = ?, min_justification_length = ? {where}",
                *original)
        expect("the restored policy works", propose()[0] == "ALLOW")

        # ── tool reports ──
        def report(agent, success=False):
            return call("/tool-health/report", {"tool": "payments", "success": success}, agent)

        status, reply = report("outsider")
        expect("an agent that has not run the tool cannot report on it",
               status == 403 and reply.get("error") == "no_run_to_report", (status, reply))
        token = propose()[2]
        expect("waiting to run is not enough", report("worker")[0] == 403)
        status, reply = call("/execute", {"token_id": token, "executor_id": "worker", "tool": "payments",
                                          "action": "pay", "params": params}, "worker")
        expect("the action runs", reply.get("allowed") is True, (status, reply))
        expect("another agent still cannot report it", report("outsider")[0] == 403)
        expect("the agent that ran it reports once", report("worker")[0] == 200)
        expect("and only once", report("worker")[0] == 403)
        expect("refused reports did not block the tool", propose()[0] == "ALLOW")
    finally:
        gate.terminate()
        gate.wait(timeout=10)

sys.exit(1 if failures else 0)
