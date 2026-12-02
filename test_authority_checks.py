#!/usr/bin/env python3
"""Who may use, approve and pass on a token, on a gate with logins required.

    cargo build -p dgv-gate    (in native/)
    python test_authority_checks.py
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

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_testlib import gate_bin, sqlite_url

ADMIN = "authority-test-admin"
SECRET = "authority-test-shared-secret-not-for-real-use"
failures = []


def expect(name, condition, detail=""):
    print("ok  " if condition else "FAIL", name, "" if condition else str(detail)[:300])
    if not condition:
        failures.append(name)


def login(agent):
    def part(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    head = part(b'{"alg":"HS256","typ":"JWT"}') + "." + part(
        json.dumps({"sub": agent, "exp": int(time.time()) + 600}).encode())
    return head + "." + part(hmac.new(SECRET.encode(), head.encode(), hashlib.sha256).digest())


with tempfile.TemporaryDirectory() as work:
    database = os.path.join(work, "authority.db")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_JWT_SECRET": SECRET,
                "DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(database),
                "DGV_SIGNING_KEY": os.path.join(work, "signing.key")})
    gate = subprocess.Popen([gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)

    def call(path, body, agent=None, admin=False):
        headers = {"Content-Type": "application/json"}
        if agent:
            headers["Authorization"] = "Bearer " + login(agent)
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

    def sql(statement):
        db = sqlite3.connect(database, timeout=10)
        with db:
            db.execute(statement)
        db.close()

    params = {"to": ["a", "b"]}

    def propose(agent, action="send", request_id=None, body_params=None):
        return call("/govern", {
            "request_id": request_id or uuid.uuid4().hex, "agent_id": agent, "workflow": uuid.uuid4().hex,
            "tool": "mail", "action": action, "params": body_params or params, "identity": {},
            "justification": "synthetic request for an authority test", "risk_level": "10"}, agent=agent)

    def token_of(reply):
        return ((reply.get("decision") or {}).get("auth_token") or {})

    def run(token, executor, login_as=None, action="send", body_params=None):
        return call("/execute", {"token_id": token, "executor_id": executor, "tool": "mail", "action": action,
                                 "params": body_params or params}, agent=login_as or executor)

    try:
        policy = {"tool": "mail", "action": "send", "script": "residual()"}
        for _ in range(80):
            try:
                call("/policies", policy, admin=True)
                break
            except OSError:
                time.sleep(0.25)
        call("/policies", {**policy, "action": "pay", "min_approvals": 1, "approvers": ["boss"]}, admin=True)

        # who may run a token
        token = token_of(propose("owner")[1])["token_id"]
        status, reply = run(token, "owner", login_as="thief")
        expect("another login naming the owner is refused",
               status == 403 and reply.get("deny_reason") == "executor_identity_mismatch", (status, reply))
        expect("the owner still runs it", run(token, "owner")[1].get("allowed") is True)

        # who may approve
        token = token_of(propose("owner", "pay")[1])["token_id"]
        status, reply = call(f"/approve/{token}", {"approver_id": "owner"}, agent="owner")
        expect("the requester cannot approve its own request",
               status == 403 and reply.get("error") == "self_approval_not_allowed", (status, reply))
        expect("it does not run on that", run(token, "owner", action="pay")[1].get("allowed") is False)
        call(f"/approve/{token}", {"approver_id": "boss"}, agent="boss")
        expect("with another identity's approval it runs", run(token, "owner", action="pay")[1].get("allowed") is True)

        # passing a token on
        keys = {}
        for name in ("giver", "taker", "next"):
            keys[name] = Ed25519PrivateKey.generate()
            public = keys[name].public_key().public_bytes(serialization.Encoding.Raw,
                                                          serialization.PublicFormat.Raw).hex()
            call("/agents/keys", {"agent_id": name, "public_key_hex": public}, admin=True)

        def delegate(parent, giver, taker, child_params):
            digest = hashlib.sha256(json.dumps(child_params, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
            message = (f"dgv-delegate-v1|{parent['token_id']}|{giver}|{taker}|{digest}|"
                       f"{parent['expires_unix_ms']}")
            status, reply = call("/delegate", {
                "parent_token_id": parent["token_id"], "delegator_id": giver, "delegatee_id": taker,
                "params": child_params, "expires_unix_ms": parent["expires_unix_ms"],
                "signature": keys[giver].sign(message.encode()).hex()}, agent=giver)
            child = {"token_id": reply.get("child_token_id"), "expires_unix_ms": parent["expires_unix_ms"]}
            return status, reply, child

        narrow = {"to": ["a"]}
        first = token_of(propose("giver", request_id="shared", body_params=narrow)[1])
        propose("giver", request_id="shared")  # a wider request under the same id
        status, reply, _ = delegate(first, "giver", "taker", params)
        expect("a record sharing the request id does not widen a delegation",
               status == 403 and reply.get("error") == "params_not_narrower", (status, reply))
        status, reply, _ = delegate(first, "giver", "taker", {"to": ["a", "a"]})
        expect("a repeated list entry is refused", status == 403, (status, reply))
        status, reply, child = delegate(first, "giver", "taker", narrow)
        expect("an equal delegation is accepted", status == 200 and child["token_id"], (status, reply))
        status, reply, _ = delegate(first, "giver", "next", narrow)
        expect("the same token cannot be delegated twice",
               status == 403 and reply.get("error") == "parent_token_consumed", (status, reply))
        expect("the delegator can no longer run it",
               run(first["token_id"], "giver", body_params=narrow)[1].get("allowed") is False)
        status, reply = call(f"/approve/{child['token_id']}", {"approver_id": "giver"}, agent="giver")
        expect("a delegator cannot approve the delegated token",
               status == 403 and reply.get("error") == "self_approval_not_allowed", (status, reply))
        expect("the receiver runs it", run(child["token_id"], "taker", body_params=narrow)[1].get("allowed") is True)

        # nothing is approved that cannot be saved
        for table, reason in (("decisions", "decision_not_recorded"), ("tokens", "token_not_stored")):
            sql(f"CREATE TRIGGER fault BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'injected'); END")
            status, reply = propose("owner")
            decision = reply.get("decision", {})
            expect(f"if {table} cannot be written, the request is refused",
                   status == 503 and decision.get("gate_state") == "DENY" and not token_of(reply)
                   and reason in decision.get("reason_codes", []), (status, reply))
            sql("DROP TRIGGER fault")
        expect("after recovery requests are approved", bool(token_of(propose("owner")[1])))
    finally:
        gate.terminate()
        gate.wait(timeout=10)

sys.exit(1 if failures else 0)
