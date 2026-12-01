#!/usr/bin/env python3
"""Evidence is registered under the signed-in agent, once.

    cargo build -p dgv-gate    (in native/)
    python test_evidence_registration.py
"""

import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from gate_testlib import gate_bin, sqlite_url

ADMIN = "evidence-test-admin"
SECRET = "evidence-test-shared-secret-not-for-real-use"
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
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_JWT_SECRET": SECRET,
                "DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(os.path.join(work, "evidence.db")),
                "DGV_SIGNING_KEY": os.path.join(work, "signing.key")})
    gate = subprocess.Popen([gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)

    def call(path, body=None, agent=None, admin=False):
        headers = {"Content-Type": "application/json"}
        if admin:
            headers["X-Admin-Key"] = ADMIN
        if agent:
            headers["Authorization"] = "Bearer " + login(agent)
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers,
                                         method="GET" if body is None else "POST",
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            raw = error.read()
            try:
                return error.code, json.loads(raw)
            except ValueError:
                return error.code, {"raw": raw.decode(errors="replace")}

    def artifact(content, **more):
        return {"sha256": hashlib.sha256(content).hexdigest(), "content_b64": base64.b64encode(content).decode(), **more}

    def register(body, agent=None):
        return call("/evidence/artifacts", body, agent)

    try:
        for _ in range(80):
            try:
                call("/health")
                break
            except OSError:
                time.sleep(0.25)

        status, reply = register(artifact(b"report", artifact_id="forged", registered_by="auditor"), "intruder")
        expect("registering under another agent's name is refused",
               status == 403 and reply.get("error") == "registered_by_mismatch", (status, reply))
        expect("nothing was stored", call("/evidence/artifacts/forged", admin=True)[0] == 404)

        status, reply = register(artifact(b"original", artifact_id="report-1"), "auditor")
        expect("an agent registers its own evidence", status == 201, (status, reply))
        stored = call("/evidence/artifacts/report-1", agent="auditor")[1]
        expect("it is recorded under the signed-in agent", '"auditor"' in json.dumps(stored), stored)

        for who, content in (("intruder", b"replaced"), ("auditor", b"changed later")):
            status, reply = register(artifact(content, artifact_id="report-1"), who)
            expect(f"{who} cannot overwrite it",
                   status == 409 and reply.get("error") == "artifact_already_registered", (status, reply))
        after = call("/evidence/artifacts/report-1", agent="auditor")[1]
        expect("the original is unchanged", after == stored, (stored, after))

        for path in ("/evidence/artifacts/report-1", "/evidence/artifacts/report-1/slsa", "/session/auditor"):
            expect(f"{path} is closed without a login or key", call(path)[0] == 401)
            expect(f"{path} is closed to another agent", call(path, agent="intruder")[0] == 403)
            expect(f"{path} is open to its owner and the administrator",
                   call(path, agent="auditor")[0] == 200 and call(path, admin=True)[0] == 200)
        listed = {who: json.dumps(call("/evidence/artifacts", agent=who)[1]) for who in ("auditor", "intruder")}
        expect("an agent's list holds only its own evidence",
               "report-1" in listed["auditor"] and "report-1" not in listed["intruder"], listed)
        expect("the list is closed without a login or key", call("/evidence/artifacts")[0] == 401)

        expect("without a login nothing is registered", register(artifact(b"anonymous"))[0] == 401)
    finally:
        gate.terminate()
        gate.wait(timeout=10)

sys.exit(1 if failures else 0)
