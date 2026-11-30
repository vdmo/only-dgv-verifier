#!/usr/bin/env python3
"""A deferred request is resolved once, and only if the gate can record that.

Two stand-in quorum peers, and all three votes (the gate's own included) required: while a peer is down a request
is deferred; once it answers, the request can be resolved.

    cargo build -p dgv-gate    (in native/)
    python test_resolve_once.py
"""

import concurrent.futures
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gate_testlib import gate_bin, sqlite_url

ADMIN = "resolve-once-test-admin"
failures = []


def expect(name, condition, detail=""):
    print("ok  " if condition else "FAIL", name, "" if condition else detail)
    if not condition:
        failures.append(name)


class Peer:
    """Answers "clean", signed, while `up`; otherwise fails."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw).hex()
        self.up = True
        peer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if not peer.up:
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    return self.end_headers()
                actor, nonce, stamp = body["actor_id"], body["nonce"], int(time.time() * 1000)
                message = f"dgv-quorum-v1|{actor}|clean|{nonce}|{stamp}|{peer.public}".encode()
                data = json.dumps({"actor_id": actor, "status": "clean", "record": None, "responder_vk": peer.public,
                                   "nonce": nonce, "timestamp_ms": stamp,
                                   "signature": peer.key.sign(message).hex()}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


with tempfile.TemporaryDirectory() as work:
    database = os.path.join(work, "resolve.db")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    peers = [Peer(), Peer()]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_ALLOW_UNAUTHENTICATED": "1",
                "DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(database),
                "DGV_SIGNING_KEY": os.path.join(work, "signing.key"), "DGV_RATE_LIMIT_DISABLED": "1",
                "DGV_QUORUM_PEERS": ",".join(p.url for p in peers), "DGV_QUORUM_SIZE": "3",
                "DGV_QUORUM_TIMEOUT_MS": "5000", "DGV_GOSSIP_KEYS": ",".join(p.public for p in peers),
                "DGV_PARTITION_POLICY": "fail_closed"})
    gate = subprocess.Popen([gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)

    def call(path, body=None, admin=False):
        headers = {"Content-Type": "application/json", **({"X-Admin-Key": ADMIN} if admin else {})}
        request = urllib.request.Request(base + path, method="POST", headers=headers,
                                         data=json.dumps(body or {}).encode())
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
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

    def token_of(reply):
        return ((reply.get("decision") or {}).get("auth_token") or {}).get("token_id")

    def defer(name):
        peers[1].up = False
        status, reply = call("/govern", {
            "request_id": "req-" + name, "agent_id": "demo-agent", "workflow": name, "tool": "payments",
            "action": "pay", "params": {"invoice": name}, "justification": "synthetic invoice for a deferral test",
            "risk_level": "50", "identity": {}})
        peers[1].up = True
        decision = reply.get("decision", {})
        expect(f"{name}: with a peer down the request is deferred",
               decision.get("gate_state") == "DEFER" and decision.get("pending_token"), f"{status} {reply}")
        return "/resolve/" + str(decision.get("pending_token"))

    try:
        policy = {"tool": "payments", "action": "pay", "script": "harmony(1e-12)\nbudget_limit(100)\nresidual()"}
        for _ in range(80):
            try:
                call("/policies", policy, admin=True)
                break
            except OSError:
                time.sleep(0.25)

        path = defer("fault")
        sql("CREATE TRIGGER fault BEFORE UPDATE ON pending_decisions BEGIN SELECT RAISE(ABORT, 'injected'); END")
        for attempt in (1, 2):
            status, reply = call(path)
            expect(f"attempt {attempt} while the resolution cannot be recorded issues nothing",
                   token_of(reply) is None and reply.get("error") == "resolve_not_recorded", f"{status} {reply}")
        sql("DROP TRIGGER fault")
        status, reply = call(path)
        expect("after recovery the request resolves with a token", status == 200 and token_of(reply), f"{status} {reply}")
        status, reply = call(path)
        expect("a second resolve is refused", status == 409 and token_of(reply) is None, f"{status} {reply}")

        for round_number in range(1, 6):
            path = defer(f"together-{round_number}")
            with concurrent.futures.ThreadPoolExecutor(20) as pool:
                answers = list(pool.map(lambda _: call(path), range(20)))
            resolved = [status for status, reply in answers if status == 200 and token_of(reply)]
            refused = [status for status, reply in answers if status == 409]
            expect(f"round {round_number}: twenty resolves at once, exactly one succeeds",
                   len(resolved) == 1 and len(refused) == 19,
                   f"{len(resolved)} succeeded, {len(refused)} refused, others "
                   f"{sorted({s for s, _ in answers} - {200, 409})}")
    finally:
        gate.terminate()
        gate.wait(timeout=10)
        for peer in peers:
            peer.server.shutdown()

sys.exit(1 if failures else 0)
