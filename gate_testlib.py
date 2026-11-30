"""Shared helpers so the gate tests run from any checkout, on Linux or Windows.

Environment:
  DGV_GATE_BIN           gate binary to test (default: native/target/release, then debug)
  DGV_TEST_DATABASE_URL  run the tests that support it on this Postgres database instead of a temporary SQLite file.
                         Use an EMPTY, throwaway database: the tests register agent keys and revoke agents.
"""

import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request

# A gate is closed unless configured: no policy means no approval, no admin key means no admin routes, and no login
# setup means no agent routes. The older tests exercise tokens, revocation, delegation and so on without configuring
# all that, so test processes get the development switches. test_gate_policy.py and test_gate_access.py remove them
# and check the defaults. Do not set these on a real gate.
for _switch in ("DGV_ALLOW_UNPOLICIED", "DGV_ALLOW_OPEN_ADMIN", "DGV_ALLOW_UNAUTHENTICATED"):
    os.environ.setdefault(_switch, "1")

ROOT = os.path.dirname(os.path.abspath(__file__))
NATIVE = os.path.join(ROOT, "native")
EXE = ".exe" if os.name == "nt" else ""


def gate_bin():
    override = os.environ.get("DGV_GATE_BIN")
    if override:
        return override
    for profile in ("release", "debug"):
        path = os.path.join(NATIVE, "target", profile, "dgv-gate" + EXE)
        if os.path.isfile(path):
            return path
    return os.path.join(NATIVE, "target", "release", "dgv-gate" + EXE)  # reported as missing when started


def sqlite_url(path):
    return "sqlite://" + str(path).replace("\\", "/")


def db_env(sqlite_path):
    """Storage settings for a test gate: the shared Postgres URL if given, else this SQLite file."""
    url = os.environ.get("DGV_TEST_DATABASE_URL")
    if url:
        return {"DGV_STORAGE": "postgres", "DGV_DATABASE_URL": url}
    return {"DGV_STORAGE": "sqlite", "DGV_DATABASE_URL": sqlite_url(sqlite_path)}


# ── process and login helpers ────────────────────────────────────────────────

ADMIN = "jwt-test-admin"
SECRET = "jwt-test-shared-secret-not-for-real-use"
ISSUER = "https://issuer.test.invalid"
AUDIENCE = "dgv-gate-test"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_healthy(url, proc, what):
    for _ in range(80):
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"{what} exited during startup")
        try:
            with urllib.request.urlopen(url + "/health", timeout=2) as r:
                if r.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"{what} did not become healthy")


def b64(data):
    if isinstance(data, dict):
        data = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token(sub, alg="HS256", key=SECRET, **claims):
    body = {"sub": sub, "iss": ISSUER, "aud": AUDIENCE, "exp": int(time.time()) + 300, **claims}
    body = {k: v for k, v in body.items() if v is not None}
    head = b64({"alg": alg, "typ": "JWT"}) + "." + b64(body)
    if alg == "HS256":
        sig = hmac.new(key if isinstance(key, bytes) else key.encode(), head.encode(), hashlib.sha256).digest()
    elif alg == "RS256":
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        sig = key.sign(head.encode(), padding.PKCS1v15(), hashes.SHA256())
    else:
        sig = b""
    return head + "." + b64(sig)


class Gate:
    def __init__(self, work, name, extra):
        port = free_port()
        self.url = f"http://127.0.0.1:{port}"
        env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
        env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_RATE_LIMIT_DISABLED": "1",
                    "DGV_SIGNING_KEY": os.path.join(work, name + ".key"),
                    **db_env(os.path.join(work, name + ".db")), **extra})
        self.proc = subprocess.Popen([gate_bin()], cwd=work, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        try:
            wait_healthy(self.url, self.proc, "gate")
        except BaseException:
            self.stop()  # never leave a half-started gate behind
            raise

    def call(self, method, path, body=None, bearer=None):
        headers = {"Content-Type": "application/json"}
        if bearer is not None:
            headers["Authorization"] = "Bearer " + bearer
        req = urllib.request.Request(self.url + path, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
