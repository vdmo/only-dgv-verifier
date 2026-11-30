#!/usr/bin/env python3
"""Who may do what on a gate that is configured, half configured, or not configured. Runs real gates.

    cargo build -p dgv-gate    (in native/)
    python test_gate_access.py
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_testlib  # noqa: E402
from gate_testlib import AUDIENCE, ISSUER, SECRET, Gate, free_port, token, wait_healthy  # noqa: E402

results = []
POLICY = {"tool": "payments", "action": "pay", "script": "residual()"}
ADMIN_ROUTES = [("POST", "/policies", POLICY), ("POST", "/revocations", {"actor_id": "x", "reason": "r", "revoked_by": "t"}),
                ("POST", "/agents/keys", {"agent_id": "x", "public_key_hex": "00" * 32}),
                ("PUT", "/config/rate-limit", {"enabled": False}), ("POST", "/tool-health/reset/x", {}),
                ("DELETE", "/agents/keys/x", None), ("POST", "/policies/x/rollback", {}),
                ("POST", "/tenant/t/policies", POLICY), ("POST", "/policies/load-file", {"file_path": "x"}),
                ("GET", "/usage/verifications", None)]
AGENT_ROUTES = ["/govern", "/execute", "/approve/tok_x", "/delegate", "/resolve/pending_x", "/tool-health/report",
                "/evidence/artifacts"]


def check(name, condition, detail=""):
    results.append(bool(condition))
    print("PASS" if condition else "FAIL", name, "" if condition else str(detail)[:400])


def start(work, name, extra):
    """A gate with none of the development switches unless `extra` sets them."""
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("DGV_ALLOW_")}
    try:
        gate = Gate.__new__(Gate)
        port = free_port()
        gate.url = f"http://127.0.0.1:{port}"
        env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
        env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_SIGNING_KEY": os.path.join(work, name + ".key"),
                    **gate_testlib.db_env(os.path.join(work, name + ".db")), **extra})
        gate.proc = subprocess.Popen([gate_testlib.gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.STDOUT)
        wait_healthy(gate.url, gate.proc, "gate")
        return gate
    finally:
        os.environ.update(saved)


def admin_call(gate, method, path, body, key=None):
    import json
    import urllib.error
    import urllib.request
    headers = {"Content-Type": "application/json", **({"X-Admin-Key": key} if key is not None else {})}
    request = urllib.request.Request(gate.url + path, method=method, headers=headers,
                                     data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(request, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main():
    work = tempfile.mkdtemp(prefix="dgv-access-")
    gates = []
    try:
        for name, extra in (("bare", {}), ("emptykey", {"DGV_ADMIN_KEY": "", "DGV_ALLOW_OPEN_ADMIN": "true",
                                                        "DGV_ALLOW_UNAUTHENTICATED": "0"})):
            gate = start(work, name, extra)
            gates.append(gate)
            codes = {f"{m} {p}": admin_call(gate, m, p, b) for m, p, b in ADMIN_ROUTES}
            codes["guessed key"] = admin_call(gate, "POST", "/policies", POLICY, "guess")
            check(f"{name} gate: every admin route is closed", set(codes.values()) == {403}, codes)
            codes = {p: gate.call("POST", p, {})[0] for p in AGENT_ROUTES}
            check(f"{name} gate: every agent route is closed", set(codes.values()) == {401}, codes)
            check(f"{name} gate: health and the revocation list stay readable",
                  gate.call("GET", "/health")[0] == 200 and gate.call("GET", "/revocations")[0] == 200)

        gate = start(work, "dev", {"DGV_ALLOW_OPEN_ADMIN": "1", "DGV_ALLOW_UNAUTHENTICATED": "1"})
        gates.append(gate)
        check("development switches open admin routes", admin_call(gate, "POST", "/policies", POLICY) < 300)
        status, body = gate.call("POST", "/govern", {})
        check("development switches open agent routes", status not in (401, 403), (status, body))

        gate = start(work, "real", {"DGV_ADMIN_KEY": "access-test-admin", "DGV_JWT_SECRET": SECRET,
                                    "DGV_JWT_ISSUER": ISSUER, "DGV_JWT_AUDIENCE": AUDIENCE,
                                    "DGV_ALLOW_OPEN_ADMIN": "1", "DGV_ALLOW_UNAUTHENTICATED": "1"})
        gates.append(gate)
        check("with an admin key, no key or a wrong one is refused even if the switch is set",
              admin_call(gate, "POST", "/policies", POLICY) == 401
              and admin_call(gate, "POST", "/policies", POLICY, "access-test-admiN") == 401)
        check("with an admin key, the right one works",
              admin_call(gate, "POST", "/policies", POLICY, "access-test-admin") < 300)
        body = {"request_id": "r-1", "agent_id": "a", "workflow": "w", "tool": "payments", "action": "pay",
                "params": {}, "justification": "synthetic", "risk_level": "1", "identity": {}}
        for path in ("/resolve/pending_x", "/tool-health/report"):
            sent = {"tool": "payments", "success": False}
            without, _ = gate.call("POST", path, sent)
            wrong, _ = gate.call("POST", path, sent, bearer=token("a", key="not-the-secret"))
            good, _ = gate.call("POST", path, sent, bearer=token("a"))
            check(f"with logins configured, {path} needs a valid token",
                  without == wrong == 401 and good != 401, (without, wrong, good))
        without, _ = gate.call("POST", "/govern", body)
        good, reply = gate.call("POST", "/govern", body, bearer=token("a"))
        check("with logins configured, /govern needs a valid token even if the switch is set",
              without == 401 and good == 200, (without, good, reply))
    finally:
        for gate in gates:
            gate.stop()
        shutil.rmtree(work, ignore_errors=True)
    failed = results.count(False)
    print(f"\n{results.count(True)} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
