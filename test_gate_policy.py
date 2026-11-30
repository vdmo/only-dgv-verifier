#!/usr/bin/env python3
"""What /govern does without a policy, and what is recorded about each decision. Runs real gates.

    cargo build -p dgv-gate    (in native/)
    python test_gate_policy.py

The tamper check edits the temporary SQLite file directly; on Postgres it is skipped.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dgv_sdk as sdk  # noqa: E402
import gate_testlib  # noqa: E402
from gate_testlib import free_port, wait_healthy  # noqa: E402

ADMIN = "policy-test-admin"
ALLOW_SCRIPT = "harmony(1e-12)\nevolve(2)\ndata(1)\nbudget_limit(1000000)\nresidual()"
results = []


def check(name, condition, detail=""):
    results.append(bool(condition))
    print("PASS" if condition else "FAIL", name, "" if condition else str(detail)[:500])


def start(work, name, switch, extra=None):
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("DGV_")}
    db = os.path.join(work, name + ".db")
    env.update({"DGV_LISTEN_ADDR": f"127.0.0.1:{port}", "DGV_ADMIN_KEY": ADMIN, "DGV_RATE_LIMIT_DISABLED": "1",
                "DGV_SIGNING_KEY": os.path.join(work, name + ".key"), "DGV_ALLOW_UNAUTHENTICATED": "1",
                **gate_testlib.db_env(db), **(extra or {})})
    if os.environ.get("DGV_TEST_DATABASE_URL"):
        env.update({"DGV_STORAGE": "postgres", "DGV_DATABASE_URL": os.environ["DGV_TEST_DATABASE_URL"]})
    if "DGV_RATE_LIMIT_MAX" in env:
        env.pop("DGV_RATE_LIMIT_DISABLED")  # the gate checks only whether it is set
    if switch is not None:
        env["DGV_ALLOW_UNPOLICIED"] = switch
    proc = subprocess.Popen([gate_testlib.gate_bin()], cwd=work, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}"
    wait_healthy(url, proc, "gate")
    return proc, sdk.GateClient(url, admin_key=ADMIN), db


def govern(gate, tool, action, risk="10", justification="synthetic test"):
    body = {"request_id": str(uuid.uuid4()), "agent_id": "policy-test-agent", "workflow": "test", "tool": tool,
            "action": action, "params": {"amount": 1}, "justification": justification, "risk_level": risk,
            "identity": {}}
    return gate._request("POST", "/govern", body)


def replay(work, export, key, change=None, strict=False):
    """Run `dgv-gate replay` on a copy of the export, optionally edited."""
    export = json.loads(json.dumps(export))
    if change:
        change(export["decisions"])
    path = os.path.join(work, "export.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(export, f)
    mode = ["--strict"] if strict else []
    run = subprocess.run([gate_testlib.gate_bin(), "replay", path, "--gate-key", key, *mode], capture_output=True,
                         text=True, encoding="utf-8", timeout=60)
    return run.returncode, run.stdout + run.stderr


def replay_checks(work, gate, tag, procs):
    key = gate._request("GET", "/health")["verifying_key"]
    export = gate._request("GET", "/decisions/export?limit=2000")
    states = [d["gate_state"] for d in export["decisions"]]
    code, out = replay(work, export, key)
    check("replay re-runs every recorded verdict and agrees", code == 0 and " 0 failed" in out
          and f"{len(states)} decisions: {len(states)} re-run" in out and "ALLOW" in states and "DENY" in states, out)

    def pick(records, state):
        return next(r for r in records if r["gate_state"] == state
                    and r["replay_inputs"].get("basis", {}).get("policy"))

    for name, change in (
            ("a changed verdict", lambda r: pick(r, "ALLOW").__setitem__("gate_state", "DENY")),
            ("changed parameters", lambda r: pick(r, "ALLOW")["replay_inputs"].__setitem__("params", {"amount": 9})),
            ("a changed policy script",
             lambda r: pick(r, "ALLOW")["replay_inputs"]["basis"]["policy"].__setitem__("script", "residual()")),
            ("a changed risk level",
             lambda r: pick(r, "ALLOW")["replay_inputs"]["basis"].__setitem__("risk_level", "999999999")),
            ("removed inputs", lambda r: (pick(r, "ALLOW")["replay_inputs"].pop("basis"),
                                          pick(r, "ALLOW")["replay_inputs"].pop("basis_signature", None)))):
        code, out = replay(work, export, key, change)
        if name == "removed inputs":  # indistinguishable from an old record: reported, not failed
            check("removed inputs are reported", "1 without recorded inputs" in out, out)
        else:
            check(f"replay rejects {name}", code == 1 and "FAILED" in out, out)
    code, out = replay(work, export, "ab" * 32)
    check("replay rejects another gate key", code != 0, out)
    code, out = replay(work, gate._request("GET", "/decisions/export?redact=true"), key)
    check("replay refuses a redacted export", code == 1 and "redacted" in out, out)

    stamps = {json.dumps(r["replay_inputs"]["basis"].get("gate"), sort_keys=True) for r in export["decisions"]}
    health = gate._request("GET", "/.well-known/dgv")
    check("every record names the gate build that decided it",
          stamps == {json.dumps({"source_sha256": health["source_sha256"], "version": health["gate_version"]},
                                sort_keys=True)} and len(health["source_sha256"]) == 64, (stamps, health))
    code, out = replay(work, export, key, strict=True)
    check("strict replay passes a complete export from this build", code == 0 and "WARNING" not in out
          and "What this cannot show" in out, out)

    def strip(records):
        r = pick(records, "ALLOW")["replay_inputs"]
        r.pop("basis")
        r.pop("basis_signature")

    code, out = replay(work, export, key, strip, strict=True)
    check("strict replay fails a record whose inputs were removed",
          code == 1 and "STRICT: 1 records without recorded inputs" in out, out)

    # a record signed by another build: made with the gate's own key, as only the gate could
    older = json.loads(json.dumps(export))
    record = older["decisions"][0]
    record["replay_inputs"]["basis"]["gate"] = {"version": "0.0.1", "source_sha256": "0" * 64}
    code, out = replay(work, older, key)
    check("an edited build stamp breaks the signature", code == 1 and "not what the gate signed" in out, out)

    # refusals before evaluation are recorded with signed inputs
    p, limited, _ = start(work, "limited", None, {"DGV_RATE_LIMIT_MAX": "1"})
    procs.append(p)
    for _ in range(2):
        try:
            govern(limited, f"limited_{tag}", "run")
        except sdk.GateError:
            pass
    export = limited._request("GET", "/decisions/export?limit=2000")
    code, out = replay(work, export, limited._request("GET", "/health")["verifying_key"])
    check("a rate-limit refusal is recorded and its signatures check",
          code == 0 and "1 signed but nothing to re-run" in out, out)

    # deferrals are recorded
    p, partitioned, _ = start(work, "quorum", None, {"DGV_QUORUM_PEERS": f"http://127.0.0.1:{free_port()},"
                                                     f"http://127.0.0.1:{free_port()}"})
    procs.append(p)
    d = govern(partitioned, f"deferred_{tag}", "run")["decision"]
    export = partitioned._request("GET", "/decisions/export?limit=2000")
    stages = [r["replay_inputs"].get("basis", {}).get("stage") for r in export["decisions"]]
    code, out = replay(work, export, partitioned._request("GET", "/health")["verifying_key"])
    check("a deferred decision is recorded and its signatures check",
          d["gate_state"] == "DEFER" and "deferred" in stages and code == 0, (d, stages, out))


def main():
    work = tempfile.mkdtemp(prefix="dgv-policy-")
    procs = []
    tag = uuid.uuid4().hex[:6]
    unknown, known = f"delete_everything_{tag}", f"payments_{tag}"
    try:
        proc, gate, db = start(work, "default", None)
        procs.append(proc)
        for tool, risk in ((unknown, "10"), (unknown, "1000000000000")):
            r = govern(gate, tool, "run", risk)
            d = r["decision"]
            check(f"an action without a policy is denied (risk {risk})",
                  d["gate_state"] == "DENY" and d["reason_codes"] == ["no_policy_for_tool_action"]
                  and not d.get("auth_token"), d)
        v = gate._request("GET", f"/verify/{d['run_id']}")
        check("the refusal is recorded and verifies, inputs included",
              v["verified"] and v["basis_verified"] and v["basis"]["policy"] is None
              and v["basis"]["unpolicied_allowed"] is False and v["basis"]["risk_level"] == "1000000000000", v)
        for switch in ("0", "true", ""):
            p, other, _ = start(work, "switch" + str(len(procs)), switch)
            procs.append(p)
            state = govern(other, unknown, "run")["decision"]["gate_state"]
            check(f"DGV_ALLOW_UNPOLICIED='{switch}' does not switch the default off", state == "DENY", state)

        gate.store_policy(known, "pay", ALLOW_SCRIPT, policy_version="v7")
        d = govern(gate, known, "pay")["decision"]
        check("an action whose policy passes is approved, with a token",
              d["gate_state"] == "ALLOW" and d.get("auth_token"), d)
        v = gate._request("GET", f"/verify/{d['run_id']}")
        policy = v["basis"]["policy"]
        import hashlib
        check("the record names the exact policy used",
              v["verified"] and v["basis_verified"] and policy["policy_version"] == "v7"
              and policy["script_sha256"] == hashlib.sha256(ALLOW_SCRIPT.encode()).hexdigest()
              and "session_actions" in v["basis"]["session_context"], v)

        gate.store_policy(known, "refund", ALLOW_SCRIPT, min_justification_length=50)
        d = govern(gate, known, "refund", justification="too short")["decision"]
        v = gate._request("GET", f"/verify/{d['run_id']}")
        check("a refusal for a short justification is recorded too",
              d["gate_state"] == "DENY" and v["verified"] and v["basis"]["policy"] is not None, (d, v))

        if os.environ.get("DGV_TEST_DATABASE_URL"):
            print("SKIP the tamper check (needs the SQLite file)")
        else:
            conn = sqlite3.connect(db, timeout=10)
            row = conn.execute("SELECT replay_inputs FROM decisions WHERE run_id = ?", (d["run_id"],)).fetchone()
            inputs = json.loads(row[0])
            inputs["basis"]["policy"]["policy_version"] = "v999"
            conn.execute("UPDATE decisions SET replay_inputs = ? WHERE run_id = ?", (json.dumps(inputs), d["run_id"]))
            conn.commit()
            conn.close()
            v = gate._request("GET", f"/verify/{d['run_id']}")
            check("a changed record of the inputs is detected",
                  v["verified"] is False and v["basis_verified"] is False
                  and v["stored_decision_hash"] == v["rederived_decision_hash"], v)

        anonymous = sdk.GateClient(gate.base_url)._request("GET", f"/verify/{d['run_id']}")
        check("without export access /verify checks the inputs but does not show them",
              "basis" not in anonymous and "basis_verified" in anonymous, anonymous)
        if not os.environ.get("DGV_TEST_DATABASE_URL"):
            p, fresh, _ = start(work, "replayed", None)
            procs.append(p)
            fresh.store_policy(known, "pay", ALLOW_SCRIPT)
            fresh.store_policy(known, "refund", ALLOW_SCRIPT, min_justification_length=50)
            govern(fresh, known, "pay")
            govern(fresh, known, "pay", risk="500")
            govern(fresh, known, "refund", justification="too short")
            govern(fresh, unknown, "run")
            replay_checks(work, fresh, tag, procs)

        p, dev, _ = start(work, "dev", "1")
        procs.append(p)
        d = govern(dev, f"unlisted_{tag}", "run")["decision"]
        v = dev._request("GET", f"/verify/{d['run_id']}")
        check("the development switch approves, and the record says no policy applied",
              d["gate_state"] == "ALLOW" and v["basis"]["unpolicied_allowed"] is True and v["basis"]["policy"] is None,
              (d, v))
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=10)
        shutil.rmtree(work, ignore_errors=True)
    failed = results.count(False)
    print(f"\n{results.count(True)} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
