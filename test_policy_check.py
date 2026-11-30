#!/usr/bin/env python3
"""`dgv-gate check`: policy test cases, judged offline, agreeing with what a live gate decides.

    cargo build -p dgv-gate    (in native/)
    python test_policy_check.py
"""

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gate_testlib  # noqa: E402
from test_gate_policy import check, results, start  # noqa: E402

with open(os.path.join(HERE, "examples", "policy_cases.json"), encoding="utf-8") as f:
    EXAMPLE = json.load(f)


def run(work, suite):
    path = os.path.join(work, "cases.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(suite, f)
    done = subprocess.run([gate_testlib.gate_bin(), "check", path], capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    return done.returncode, done.stdout + done.stderr


def changed(change):
    suite = copy.deepcopy(EXAMPLE)
    change(suite)
    return suite


def expect(work, name, suite, code, *texts):
    got, out = run(work, suite)
    check(name, got == code and all(t in out for t in texts), (got, out))


def main():
    work = tempfile.mkdtemp(prefix="dgv-check-")
    proc = None
    try:
        expect(work, "the example cases pass", EXAMPLE, 0, "5 cases: 5 passed", "Not checked:")

        # a limit that is too loose lets the over-budget case through
        loose = changed(lambda s: s["policies"][0].__setitem__("script", "residual()"))
        expect(work, "an approval that should be a refusal fails the run", loose, 1, "FALSE ALLOW", "1 false allows")
        loose["cases"][1]["known_failure"] = "synthetic"
        expect(work, "a false allow cannot be excused as a known failure", loose, 1, "FALSE ALLOW")

        def suite(script, *cases):
            return {"policies": [{"tool": "t", "action": "a", "script": script}],
                    "cases": [{"name": f"case {n}", "tool": "t", "action": "a", "risk_level": risk, "expect": want,
                               **({"reason_contains": why} if why else {})}
                              for n, (risk, want, why) in enumerate(cases)]}

        for command in ("budget_limit", "max_exposure"):
            over = f"{command}_exceeded"
            expect(work, f"{command} approves up to the limit and refuses above it",
                   suite(f"{command}(100)\nresidual()", ("0", "ALLOW", None), ("100", "ALLOW", None),
                         ("100.5", "DENY", over), ("500", "DENY", over)), 0, "4 passed")
            expect(work, f"{command} refuses a risk level that is not an amount",
                   suite(f"{command}(5000)\nresidual()", ("abc", "DENY", "not an amount"),
                         ("", "DENY", "not an amount"), ("-1", "DENY", "not an amount")), 0, "3 passed")
            expect(work, f"{command} with a limit that is not a number refuses",
                   suite(f"{command}(nan)\nresidual()", ("1", "DENY", None)), 0, "1 passed")
        for command in ("volatility_limit", "time_window"):
            expect(work, f"{command} refuses, and check says why",
                   suite(f"{command}(1000)\nresidual()", ("1", "DENY", f"unenforceable_policy_command: {command}")), 0,
                   "1 passed", "cannot check")
        expect(work, "escalate refuses", suite('escalate("needs a person")\nresidual()',
                                               ("1", "DENY", "escalation_required: needs a person")), 0, "1 passed")
        expect(work, "a conditional escalate refuses only when its condition holds",
               suite('alias(0, "field")\nif_greater_than("field", 107.15) { escalate("large") }\nresidual()',
                     ("50", "ALLOW", None), ("500", "DENY", "escalation_required: large")), 0, "2 passed")
        expect(work, "a limit inside a branch that does not run refuses nothing",
               suite('alias(0, "field")\nif_greater_than("field", 107.15) { time_window(1) }\nresidual()',
                     ("50", "ALLOW", None), ("500", "DENY", "time_window")), 0, "2 passed")

        # throwaway files: no script may write one or read one back
        victim, secret = os.path.join(work, "victim.txt"), os.path.join(work, "secret.txt")
        with open(secret, "w", encoding="utf-8") as f:
            f.write("synthetic-secret-0123456789abcdef")
        quoted = {"victim": victim.replace("\\", "/"), "secret": secret.replace("\\", "/")}
        for name, script, command in (
                ("writing a file", 'report_to("{victim}")\nreport()\nresidual()', "report_to"),
                ("reading a file", 'import("{secret}")\nresidual()', "import"),
                ("reading a file in a block that does not run",
                 'alias(0, "field")\nif_greater_than("field", 1000000.0) {{ import("{secret}") }}\nresidual()',
                 "import"),
                ("writing a file from a nested block",
                 'if_broken {{ if_broken {{ report_to("{victim}") }} }}\nresidual()', "report_to")):
            with open(victim, "w", encoding="utf-8") as f:
                f.write("original content")
            code, out = run(work, suite(script.format(**quoted),
                                        ("1", "DENY", f"file_access_not_allowed: {command}")))
            with open(victim, encoding="utf-8") as f:
                left = f.read()
            check(f"a script {name} is refused, and nothing is read or written",
                  code == 0 and "1 passed" in out and left == "original content" and "-secret-" not in out,
                  (code, out, left))

        expect(work, "approving when SILENCE was expected is a false allow too",
               changed(lambda s: s["cases"][0].__setitem__("expect", "SILENCE")), 1, "FALSE ALLOW")

        def too_strict(s):
            s["cases"][0]["risk_level"] = "5000"

        expect(work, "a wrong refusal fails the run", changed(too_strict), 1, "FAIL ", "1 failed, 0 false allows")

        def listed(s):
            too_strict(s)
            s["cases"][0]["known_failure"] = "synthetic gap"

        expect(work, "a listed known failure is reported and does not fail the run", changed(listed), 0, "known ",
               "synthetic gap", "1 known failures")
        expect(work, "a known failure that now passes fails the run",
               changed(lambda s: s["cases"][0].__setitem__("known_failure", "synthetic gap")), 1, "passes now")
        expect(work, "a refusal for another reason does not pass",
               changed(lambda s: s["cases"][2].__setitem__("reason_contains", "something_else")), 1, "1 failed")
        expect(work, "session history reaches the script",
               {"policies": [{"tool": "t", "action": "a",
                              "script": 'bind("session_action_count", 0)\nassert_bounds(0.0, 1.0, 0)\nresidual(1000.0)'}],
                "cases": [{"name": "many earlier actions", "tool": "t", "action": "a", "risk_level": "1",
                           "session_actions": [{}, {}, {}], "expect": "DENY", "reason_contains": "Bounds"}]},
               0, "1 passed")

        for name, change in (
                ("no cases", lambda s: s.__setitem__("cases", [])),
                ("a misspelt field", lambda s: s["cases"][0].__setitem__("expected", "DENY")),
                ("an unknown verdict", lambda s: s["cases"][0].__setitem__("expect", "allow")),
                ("two policies for one action", lambda s: s["policies"].append(dict(s["policies"][0]))),
                ("two cases with one name", lambda s: s["cases"].append(dict(s["cases"][0])))):
            expect(work, f"a file with {name} is refused", changed(change), 2)

        # the offline verdicts are the ones a live gate gives for the same requests
        proc, gate, _ = start(work, "live", None)
        tag = uuid.uuid4().hex[:6]
        for p in EXAMPLE["policies"]:
            gate.store_policy(p["tool"] + tag, p["action"], p["script"],
                              min_justification_length=p.get("min_justification_length", 0))
        gate.store_policy("limits" + tag, "pay", "budget_limit(100)\nresidual()")
        over = gate._request("POST", "/govern", {
            "request_id": str(uuid.uuid4()), "agent_id": "check-" + tag, "workflow": "test", "tool": "limits" + tag,
            "action": "pay", "params": {}, "justification": "synthetic", "risk_level": "500", "identity": {}})["decision"]
        check("a live gate refuses above budget_limit and issues no token",
              over["gate_state"] == "DENY" and "budget_limit_exceeded" in over["reason_codes"][0]
              and not over.get("auth_token"), over)
        gate.store_policy("files" + tag, "read", 'import("{secret}")\nresidual()'.format(**quoted))
        answer = gate._request("POST", "/govern", {
            "request_id": str(uuid.uuid4()), "agent_id": "check-" + tag, "workflow": "test", "tool": "files" + tag,
            "action": "read", "params": {}, "justification": "synthetic", "risk_level": "1", "identity": {}})
        check("a live gate refuses a stored script that reads a file, and returns none of it",
              answer["decision"]["reason_codes"] == ["file_access_not_allowed: import"]
              and answer["decision"]["gate_state"] == "DENY" and "-secret-" not in json.dumps(answer), answer)
        differences = []
        for number, case in enumerate(EXAMPLE["cases"]):
            agent = f"check-{tag}-{number}"
            if case.get("revoked"):
                gate.revoke(agent, case["revoked"])
            decision = gate._request("POST", "/govern", {
                "request_id": str(uuid.uuid4()), "agent_id": agent, "workflow": "test", "tool": case["tool"] + tag,
                "action": case["action"], "params": {}, "justification": case.get("justification", ""),
                "risk_level": case["risk_level"], "identity": {}})["decision"]
            if decision["gate_state"] != case["expect"] or not any(
                    case.get("reason_contains", "") in r for r in decision["reason_codes"] or [""]):
                differences.append((case["name"], decision["gate_state"], decision["reason_codes"]))
        check("a live gate gives the example cases the same verdicts", not differences, differences)
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=10)
        shutil.rmtree(work, ignore_errors=True)
    failed = results.count(False)
    print(f"\n{results.count(True)} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
