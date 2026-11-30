"""A first walk through the gate: allow, run once, refuse the rest, check the record.

Start a development gate first (see README.md), then:

    python examples/quickstart.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dgv_sdk import GateClient  # noqa: E402

URL = os.environ.get("DGV_GATE_URL", "http://127.0.0.1:7878")
ADMIN_KEY = os.environ.get("DGV_ADMIN_KEY", "dev-admin-key")
failures = []


def expect(name, condition):
    print("ok  " if condition else "FAIL", name)
    if not condition:
        failures.append(name)


gate = GateClient(URL, admin_key=ADMIN_KEY)
gate.store_policy("payments", "pay", "harmony(1e-12)\nbudget_limit(100)\nresidual()")
payment = {"invoice": "synthetic-1", "amount": 50}


def propose(workflow, action="pay", risk="50"):
    return gate.govern(agent_id="demo-agent", workflow=workflow, tool="payments", action=action, params=payment,
                       justification="synthetic invoice for the quick start", risk_level=risk)


allowed = propose("small")
expect("a payment inside the budget is allowed and gets a token", allowed.gate_state == "ALLOW" and allowed.token_id)

if allowed.token_id:
    first = gate.execute(allowed.token_id, "demo-agent", "payments", "pay", payment)
    expect("the token runs the action once", first.allowed)
    second = gate.execute(allowed.token_id, "demo-agent", "payments", "pay", payment)
    expect("the same token cannot be used again", not second.allowed)

over = propose("large", risk="500")
expect("a payment over the budget is refused", over.gate_state != "ALLOW" and not over.token_id)

unknown = propose("unknown", action="refund")
expect("an action with no policy is refused", unknown.gate_state != "ALLOW" and not unknown.token_id)

expect("the recorded decision verifies", gate.verify(allowed.run_id).verified)

sys.exit(1 if failures else 0)
