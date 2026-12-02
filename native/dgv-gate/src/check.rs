//! Test policies before a gate uses them, offline:
//!
//!     dgv-gate check cases.json
//!
//! `cases.json` holds the policies, with the same fields as POST /policies, and the cases: each a request and the
//! verdict it must get. Cases are judged by the same function that replays live decisions.
//!
//! A case that should not be approved but is approved always fails the run. Another wrong result may be listed as a
//! known failure: it is reported every time and does not fail the run, and once it passes the mark has to go.
//!
//! Exit status: 0 every case holds or is a listed failure, 1 otherwise, 2 unusable input or usage.

use super::{replay, sha256_hex, GATE_VERSION};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Suite {
    policies: Vec<Policy>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    tool: String,
    action: String,
    script: String,
    policy_version: Option<String>,
    /// A policy that needs approvals must name that many approvers, or it refuses.
    min_approvals: Option<i64>,
    min_justification_length: Option<i64>,
    approvers: Option<Vec<String>>,
    amount_param: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    tool: String,
    action: String,
    risk_level: String,
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    justification: String,
    /// The action's details, for a policy that names where the amount is.
    #[serde(default)]
    params: Value,
    /// Earlier actions of this agent, newest first, as the script sees them.
    #[serde(default)]
    session_actions: Vec<Value>,
    /// The agent's authority has been revoked, with this reason.
    revoked: Option<String>,
    expect: String,
    /// A text one of the reason codes must contain, so a refusal for the wrong reason does not pass.
    reason_contains: Option<String>,
    /// Why this case is known to give the wrong result today.
    known_failure: Option<String>,
}

const NOT_CHECKED: &str = "Not checked: logins, rate limits, circuit breakers, quorum deferrals, outside verifiers, \
tenant policies, approvals and what happens after a verdict. A passing run says nothing about requests that have no \
case.";

/// Policy commands the gate has no input to check: it refuses every request whose script runs one.
const ALWAYS_REFUSE: [&str; 2] = ["volatility_limit", "time_window"];

fn judge(case: &Case, policy: Option<&Policy>) -> Result<(String, Vec<String>), String> {
    let basis = json!({
        "agent_id": case.agent_id,
        "risk_level": case.risk_level,
        "justification_bytes": case.justification.len(),
        "context_hash": sha256_hex(&case.tool),
        "revocation": case.revoked,
        "unpolicied_allowed": false,
        "policy": policy.map(|p| json!({
            "script": p.script,
            "script_sha256": sha256_hex(&p.script),
            "policy_version": p.policy_version,
            "min_justification_length": p.min_justification_length.unwrap_or(0),
            "min_approvals": p.min_approvals.unwrap_or(0),
            "approvers": p.approvers.clone().unwrap_or_default(),
            "amount_param": p.amount_param,
        })),
        "session_context": {
            "session_action_count": case.session_actions.len(),
            "session_actions": case.session_actions,
        },
    });
    replay::reevaluate(&basis, &json!({"tool": case.tool, "action": case.action, "params": case.params}))
}

fn unusable(why: String) -> i32 {
    eprintln!("{}", why);
    2
}

pub(crate) fn run_cli(args: &[String]) -> i32 {
    let [path] = args else {
        return unusable("usage: dgv-gate check <cases.json>".to_string());
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => return unusable(format!("cannot read {}: {}", path, e)),
    };
    let suite: Suite = match serde_json::from_str(&text) {
        Ok(suite) => suite,
        Err(e) => return unusable(format!("{} is not a case file: {}", path, e)),
    };
    if suite.cases.is_empty() {
        return unusable("the file holds no cases".to_string());
    }
    let mut seen = HashSet::new();
    if let Some(p) = suite.policies.iter().find(|p| !seen.insert((p.tool.as_str(), p.action.as_str()))) {
        return unusable(format!("two policies for {}/{}", p.tool, p.action));
    }
    let mut names = HashSet::new();
    for case in &suite.cases {
        if !names.insert(case.name.as_str()) {
            return unusable(format!("two cases are named '{}'", case.name));
        }
        if !["ALLOW", "DENY", "SILENCE"].contains(&case.expect.as_str()) {
            return unusable(format!("case '{}': expect must be ALLOW, DENY or SILENCE", case.name));
        }
    }

    let (mut passed, mut known, mut failed, mut false_allows) = (0, 0, 0, 0);
    for case in &suite.cases {
        let policy = suite.policies.iter().find(|p| p.tool == case.tool && p.action == case.action);
        let (state, reasons) = match judge(case, policy) {
            Ok(verdict) => verdict,
            Err(why) => return unusable(format!("case '{}': {}", case.name, why)),
        };
        let reason_ok = case.reason_contains.as_ref().is_none_or(|want| reasons.iter().any(|r| r.contains(want)));
        let got = format!("expected {}{}, got {} {:?}", case.expect,
            case.reason_contains.as_ref().map(|r| format!(" ({})", r)).unwrap_or_default(), state, reasons);
        if state == case.expect && reason_ok {
            match &case.known_failure {
                Some(_) => {
                    failed += 1;
                    println!("FAIL         {}: it passes now, so remove its known_failure mark", case.name);
                }
                None => {
                    passed += 1;
                    println!("pass         {}", case.name);
                }
            }
        } else if state == "ALLOW" && case.expect != "ALLOW" {
            false_allows += 1;
            println!("FALSE ALLOW  {}: {}", case.name, got);
        } else if let Some(why) = &case.known_failure {
            known += 1;
            println!("known        {}: {} ({})", case.name, got, why);
        } else {
            failed += 1;
            println!("FAIL         {}: {}", case.name, got);
        }
    }
    println!(
        "\n{} cases: {} passed, {} known failures, {} failed, {} false allows. Gate {} ({})",
        suite.cases.len(), passed, known, failed, false_allows, GATE_VERSION, &env!("DGV_SOURCE_SHA256")[..12]
    );
    if suite.cases.iter().all(|c| c.expect == "ALLOW") {
        println!("Note: no case expects a refusal.");
    }
    for p in &suite.policies {
        let blocked: Vec<&str> =
            ALWAYS_REFUSE.into_iter().filter(|c| p.script.contains(&format!("{}(", c))).collect();
        if !blocked.is_empty() {
            println!("WARNING: the policy for {}/{} uses {}, which the gate cannot check: every request that runs it \
                      is refused", p.tool, p.action, blocked.join(", "));
        }
    }
    println!("{}", NOT_CHECKED);
    i32::from(failed + false_allows > 0)
}
