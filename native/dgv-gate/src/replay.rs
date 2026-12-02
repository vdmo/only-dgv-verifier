//! Re-run recorded decisions from an export, offline:
//!
//!     dgv-gate replay export.json --gate-key HEX [--strict] [--head head.json]
//!
//! `export.json` is what GET /decisions/export returns (not redacted). For each record this checks the decision
//! hash and the gate's signatures, then, for decisions made by policy evaluation, runs the same evaluation again on
//! the recorded inputs and compares the verdict. Pin the gate key from a source you trust, not from the export.
//!
//! What replay cannot establish: that the recorded inputs were true. Revocation, the outside verifier's answer, a
//! failed policy lookup and an invalid policy signature are taken as recorded. Refusals made before policy
//! evaluation and deferrals are checked for signatures only.
//!
//! Each record names the gate build that decided it. A different build may judge differently, so replay says when
//! the builds differ. `--strict` also fails the run for that, and for records that carry no inputs.
//!
//! Exit status: 0 everything that could be checked holds, 1 something does not, 2 unusable input or usage.

use super::{
    amount_refusal, compute_decision_hash, decision_basis_message, default_governance_script, distinct, judge_script,
    sha256_hex, GATE_VERSION,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) enum Outcome {
    Recomputed,
    /// Signatures hold; there is no evaluation to run again.
    SignedOnly,
    /// Written before inputs were recorded: only the decision hash and its signature can be checked.
    NoBasis,
}

fn signed(key: &VerifyingKey, message: &str, signature: Option<&str>) -> bool {
    signature
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| Signature::from_slice(&b).ok())
        .is_some_and(|s| key.verify(message.as_bytes(), &s).is_ok())
}

/// The verdict that the recorded inputs lead to.
pub(crate) fn reevaluate(basis: &Value, inputs: &Value) -> Result<(String, Vec<String>), String> {
    let deny = |reason: String| Ok(("DENY".to_string(), vec![reason]));
    let text = |v: &Value, name: &str| v[name].as_str().map(str::to_string).ok_or(format!("the basis lacks '{}'", name));
    if let Some(reason) = basis["revocation"].as_str() {
        return deny(format!("authority_revoked: {}", reason));
    }
    let policy = &basis["policy"];
    let unpolicied = basis["unpolicied_allowed"].as_bool().unwrap_or(false);
    if policy.is_null() {
        if !unpolicied {
            return deny(if basis["policy_lookup_failed"].as_bool() == Some(true) {
                "policy_lookup_failed".to_string()
            } else {
                "no_policy_for_tool_action".to_string()
            });
        }
    } else {
        let script = text(policy, "script")?;
        if policy["script_sha256"].as_str() != Some(sha256_hex(&script).as_str()) {
            return Err("the recorded policy script does not match its hash".to_string());
        }
        if policy["signature_valid"].as_bool() == Some(false) {
            return deny("policy_signature_invalid".to_string());
        }
        let needed = policy["min_justification_length"].as_i64().unwrap_or(0);
        let given = basis["justification_bytes"].as_u64().ok_or("the basis lacks 'justification_bytes'")?;
        if needed > 0 && given < needed as u64 {
            return deny(format!("justification_too_short: required {} chars, got {}", needed, given));
        }
        let approvals = policy["min_approvals"].as_i64().unwrap_or(0);
        // records made before approvers were listed carry no list at all
        if let Some(list) = policy["approvers"].as_array() {
            let names: Vec<String> = list.iter().filter_map(|a| a.as_str().map(str::to_string)).collect();
            if approvals > 0 && distinct(&names) < approvals {
                return deny("approvers_not_listed".to_string());
            }
        }
        if let Some(field) = policy["amount_param"].as_str() {
            if let Some(reason) = amount_refusal(&inputs["params"], field, &text(basis, "risk_level")?) {
                return deny(reason);
            }
        }
    }
    if let Some(reasons) = basis["semantic_denial"].as_array() {
        return Ok(("DENY".to_string(), reasons.iter().filter_map(|r| r.as_str().map(str::to_string)).collect()));
    }
    let risk = text(basis, "risk_level")?;
    let script = match policy["script"].as_str() {
        Some(s) => s.to_string(),
        None => default_governance_script(
            &text(basis, "agent_id")?,
            inputs["tool"].as_str().unwrap_or(""),
            inputs["action"].as_str().unwrap_or(""),
            &inputs["params"],
            risk.parse::<f64>().unwrap_or(1000.0),
            &text(basis, "context_hash")?,
        ),
    };
    let (state, reasons, _) = judge_script(&script, &risk, &basis["session_context"]);
    Ok((state, reasons))
}

fn same_build(basis: &Value) -> bool {
    basis["gate"]["source_sha256"].as_str() == Some(env!("DGV_SOURCE_SHA256"))
}

fn build_name(basis: &Value) -> String {
    match (basis["gate"]["version"].as_str(), basis["gate"]["source_sha256"].as_str()) {
        (Some(version), Some(source)) => format!("{} ({})", version, source.get(..12).unwrap_or(source)),
        _ => "a gate that did not record its build".to_string(),
    }
}

/// What a result of this command does not show. Printed with every run.
const LIMITS: &str = "What this cannot show:
- that the recorded inputs were true. Revocation, an outside verifier's answer, a failed policy lookup and an invalid
  policy signature are taken as recorded;
- that the export is complete: missing records are not detected;
- anything about refusals before evaluation, deferrals or delegations beyond their signatures.";

pub(crate) fn check_record(record: &Value, key: &VerifyingKey) -> Result<Outcome, String> {
    let text = |name: &str| record[name].as_str().ok_or(format!("missing '{}'", name));
    let inputs = &record["replay_inputs"];
    if inputs["params_redacted"].as_bool() == Some(true) {
        return Err("the export is redacted: export without redact=true".to_string());
    }
    let reasons: Vec<String> = serde_json::from_value(record["reason_codes"].clone()).map_err(|_| "bad reason_codes")?;
    let state = text("gate_state")?;
    let hash = compute_decision_hash(
        text("request_id")?,
        state,
        &reasons,
        inputs["tool"].as_str().unwrap_or(""),
        inputs["action"].as_str().unwrap_or(""),
        &inputs.get("params").cloned().unwrap_or(json!({})),
    );
    if hash != text("decision_hash")? {
        return Err("the decision hash does not match the record".to_string());
    }
    if !signed(key, &hash, record["signature"].as_str()) {
        return Err("the decision signature is not from this gate key".to_string());
    }
    let basis = &inputs["basis"];
    if basis.is_null() {
        return Ok(Outcome::NoBasis);
    }
    let message = decision_basis_message(&hash, basis).ok_or("the basis cannot be encoded")?;
    if !signed(key, &message, inputs["basis_signature"].as_str()) {
        return Err("the recorded inputs are not what the gate signed".to_string());
    }
    if basis["stage"].as_str() != Some("policy") {
        return Ok(Outcome::SignedOnly);
    }
    let (again, why) = reevaluate(basis, inputs)?;
    if again != state || why != reasons {
        let build = if same_build(basis) { "" } else { " (decided by a different gate build)" };
        return Err(format!("replay gives {} {:?}, the record says {} {:?}{}", again, why, state, reasons, build));
    }
    Ok(Outcome::Recomputed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gate_stamp, SigningKeys};

    /// An export of one refusal signed by `keys`, as decided by the build `stamp` names.
    fn export(keys: &SigningKeys, stamp: Value) -> String {
        let reasons = vec!["no_policy_for_tool_action".to_string()];
        let hash = compute_decision_hash("r-1", "DENY", &reasons, "t", "a", &json!({}));
        let basis = json!({"stage": "policy", "policy": null, "unpolicied_allowed": false, "gate": stamp});
        let signature = keys.sign_decision(&decision_basis_message(&hash, &basis).unwrap());
        json!({"decisions": [{"run_id": "run", "request_id": "r-1", "gate_state": "DENY", "reason_codes": reasons,
            "decision_hash": hash, "signature": keys.sign_decision(&hash),
            "replay_inputs": {"tool": "t", "action": "a", "params": {}, "basis": basis, "basis_signature": signature}}]})
        .to_string()
    }

    #[test]
    fn strict_replay_refuses_records_from_another_build() {
        let keys = SigningKeys::new();
        let key = hex::encode(keys.vk.to_bytes());
        let older = json!({"version": "0.0.1", "source_sha256": "0".repeat(64)});
        for (name, stamp, strict_status) in [("same", gate_stamp(), 0), ("other", older, 1), ("none", Value::Null, 1)] {
            let path = std::env::temp_dir().join(format!("dgv-replay-{}-{}.json", std::process::id(), name));
            std::fs::write(&path, export(&keys, stamp)).unwrap();
            let args = [path.display().to_string(), "--gate-key".to_string(), key.clone(), "--strict".to_string()];
            assert_eq!(run_cli(&args[..3]), 0, "{}", name);
            assert_eq!(run_cli(&args), strict_status, "{}", name);
            std::fs::remove_file(path).unwrap();
        }
    }
}

/// Why a log head saved earlier does not fit an export, or None if it does. The head is a file from
/// `GET /decisions/head`: signed by the gate, naming how many records the log held and the newest one's hash.
fn head_problem(head: &Value, records: &[Value], key: &VerifyingKey) -> Option<String> {
    let (Some(count), Some(hash), Some(generated)) =
        (head["count"].as_i64(), head["head_decision_hash"].as_str(), head["generated_unix_ms"].as_i64())
    else {
        return Some("the head file is not a log head".to_string());
    };
    if head["version"] != 1 {
        return Some("the head has an unknown version".to_string());
    }
    if head["verifying_key"].as_str() != Some(&hex::encode(key.to_bytes())) {
        return Some("the head is signed by a different key from the one you pinned".to_string());
    }
    if !signed(key, &format!("dgv-log-head-v1|{}|{}|{}", count, hash, generated), head["signature"].as_str()) {
        return Some("the head's signature is not valid".to_string());
    }
    if count == 0 {
        return None;
    }
    match records.iter().position(|r| r["decision_hash"].as_str() == Some(hash)) {
        None => Some("the export no longer holds the record the head names as the newest".to_string()),
        Some(at) if at as i64 + 1 != count => {
            Some(format!("the head counted {} records up to its newest, the export holds {}", count, at + 1))
        }
        Some(_) => None,
    }
}

pub(crate) fn run_cli(args: &[String]) -> i32 {
    let usage = "usage: dgv-gate replay <export.json> --gate-key <64 hex characters> [--strict] [--head <head.json>]";
    let (mut path, mut key, mut strict, mut head_path) = (None, None, false, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--gate-key" => key = rest.next(),
            "--strict" => strict = true,
            "--head" => head_path = rest.next(),
            _ if path.is_none() && !arg.starts_with("--") => path = Some(arg),
            _ => {
                eprintln!("{}", usage);
                return 2;
            }
        }
    }
    let (Some(path), Some(key)) = (path, key) else {
        eprintln!("{}", usage);
        return 2;
    };
    let key = hex::decode(key)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .and_then(|b| VerifyingKey::from_bytes(&b).ok());
    let export: Option<Value> = std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok());
    let (Some(key), Some(export)) = (key, export) else {
        eprintln!("cannot read the export or the key\n{}", usage);
        return 2;
    };
    let Some(records) = export["decisions"].as_array().filter(|r| !r.is_empty()) else {
        eprintln!("the export holds no decisions");
        return 2;
    };
    let mut head_failed = false;
    if let Some(head_path) = head_path {
        let head: Option<Value> = std::fs::read_to_string(head_path).ok().and_then(|t| serde_json::from_str(&t).ok());
        let Some(head) = head else {
            eprintln!("cannot read the head file\n{}", usage);
            return 2;
        };
        match head_problem(&head, records, &key) {
            None => println!("Log head: holds, nothing up to it has been removed"),
            Some(why) => {
                println!("Log head: FAILED, {}", why);
                head_failed = true;
            }
        }
    }
    let (mut recomputed, mut signed_only, mut no_basis, mut failed) = (0, 0, 0, 0);
    // builds other than this one, counted over the records whose signed inputs check out
    let mut others: BTreeMap<String, usize> = BTreeMap::new();
    for record in records {
        let outcome = check_record(record, &key);
        let basis = &record["replay_inputs"]["basis"];
        if matches!(outcome, Ok(Outcome::Recomputed | Outcome::SignedOnly)) && !same_build(basis) {
            *others.entry(build_name(basis)).or_default() += 1;
        }
        match outcome {
            Ok(Outcome::Recomputed) => recomputed += 1,
            Ok(Outcome::SignedOnly) => signed_only += 1,
            Ok(Outcome::NoBasis) => no_basis += 1,
            Err(why) => {
                failed += 1;
                println!("FAILED {}: {}", record["run_id"].as_str().unwrap_or("?"), why);
            }
        }
    }
    println!(
        "{} decisions: {} re-run with the same verdict, {} signed but nothing to re-run, {} without recorded inputs, {} failed",
        records.len(), recomputed, signed_only, no_basis, failed
    );
    println!("Replayed by gate {} ({})", GATE_VERSION, &env!("DGV_SOURCE_SHA256")[..12]);
    for (build, count) in &others {
        println!("WARNING: {} records were decided by {}, not by this build", count, build);
    }
    println!("{}", LIMITS);
    let other: usize = others.values().sum();
    if strict && (no_basis > 0 || other > 0) {
        println!("STRICT: {} records without recorded inputs, {} from another build", no_basis, other);
        return 1;
    }
    i32::from(failed > 0 || head_failed)
}
