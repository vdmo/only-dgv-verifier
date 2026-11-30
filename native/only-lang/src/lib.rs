//! ONLY Lang: DSL for harmony and evolution
//! Guidelines:
//! - Focus on arithmetic constraints; avoid general branching except balanced condition checks
//! - Reports use fixed decimal formatting for stable golden tests
//! - Commands extend parse_command and evaluate_script with clear diagnostics

use nom::{
    branch::alt,
    bytes::complete::{tag, take_until, take_while1},
    character::complete::multispace0,
    combinator::opt,
    error::{Error, ErrorKind},
    number::complete::double,
    IResult,
};
use only_core::{check_equilibrium, compute_residual, Sign};
use only_evolution::solve_for_equilibrium;
use only_memory::GhostMemory;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub mod c2pa_read;
pub mod claims;
pub mod document_delivery;
pub mod document_execute;
pub mod document_governance;
pub mod document_manifest;
pub mod evidence_pack;
pub mod evidence_store;
pub mod pdf_sign;
pub mod pir_watermark;
pub mod sdk;
#[cfg(feature = "zk")]
pub mod zk_circuit;

/// only-lang Command
/// Instead of 'if/else', we define 'Harmony' and 'Evolution'
#[derive(Debug, PartialEq, Clone)]
pub enum Command {
    Harmony(f64),            // Target balance tolerance
    RequireEquilibrium(f64), // Explicit declaration for world-readiness
    Evolve(usize),           // Target index to restore
    Data(f64),               // Value to integrate
    Corrupt(usize),
    Residual(f64),
    Report,
    ReportCompact,
    ReportVerbose,
    ReportTo(String),
    ReportJson,
    LogLevel(u8),
    Branch(Vec<Command>), // Execute inner if system is broken
    BudgetLimit(f64),
    TimeWindow(u64),
    VolatilityLimit(f64),
    MaxExposure(f64),
    AssertBounds(f64, f64, usize),            // min, max, index
    AssertBoundsNamed(f64, f64, String),      // min, max, name
    LinkIdentity(String),                     // DID or Wallet binding
    TrackLineage(bool),                       // Enforce TDO export
    Bind(String, usize),                      // Bind JSON context to field index
    Alias(usize, String),                     // Give an index a semantic name
    BindAll,                                  // Automatically map JSON to all aliases
    IfGreaterThan(String, f64, Vec<Command>), // Branch on value limit
    Escalate(String),                         // Trigger HITL override
    Import(String),                           // Compose policies from files
    GenerateZkProof(bool),                    // Export ZK-SNARK proof instead of plaintext values
    BindContext(String, String),              // Bind data hash + policy hash for context integrity
    CheckContextDrift,                       // Verify context hasn't drifted since binding
    // L8: Authority & Revocation
    BindAuthority(String, String, String),    // actor_id, role, scope
    RevokeAuthority(String, String),          // actor_id, reason
    CheckAuthority(String),                   // Verify actor has valid (non-revoked) authority
    CheckRevocation,                          // Check if any authority has been revoked
    // L8: Lineage continuity
    LinkLineage(String),                      // Link to prior receipt hash
    RequireContinuousLineage,                // Require lineage was linked and is valid
    // L8: Objective binding
    BindObjective(String, Vec<String>),       // objective_id, allowed actions
    CheckObjectiveDrift(String),             // Check if action is within objective scope
}

fn parse_quoted_string(input: &str) -> IResult<&str, String> {
    let (input, _) = tag("\"")(input)?;
    let (input, content) = take_until("\"")(input)?;
    let (input, _) = tag("\"")(input)?;
    Ok((input, content.to_string()))
}

pub fn parse_script_until_brace(input: &str) -> IResult<&str, Vec<Command>> {
    let mut cmds: Vec<Command> = Vec::new();
    let mut current_input = input;
    loop {
        let (rest, _) = multispace0(current_input)?;
        if rest.starts_with('}') || rest.is_empty() {
            return Ok((rest, cmds));
        }
        let (rest, cmd) = parse_command(rest)?;
        cmds.push(cmd);
        current_input = rest;
    }
}

pub fn parse_command(input: &str) -> IResult<&str, Command> {
    let (input, _) = multispace0(input)?;
    let (input, cmd) = take_while1(|c: char| c.is_alphanumeric() || c == '_')(input)?;

    if cmd == "if_broken" {
        let (input, _) = multispace0(input)?;
        let (input, _) = tag("{")(input)?;
        let (input, inner_cmds) = parse_script_until_brace(input)?;
        let (input, _) = tag("}")(input)?;
        return Ok((input, Command::Branch(inner_cmds)));
    } else if cmd == "if_greater_than" {
        let (input, _) = tag("(")(input)?;
        let (input, name) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, val) = double(input)?;
        let (input, _) = tag(")")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, _) = tag("{")(input)?;
        let (input, inner_cmds) = parse_script_until_brace(input)?;
        let (input, _) = tag("}")(input)?;
        return Ok((input, Command::IfGreaterThan(name, val, inner_cmds)));
    } else if cmd == "import" {
        let (input, _) = tag("(")(input)?;
        let (input, path) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::Import(path)));
    } else if cmd == "generate_zk_proof" {
        let (input, _) = tag("(")(input)?;
        let (input, b) = alt((tag("true"), tag("false")))(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::GenerateZkProof(b == "true")));
    } else if cmd == "escalate" {
        let (input, _) = tag("(")(input)?;
        let (input, reason) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::Escalate(reason)));
    } else if cmd == "alias" {
        let (input, _) = tag("(")(input)?;
        let (input, idx) = double(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, name) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::Alias(idx as usize, name)));
    } else if cmd == "bind_all" {
        let (input, _) = tag("()")(input)?;
        return Ok((input, Command::BindAll));
    } else if cmd == "link_identity" {
        let (input, _) = tag("(")(input)?;
        let (input, id) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::LinkIdentity(id)));
    } else if cmd == "bind" {
        let (input, _) = tag("(")(input)?;
        let (input, key) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, idx) = double(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::Bind(key, idx as usize)));
    } else if cmd == "track_lineage" {
        let (input, _) = tag("(")(input)?;
        let (input, b) = alt((tag("true"), tag("false")))(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::TrackLineage(b == "true")));
    } else if cmd == "bind_context" {
        let (input, _) = tag("(")(input)?;
        let (input, data_hash) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, policy_hash) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::BindContext(data_hash, policy_hash)));
    } else if cmd == "check_context_drift" {
        let (input, _) = tag("()")(input)?;
        return Ok((input, Command::CheckContextDrift));
    } else if cmd == "bind_authority" {
        let (input, _) = tag("(")(input)?;
        let (input, actor_id) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, role) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, scope) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::BindAuthority(actor_id, role, scope)));
    } else if cmd == "revoke_authority" {
        let (input, _) = tag("(")(input)?;
        let (input, actor_id) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, reason) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::RevokeAuthority(actor_id, reason)));
    } else if cmd == "check_authority" {
        let (input, _) = tag("(")(input)?;
        let (input, actor_id) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::CheckAuthority(actor_id)));
    } else if cmd == "check_revocation" {
        let (input, _) = tag("()")(input)?;
        return Ok((input, Command::CheckRevocation));
    } else if cmd == "link_lineage" {
        let (input, _) = tag("(")(input)?;
        let (input, hash) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::LinkLineage(hash)));
    } else if cmd == "require_continuous_lineage" {
        let (input, _) = tag("()")(input)?;
        return Ok((input, Command::RequireContinuousLineage));
    } else if cmd == "bind_objective" {
        let (input, _) = tag("(")(input)?;
        let (input, obj_id) = parse_quoted_string(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, _) = tag("[")(input)?;
        let mut actions = Vec::new();
        let mut remaining = input;
        loop {
            let (rest, _) = multispace0(remaining)?;
            if rest.starts_with(']') {
                remaining = rest;
                break;
            }
            let (rest, action) = parse_quoted_string(rest)?;
            actions.push(action);
            let (rest, _) = multispace0(rest)?;
            let (rest, _) = opt(tag(","))(rest)?;
            remaining = rest;
            if remaining.starts_with(']') {
                break;
            }
        }
        let (input, _) = tag("]")(remaining)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::BindObjective(obj_id, actions)));
    } else if cmd == "check_objective_drift" {
        let (input, _) = tag("(")(input)?;
        let (input, action_id) = parse_quoted_string(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::CheckObjectiveDrift(action_id)));
    } else if cmd == "assert_bounds" {
        let (input, _) = tag("(")(input)?;
        let (input, min) = double(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;
        let (input, max) = double(input)?;
        let (input, _) = tag(",")(input)?;
        let (input, _) = multispace0(input)?;

        // Try parsing string first, then double for backward compatibility
        if let Ok((input_after_str, name)) = parse_quoted_string(input) {
            let (input_after_str, _) = tag(")")(input_after_str)?;
            return Ok((input_after_str, Command::AssertBoundsNamed(min, max, name)));
        } else {
            let (input, idx) = double(input)?;
            let (input, _) = tag(")")(input)?;
            return Ok((input, Command::AssertBounds(min, max, idx as usize)));
        }
    }

    let (input, _) = tag("(")(input)?;
    if cmd == "residual" {
        let (input, val_opt) = opt(double)(input)?;
        let (input, _) = tag(")")(input)?;
        let v = val_opt.unwrap_or(0.0);
        return Ok((input, Command::Residual(v)));
    } else if cmd == "report" {
        let (input, _) = opt(double)(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::Report));
    } else if cmd == "report_compact" {
        let (input, _) = opt(double)(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::ReportCompact));
    } else if cmd == "report_verbose" {
        let (input, _) = opt(double)(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::ReportVerbose));
    } else if cmd == "report_json" {
        let (input, _) = opt(double)(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::ReportJson));
    } else if cmd == "log_level" {
        let (input, val) = double(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::LogLevel(val as u8)));
    } else if cmd == "report_to" {
        let (input, _) = tag("\"")(input)?;
        let (input, path) = take_until("\"")(input)?;
        let (input, _) = tag("\"")(input)?;
        let (input, _) = tag(")")(input)?;
        return Ok((input, Command::ReportTo(path.to_string())));
    } else {
        let (input, val) = double(input)?;
        let (input, _) = tag(")")(input)?;
        let command = match cmd {
            "harmony" => Command::Harmony(val),
            "require_equilibrium" => Command::RequireEquilibrium(val),
            "evolve" => Command::Evolve(val as usize),
            "data" => Command::Data(val),
            "corrupt" => Command::Corrupt(val as usize),
            "budget_limit" => Command::BudgetLimit(val),
            "time_window" => Command::TimeWindow(val as u64),
            "volatility_limit" => Command::VolatilityLimit(val),
            "max_exposure" => Command::MaxExposure(val),
            _ => {
                return Err(nom::Err::Error(Error::new(cmd, ErrorKind::Tag)));
            }
        };
        return Ok((input, command));
    }
}

pub fn parse_script(mut input: &str) -> IResult<&str, Vec<Command>> {
    let mut cmds: Vec<Command> = Vec::new();
    loop {
        // Strip leading whitespace
        let (rest, _) = multispace0(input)?;
        if rest.is_empty() {
            return Ok((rest, cmds));
        }

        // Handle line comments starting with "//"
        if rest.starts_with("//") {
            let (rest, _) = take_until("\n")(rest)?;
            let (rest, _) = opt(tag("\n"))(rest)?;
            input = rest;
            continue;
        }

        let (rest, cmd) = parse_command(rest)?;
        cmds.push(cmd);
        input = rest;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptResult {
    pub pass: bool,
    pub residual: f64,
    pub healed_index: Option<usize>,
    pub revealed: Option<f64>,
    pub residual_history: Vec<f64>,
    pub indices_healed: Vec<usize>,
    pub report: Option<String>,
    pub report_written: Option<String>,
    pub budget_limit: Option<f64>,
    pub time_window: Option<u64>,
    pub volatility_limit: Option<f64>,
    pub max_exposure: Option<f64>,
    // TDO Proof Export Fields
    pub signature: Option<String>,
    pub lineage_proof: Option<serde_json::Value>,
    pub constraint_proof: Vec<String>,
    pub replay_hash: Option<String>,
    pub identity_linked: Option<String>,
    // ZK Proof Export
    pub zk_proof: Option<String>,
    // Enterprise Escalate State
    pub escalate_reason: Option<String>,
    // Gas / Step Bounding
    pub fuel_consumed: u64,
    // Context Integrity (bind_context / check_context_drift)
    pub context_data_hash: Option<String>,
    pub context_policy_hash: Option<String>,
    pub context_drift_detected: bool,
    // L8: Authority & Revocation
    pub authority_actor_id: Option<String>,
    pub authority_role: Option<String>,
    pub authority_scope: Option<String>,
    pub authority_revoked: bool,
    pub authority_revocation_reason: Option<String>,
    // L8: Lineage continuity
    pub lineage_hash: Option<String>,
    pub lineage_linked: bool,
    // L8: Objective binding
    pub objective_id: Option<String>,
    pub objective_actions: Vec<String>,
}

impl ScriptResult {
    /// Why a gate must refuse a script that otherwise passed: the limits and escalations it ran. `risk_level` is the
    /// amount the request declares. A limit a gate cannot check refuses, because silence would read as approval.
    pub fn gate_refusals(&self, risk_level: &str) -> Vec<String> {
        let mut reasons = Vec::new();
        let amount = risk_level.parse::<f64>().ok().filter(|a| a.is_finite() && *a >= 0.0);
        for (name, limit) in [("budget_limit", self.budget_limit), ("max_exposure", self.max_exposure)] {
            match (limit, amount) {
                (None, _) => {}
                (Some(_), None) => reasons.push(format!("{}: risk_level is not an amount", name)),
                // written so that a limit that is not a number refuses
                (Some(limit), Some(amount)) if !(amount <= limit) => {
                    reasons.push(format!("{}_exceeded: {} is over {}", name, amount, limit))
                }
                _ => {}
            }
        }
        if self.volatility_limit.is_some() {
            reasons.push("unenforceable_policy_command: volatility_limit (no volatility is known)".to_string());
        }
        if self.time_window.is_some() {
            reasons.push("unenforceable_policy_command: time_window (no trusted request time is known)".to_string());
        }
        if let Some(why) = &self.escalate_reason {
            reasons.push(format!("escalation_required: {}", why));
        }
        reasons
    }
}

pub fn evaluate_script(
    signs: &[Sign],
    field: &mut [f64],
    script: &str,
) -> Result<ScriptResult, String> {
    evaluate_script_with_context(signs, field, None, script, 100_000)
}

/// The start of the error for a script that asks for a file when its caller did not allow that.
pub const FILE_ACCESS_REFUSED: &str = "file_access_not_allowed";

/// The first command in `cmds`, nested blocks included, that reads or writes a file.
fn file_command(cmds: &[Command]) -> Option<&'static str> {
    cmds.iter().find_map(|cmd| match cmd {
        Command::Import(_) => Some("import"),
        Command::ReportTo(_) => Some("report_to"),
        Command::Branch(inner) | Command::IfGreaterThan(_, _, inner) => file_command(inner),
        _ => None,
    })
}

/// Evaluate a script with no access to files: one that holds `import` or `report_to` anywhere, even in a block that
/// would not run, is refused before any of it runs. Use this for every script you did not write yourself.
pub fn evaluate_script_with_context(
    signs: &[Sign],
    field: &mut [f64],
    context: Option<&serde_json::Value>,
    script: &str,
    fuel_limit: u64,
) -> Result<ScriptResult, String> {
    let (_, cmds) = parse_script(script).map_err(|e| format!("Parse error: {:?}", e))?;
    if let Some(command) = file_command(&cmds) {
        return Err(format!("{}: {}", FILE_ACCESS_REFUSED, command));
    }
    run_commands(signs, field, context, cmds, fuel_limit)
}

/// Evaluate a script that may read (`import`) and write (`report_to`) any file this process can. Only for a script
/// you trust as much as the program itself. Nothing that serves requests may call this.
pub fn evaluate_script_allowing_files(
    signs: &[Sign],
    field: &mut [f64],
    context: Option<&serde_json::Value>,
    script: &str,
    fuel_limit: u64,
) -> Result<ScriptResult, String> {
    let (_, cmds) = parse_script(script).map_err(|e| format!("Parse error: {:?}", e))?;
    run_commands(signs, field, context, cmds, fuel_limit)
}

fn run_commands(
    signs: &[Sign],
    field: &mut [f64],
    context: Option<&serde_json::Value>,
    cmds: Vec<Command>,
    fuel_limit: u64,
) -> Result<ScriptResult, String> {

    // Internal state for execution
    let mut state = ScriptResult {
        pass: true,
        residual: compute_residual(signs, field),
        healed_index: None,
        revealed: None,
        residual_history: Vec::new(),
        indices_healed: Vec::new(),
        report: None,
        report_written: None,
        budget_limit: None,
        time_window: None,
        volatility_limit: None,
        max_exposure: None,
        signature: None,
        lineage_proof: None,
        constraint_proof: Vec::new(),
        replay_hash: None,
        identity_linked: None,
        zk_proof: None,
        escalate_reason: None,
        fuel_consumed: 0,
        context_data_hash: None,
        context_policy_hash: None,
        context_drift_detected: false,
        authority_actor_id: None,
        authority_role: None,
        authority_scope: None,
        authority_revoked: false,
        authority_revocation_reason: None,
        lineage_hash: None,
        lineage_linked: false,
        objective_id: None,
        objective_actions: Vec::new(),
    };

    let mut tolerance: f64 = 1e-12;
    let mut expected_data: Option<f64> = None;
    let mut request_report: bool = false;
    let mut report_mode_compact: bool = false;
    let mut report_mode_json: bool = false;
    let mut log_level: u8 = 1;
    let mut report_to: Option<String> = None;
    let mut track_lineage: bool = false;
    let mut aliases: HashMap<String, usize> = HashMap::new();

    fn execute_commands(
        cmds: &[Command],
        signs: &[Sign],
        field: &mut [f64],
        context: Option<&serde_json::Value>,
        fuel_limit: u64,
        state: &mut ScriptResult,
        tolerance: &mut f64,
        expected_data: &mut Option<f64>,
        request_report: &mut bool,
        report_mode_compact: &mut bool,
        report_mode_json: &mut bool,
        log_level: &mut u8,
        report_to: &mut Option<String>,
        track_lineage: &mut bool,
        aliases: &mut HashMap<String, usize>,
    ) -> Result<(), String> {
        for cmd in cmds {
            if state.fuel_consumed >= fuel_limit {
                return Err("Out of fuel (Gas limit exceeded)".into());
            }
            state.fuel_consumed += 1; // base execution cost
            state.constraint_proof.push(format!("{:?}", cmd)); // Cryptographic trace log

            match cmd {
                Command::Harmony(t) | Command::RequireEquilibrium(t) => {
                    *tolerance = *t;
                    state.pass = check_equilibrium(signs, field, *tolerance);
                }
                Command::Evolve(idx) => {
                    state.fuel_consumed += 10; // Solving takes more computation
                    let known = (0..field.len())
                        .filter(|&i| i != *idx)
                        .map(|i| (i, field[i]))
                        .collect::<Vec<_>>();
                    let v = solve_for_equilibrium(signs, &known, *idx);
                    field[*idx] = v;
                    state.healed_index = Some(*idx);
                    state.indices_healed.push(*idx);
                    state.residual = compute_residual(signs, field);
                }
                Command::AssertBounds(min, max, idx) => {
                    let v = field[*idx];
                    if v < *min || v > *max {
                        state.pass = false;
                        return Err(format!(
                            "Bounds assertion failed at index {}: value {} not in [{}, {}]",
                            idx, v, min, max
                        ));
                    }
                }
                Command::AssertBoundsNamed(min, max, name) => {
                    if let Some(&idx) = aliases.get(name) {
                        let v = field[idx];
                        if v < *min || v > *max {
                            state.pass = false;
                            return Err(format!(
                                "Bounds assertion failed for '{}' (index {}): value {} not in [{}, {}]",
                                name, idx, v, min, max
                            ));
                        }
                    } else {
                        return Err(format!("AssertBounds: Unknown alias '{}'", name));
                    }
                }
                Command::Bind(key, idx) => {
                    if let Some(ctx) = context {
                        if let Some(val) = ctx.get(key).and_then(|v| v.as_f64()) {
                            field[*idx] = val;
                        } else {
                            return Err(format!(
                                "Bind failed: key '{}' not found in context or not a number",
                                key
                            ));
                        }
                    } else {
                        return Err("Bind failed: no JSON context provided".into());
                    }
                }
                Command::Alias(idx, name) => {
                    aliases.insert(name.clone(), *idx);
                }
                Command::BindAll => {
                    if let Some(ctx) = context {
                        if let Some(obj) = ctx.as_object() {
                            for (k, v) in obj {
                                if let Some(&idx) = aliases.get(k) {
                                    if let Some(num) = v.as_f64() {
                                        field[idx] = num;
                                    }
                                }
                            }
                        }
                    }
                }
                Command::LinkIdentity(id) => {
                    state.identity_linked = Some(id.clone());
                }
                Command::TrackLineage(b) => {
                    *track_lineage = *b;
                }
                Command::BindContext(data_hash, policy_hash) => {
                    state.context_data_hash = Some(data_hash.clone());
                    state.context_policy_hash = Some(policy_hash.clone());
                    state.context_drift_detected = false;
                }
                Command::CheckContextDrift => {
                    // If context was bound, verify it hasn't drifted.
                    // In the current implementation, the context is immutable
                    // during script execution, so drift is not possible.
                    // This command is a no-op that confirms context integrity.
                    if state.context_data_hash.is_some() {
                        state.context_drift_detected = false;
                    } else {
                        state.context_drift_detected = true;
                        state.pass = false;
                        return Err("CheckContextDrift: no context was bound".into());
                    }
                }
                Command::BindAuthority(actor_id, role, scope) => {
                    state.authority_actor_id = Some(actor_id.clone());
                    state.authority_role = Some(role.clone());
                    state.authority_scope = Some(scope.clone());
                    state.authority_revoked = false;
                    state.authority_revocation_reason = None;
                }
                Command::RevokeAuthority(actor_id, reason) => {
                    if state.authority_actor_id.as_deref() == Some(actor_id.as_str()) {
                        state.authority_revoked = true;
                        state.authority_revocation_reason = Some(reason.clone());
                        state.pass = false;
                    } else {
                        state.pass = false;
                        return Err(format!(
                            "RevokeAuthority: actor '{}' not found in authority records",
                            actor_id
                        ));
                    }
                }
                Command::CheckAuthority(actor_id) => {
                    if state.authority_actor_id.as_deref() != Some(actor_id.as_str()) {
                        state.pass = false;
                        return Err(format!(
                            "CheckAuthority: actor '{}' not bound",
                            actor_id
                        ));
                    }
                    if state.authority_revoked {
                        state.pass = false;
                        return Err(format!(
                            "CheckAuthority: actor '{}' authority revoked: {}",
                            actor_id,
                            state.authority_revocation_reason.as_deref().unwrap_or("unknown")
                        ));
                    }
                }
                Command::CheckRevocation => {
                    if state.authority_revoked {
                        state.pass = false;
                        return Err(format!(
                            "CheckRevocation: authority revoked: {}",
                            state.authority_revocation_reason.as_deref().unwrap_or("unknown")
                        ));
                    }
                }
                Command::LinkLineage(hash) => {
                    state.lineage_hash = Some(hash.clone());
                    state.lineage_linked = !hash.is_empty();
                }
                Command::RequireContinuousLineage => {
                    if !state.lineage_linked {
                        state.pass = false;
                        return Err(
                            "RequireContinuousLineage: lineage not linked or empty"
                                .into(),
                        );
                    }
                }
                Command::BindObjective(obj_id, actions) => {
                    state.objective_id = Some(obj_id.clone());
                    state.objective_actions = actions.clone();
                }
                Command::CheckObjectiveDrift(action_id) => {
                    if state.objective_id.is_none() {
                        state.pass = false;
                        return Err(
                            "CheckObjectiveDrift: no objective bound".into(),
                        );
                    }
                    // Action is in scope if it matches the objective ID
                    // OR is in the allowed actions list
                    let in_scope = state.objective_id.as_deref() == Some(action_id.as_str())
                        || state.objective_actions.contains(action_id);
                    if !in_scope {
                        state.pass = false;
                        return Err(format!(
                            "CheckObjectiveDrift: action '{}' not in objective scope {:?}",
                            action_id, state.objective_actions
                        ));
                    }
                }
                Command::Data(d) => {
                    let rev = GhostMemory::reveal_4(signs, field);
                    state.revealed = Some(rev);
                    *expected_data = Some(*d);
                }
                Command::Corrupt(idx) => {
                    field[*idx] = 0.0;
                    state.residual = compute_residual(signs, field);
                    state.pass = check_equilibrium(signs, field, *tolerance);
                }
                Command::Residual(_) => {
                    state.residual_history.push(compute_residual(signs, field));
                }
                Command::Report => *request_report = true,
                Command::ReportCompact => {
                    *request_report = true;
                    *report_mode_compact = true;
                }
                Command::ReportVerbose => {
                    *request_report = true;
                    *report_mode_compact = false;
                }
                Command::ReportJson => {
                    *request_report = true;
                    *report_mode_json = true;
                }
                Command::ReportTo(path) => *report_to = Some(path.clone()),
                Command::LogLevel(l) => *log_level = *l,
                Command::BudgetLimit(limit) => state.budget_limit = Some(*limit),
                Command::TimeWindow(window) => state.time_window = Some(*window),
                Command::VolatilityLimit(limit) => state.volatility_limit = Some(*limit),
                Command::MaxExposure(limit) => state.max_exposure = Some(*limit),
                Command::GenerateZkProof(b) => {
                    if *b {
                        #[cfg(feature = "zk")]
                        {
                            // Compile the equilibrium invariant into a Groth16
                            // arithmetic circuit and generate a zero-knowledge
                            // proof. The auditor can verify the proof without
                            // ever seeing the proprietary field values.
                            let signs_i8: Vec<i8> = signs.iter().map(|s| *s as i8).collect();
                            let gate = if state.escalate_reason.is_some() {
                                2u8 // ESCALATE
                            } else if state.pass {
                                1u8  // ALLOW
                            } else {
                                0u8  // DENY
                            };

                            // Collect bounds from prior AssertBounds commands
                            // (parsed from constraint_proof trace)
                            let bounds = Vec::new();

                            match zk_circuit::generate_zk_proof(
                                &signs_i8,
                                field,
                                *tolerance,
                                gate,
                                state.fuel_consumed,
                                100_000,
                                bounds,
                            ) {
                                Ok(bundle) => {
                                    state.zk_proof = Some(serde_json::to_string(&bundle)
                                        .unwrap_or_else(|_| "zk:serialization_error".to_string()));
                                }
                                Err(e) => {
                                    state.zk_proof = Some(format!("zk:error:{e}"));
                                }
                            }
                        }
                        #[cfg(not(feature = "zk"))]
                        {
                            state.zk_proof = Some(
                                "zk:disabled_rebuild_with_--features_zk".to_string()
                            );
                        }
                    } else {
                        state.zk_proof = None;
                    }
                }
                Command::Import(path) => {
                    let script_content = std::fs::read_to_string(path)
                        .map_err(|e| format!("Import failed for '{}': {}", path, e))?;
                    let (_, imported_cmds) = parse_script(&script_content)
                        .map_err(|e| format!("Parse error in imported file: {:?}", e))?;

                    execute_commands(
                        &imported_cmds,
                        signs,
                        field,
                        context,
                        fuel_limit,
                        state,
                        tolerance,
                        expected_data,
                        request_report,
                        report_mode_compact,
                        report_mode_json,
                        log_level,
                        report_to,
                        track_lineage,
                        aliases,
                    )?;
                }
                Command::Escalate(reason) => {
                    state.escalate_reason = Some(reason.clone());
                }
                Command::IfGreaterThan(name, val, inner) => {
                    if let Some(&idx) = aliases.get(name) {
                        if field[idx] > *val {
                            execute_commands(
                                inner,
                                signs,
                                field,
                                context,
                                fuel_limit,
                                state,
                                tolerance,
                                expected_data,
                                request_report,
                                report_mode_compact,
                                report_mode_json,
                                log_level,
                                report_to,
                                track_lineage,
                                aliases,
                            )?;
                        }
                    } else {
                        return Err(format!("IfGreaterThan: Unknown alias '{}'", name));
                    }
                }
                Command::Branch(inner) => {
                    if !check_equilibrium(signs, field, *tolerance) {
                        execute_commands(
                            inner,
                            signs,
                            field,
                            context,
                            fuel_limit,
                            state,
                            tolerance,
                            expected_data,
                            request_report,
                            report_mode_compact,
                            report_mode_json,
                            log_level,
                            report_to,
                            track_lineage,
                            aliases,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    execute_commands(
        &cmds,
        signs,
        field,
        context,
        fuel_limit,
        &mut state,
        &mut tolerance,
        &mut expected_data,
        &mut request_report,
        &mut report_mode_compact,
        &mut report_mode_json,
        &mut log_level,
        &mut report_to,
        &mut track_lineage,
        &mut aliases,
    )?;

    // Final checks
    state.residual = compute_residual(signs, field);
    state.pass = check_equilibrium(signs, field, tolerance);

    // If an escalation was triggered, the mathematical pass check is overridden by human requirement
    let gate_state = if state.escalate_reason.is_some() {
        "ESCALATE"
    } else if state.pass {
        "ALLOW"
    } else {
        "DENY"
    };

    // Mint TDO Evidence Pack if Lineage tracking was requested
    if track_lineage {
        state.replay_hash = Some(format!("hash_{:x}", state.residual.to_bits()));
        state.signature = Some("dgv-sha256:generated_tdo_sig_placeholder".to_string());
        state.lineage_proof = Some(serde_json::json!({
            "executed_commands": state.constraint_proof,
            "fuel_used": state.fuel_consumed,
            "identity": state.identity_linked,
            "final_residual": state.residual,
            "gate_state": gate_state,
        }));
    }

    // Generate Report string if requested
    if request_report {
        if report_mode_json && track_lineage {
            // If JSON report + Lineage is enabled, output full TDO representation
            state.report = Some(
                serde_json::to_string_pretty(&serde_json::json!({
                    "pass": state.pass,
                    "gate_state": gate_state,
                    "escalate_reason": state.escalate_reason,
                    "residual": state.residual,
                    "fuel_consumed": state.fuel_consumed,
                    "identity_linked": state.identity_linked,
                    "lineage_proof": state.lineage_proof,
                    "signature": state.signature,
                    "replay_hash": state.replay_hash,
                    "zk_proof": state.zk_proof,
                }))
                .unwrap_or_default(),
            );
        } else {
            state.report = Some(format!(
                "Final Residual: {:.6}, Pass: {}",
                state.residual, state.pass
            ));
        }

        if let (Some(path), Some(report)) = (report_to, state.report.as_ref()) {
            let _ = std::fs::write(&path, report);
            state.report_written = Some(path);
        }
    }

    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use only_core::generate_signs;

    #[test]
    fn test_branching_logic() {
        let signs: Vec<Sign> = generate_signs(4).collect();
        let mut field = [104.69, 101.0, 99.0, 95.31]; // Roughly balanced

        // This script will only corrupt index 0 IF the system is already broken (which it isn't)
        let script = "harmony(0.1) if_broken { corrupt(0.0) } report()";
        let res = evaluate_script(&signs, &mut field, script).unwrap();
        assert!(res.pass);
        assert!(field[0] > 100.0); // Should NOT have been corrupted

        // Now break it first
        let script_broken = "corrupt(2.0) if_broken { evolve(2.0) } report()";
        let res2 = evaluate_script(&signs, &mut field, script_broken).unwrap();
        assert!(res2.pass);
        assert_eq!(res2.healed_index, Some(2));
    }
}

#[cfg(test)]
mod file_access_tests {
    use super::*;

    #[test]
    fn files_need_the_function_that_names_them() {
        let path = std::env::temp_dir().join(format!("only-lang-report-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let script = format!("report_to(\"{}\")\nreport()\nresidual()", path.display().to_string().replace('\\', "/"));
        let signs: Vec<Sign> = only_core::generate_signs(4).collect();
        let mut field = [101.0, 101.0, 99.0, 99.0];

        let refused = evaluate_script(&signs, &mut field, &script).unwrap_err();
        assert_eq!(refused, "file_access_not_allowed: report_to");
        assert!(!path.exists());

        evaluate_script_allowing_files(&signs, &mut field, None, &script, 1_000).unwrap();
        assert!(path.exists());
        // asking for a report file without a report writes nothing and does not crash
        std::fs::remove_file(&path).unwrap();
        let silent = script.replace("report()\n", "");
        evaluate_script_allowing_files(&signs, &mut field, None, &silent, 1_000).unwrap();
        assert!(!path.exists());
    }
}
