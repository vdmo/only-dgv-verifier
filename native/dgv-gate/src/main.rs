//! DGV Enforcement Gate — Phase 2 (persistent storage)
//!
//! A real HTTP server that intercepts agent tool calls and returns computed
//! decisions with signed receipts. State persists across restarts via
//! a pluggable Storage trait (SQLite for dev, Postgres for production).
//!
//! Endpoints:
//!   POST /govern            — evaluate a proposal, return signed decision
//!   POST /execute           — verify token, mark consumed, return receipt
//!   GET  /verify/:run_id    — re-derive decision hash, compare to stored
//!   GET  /health            — liveness probe
//!   GET  /stats             — counters
//!   POST /policies          — store a policy (tool+action -> script)
//!   GET  /policies/:tool/:action — get active policy for tool+action
//!   POST /revocations      — revoke an actor
//!   GET  /revocations      — list revocations
//!   POST /tenant/:tenant_id/policies — store tenant-specific policy

use only_quorum_core as qcore;
use only_delegation_core as dcore;
mod check;
mod replay;

use axum::{
    extract::{Json, Path, Query, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{delete, get, post, put},
    Router,
};
use dgv_storage::{
    AgentKeyRecord, ApprovalRecord, DecisionRecord, DelegationRecord,
    EvidenceArtifactRecord, PendingDecisionRecord, PolicyRecord, PostgresStorage,
    RevocationRecord, SessionActionRecord, SqliteStorage, Storage, StorageError, TokenRecord,
    VerificationEventRecord,
};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use jsonwebtoken::{decode, decode_header, DecodingKey, Validation, Algorithm};
use only_core::{generate_signs, Sign};
use only_lang::evidence_pack::{AuthTokenIssued, DecisionReturned, ProposalSubmitted};
use only_memory::GhostMemory;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tower_http::cors::{CorsLayer, Any};

// ── Helpers ─────────────────────────────────────────────────────────────────

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

// ── Structured logging ───────────────────────────────────────────────────────
// DGV_LOG_FORMAT=json emits one JSON object per line for log aggregation;
// anything else (default) emits human-readable text.

fn log_format_json() -> bool {
    static JSON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *JSON.get_or_init(|| {
        std::env::var("DGV_LOG_FORMAT")
            .map(|v| v.eq_ignore_ascii_case("json"))
            .unwrap_or(false)
    })
}

fn log_event(level: &str, event: &str, fields: serde_json::Value) {
    if log_format_json() {
        let mut obj = serde_json::Map::new();
        obj.insert("ts_unix_ms".into(), json!(now_unix_ms()));
        obj.insert("level".into(), json!(level));
        obj.insert("event".into(), json!(event));
        if let serde_json::Value::Object(extra) = fields {
            obj.extend(extra);
        }
        println!("{}", serde_json::Value::Object(obj));
    } else {
        let rendered = match &fields {
            serde_json::Value::Object(m) if !m.is_empty() => {
                let pairs: Vec<String> = m.iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect();
                format!(" [{}]", pairs.join(" "))
            }
            _ => String::new(),
        };
        println!("[{}] {}{}", level.to_uppercase(), event, rendered);
    }
}

/// Gate startup instant for uptime reporting.
static START_UNIX_MS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();

/// Hashes over a JCS (RFC 8785) canonical serialization, not raw field
/// concatenation — two requests whose `params` differ only in key order
/// (`{"a":1,"b":2}` vs `{"b":2,"a":1}`) must hash identically, and no two
/// distinct field combinations may collide by shifting a byte across an
/// unmarked boundary. Internal-only: this hash is computed and re-verified
/// solely by this gate (see `/verify/:run_id`), never independently
/// reconstructed by an external signer, so its format can change freely
/// without a wire-protocol break.
/// Largest integer magnitude that survives RFC 8785's double-based number
/// formatting exactly (2^53 - 1).
const JCS_MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

/// RFC 8785 serializes every number through an IEEE-754 double, so integers
/// whose magnitude exceeds 2^53-1 would collide with their neighbours
/// (`2^53` and `2^53+1` share one digest). Before canonicalizing, replace any
/// such integer with the tagged object `{"$dgv_int":"<exact decimal>"}`.
/// Safe integers, floats and everything else are untouched, so digests for
/// ordinary payloads are unchanged. Mirrored by `scripts/verify_decision_chain.py`.
fn exact_big_ints(v: &Value) -> Value {
    match v {
        Value::Number(n) => {
            let big = if let Some(u) = n.as_u64() {
                u > JCS_MAX_SAFE_INT
            } else if let Some(i) = n.as_i64() {
                i.unsigned_abs() > JCS_MAX_SAFE_INT
            } else {
                false
            };
            if big { json!({"$dgv_int": n.to_string()}) } else { v.clone() }
        }
        Value::Array(a) => Value::Array(a.iter().map(exact_big_ints).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), exact_big_ints(x))).collect()),
        _ => v.clone(),
    }
}

/// Whether a value holds a number too large to be kept exactly. An integer beyond 64 bits, or a decimal this large,
/// is held as a float, where neighbouring values look the same: an approval for one would cover the other.
fn has_inexact_number(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64() && n.as_f64().is_some_and(|f| f.abs() > JCS_MAX_SAFE_INT as f64),
        Value::Array(a) => a.iter().any(has_inexact_number),
        Value::Object(o) => o.values().any(has_inexact_number),
        _ => false,
    }
}

fn compute_decision_hash(
    request_id: &str,
    gate_state: &str,
    reason_codes: &[String],
    tool: &str,
    action: &str,
    params: &Value,
) -> String {
    let canonical_input = json!({
        "action": action,
        "gate_state": gate_state,
        "params": exact_big_ints(params),
        "reason_codes": reason_codes,
        "request_id": request_id,
        "tool": tool,
    });
    let canonical = serde_jcs::to_string(&canonical_input)
        .unwrap_or_else(|_| canonical_input.to_string());
    sha256_hex(&canonical)
}

/// What the signature over a decision's basis covers. The prefix keeps it from ever being read as a signature over
/// a decision hash (which is bare hex).
fn decision_basis_message(decision_hash: &str, basis: &Value) -> Option<String> {
    let body = json!({"decision_hash": decision_hash, "basis": exact_big_ints(basis)});
    let canonical = serde_jcs::to_string(&body).ok()?;
    Some(format!("dgv-decision-basis-v1:{}", sha256_hex(&canonical)))
}

const GATE_VERSION: &str = "0.4.0";

/// Which gate decided: the version, and the fingerprint of the source it was built from (see build.rs).
fn gate_stamp() -> Value {
    json!({"version": GATE_VERSION, "source_sha256": env!("DGV_SOURCE_SHA256")})
}

/// Attach a decision's inputs to what is stored with it, signed.
fn with_basis(keys: &SigningKeys, decision_hash: &str, mut basis: Value, mut inputs: Value) -> Value {
    basis["gate"] = gate_stamp();
    let signature = decision_basis_message(decision_hash, &basis).map(|m| keys.sign_decision(&m));
    inputs["basis"] = basis;
    inputs["basis_signature"] = json!(signature);
    inputs
}

/// Run a policy script and turn its outcome into a verdict: (gate state, reasons, pass). Depends on its arguments
/// only, so a recorded decision can be run again.
fn judge_script(script: &str, risk_level: &str, session_context: &Value) -> (String, Vec<String>, bool) {
    let signs: Vec<Sign> = generate_signs(4).collect();
    let mut field = GhostMemory::encode_4(&signs, risk_level.parse::<f64>().unwrap_or(1000.0));
    match only_lang::evaluate_script_with_context(&signs, &mut field, Some(session_context), script, 100_000) {
        Ok(res) => {
            if res.authority_revoked {
                let reason = res.authority_revocation_reason
                    .unwrap_or_else(|| "authority_revoked".to_string());
                ("DENY".to_string(), vec![reason], false)
            } else if !res.pass {
                ("DENY".to_string(), vec!["mathematical_drift_detected".to_string()], false)
            } else {
                let refusals = res.gate_refusals(risk_level);
                if refusals.is_empty() {
                    ("ALLOW".to_string(), vec![], true)
                } else {
                    ("DENY".to_string(), refusals, false)
                }
            }
        }
        Err(e) => {
            let err_str = e.to_string().to_lowercase();
            if e.starts_with(only_lang::FILE_ACCESS_REFUSED) {
                return ("DENY".to_string(), vec![e], false);
            }
            let is_governance = ["authority", "revocation", "lineage", "objective", "context", "drift", "bounds", "bind"]
                .iter()
                .any(|word| err_str.contains(word));
            if is_governance {
                ("DENY".to_string(), vec![e.to_string()], false)
            } else {
                ("SILENCE".to_string(), vec![format!("system_error: {}", e)], false)
            }
        }
    }
}

fn compute_params_hash(params: &Value) -> String {
    sha256_hex(&params.to_string())
}

/// Monotonic-narrowing check for delegation: every key in `child` must exist
/// in `parent` with a recursively-narrowed-or-equal value; child arrays must
/// contain only elements present in the parent array; scalars must be equal.
/// The child can omit keys but can never add or change a value.
fn json_subset(child: &Value, parent: &Value) -> bool {
    match (child, parent) {
        (Value::Object(c), Value::Object(p)) => c
            .iter()
            .all(|(k, cv)| p.get(k).map_or(false, |pv| json_subset(cv, pv))),
        (Value::Array(c), Value::Array(p)) => list_subset(c, p),
        _ => child == parent,
    }
}

/// A list may only shrink: each child entry needs a parent entry of its own, so
/// that repeating an entry cannot widen the list.
fn list_subset(child: &[Value], parent: &[Value]) -> bool {
    if child.len() > parent.len() {
        return false;
    }
    if parent.len() > 256 {
        // too long to match entry by entry: only identical entries count
        let mut left: std::collections::HashMap<String, usize> = Default::default();
        for entry in parent {
            *left.entry(entry.to_string()).or_insert(0) += 1;
        }
        return child.iter().all(|entry| match left.get_mut(&entry.to_string()) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        });
    }
    // which parent entries cover each child entry, then a one-to-one assignment
    let fits: Vec<Vec<usize>> = child
        .iter()
        .map(|c| (0..parent.len()).filter(|&j| json_subset(c, &parent[j])).collect())
        .collect();
    fn place(c: usize, fits: &[Vec<usize>], owner: &mut [Option<usize>], seen: &mut [bool]) -> bool {
        for &p in &fits[c] {
            if seen[p] {
                continue;
            }
            seen[p] = true;
            if owner[p].map_or(true, |other| place(other, fits, owner, seen)) {
                owner[p] = Some(c);
                return true;
            }
        }
        false
    }
    let mut owner = vec![None; parent.len()];
    (0..child.len()).all(|c| place(c, &fits, &mut owner, &mut vec![false; parent.len()]))
}

// ── Signing keys ─────────────────────────────────────────────────────────────

struct SigningKeys {
    sk: SigningKey,
    vk: VerifyingKey,
}

impl SigningKeys {
    fn new() -> Self {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let vk = sk.verifying_key();
        Self { sk, vk }
    }

    /// Load from a file, or generate new and save.
    fn load_or_create(path: &str) -> Self {
        if let Ok(hex_str) = std::fs::read_to_string(path) {
            if let Ok(bytes) = hex::decode(hex_str.trim()) {
                if bytes.len() == 32 {
                    let sk = SigningKey::from_bytes(&bytes.try_into().unwrap());
                    let vk = sk.verifying_key();
                    println!("Loaded signing key from {}", path);
                    return Self { sk, vk };
                }
            }
        }
        let keys = Self::new();
        let _ = std::fs::write(path, hex::encode(keys.sk.to_bytes()));
        println!("Generated new signing key, saved to {}", path);
        keys
    }

    fn sign_decision(&self, decision_hash: &str) -> String {
        let sig = self.sk.sign(decision_hash.as_bytes());
        hex::encode(sig.to_bytes())
    }

    fn verify_signature(&self, decision_hash: &str, signature_hex: &str) -> bool {
        let sig_bytes = match hex::decode(signature_hex) {
            Ok(b) => b,
            Err(_) => return false,
        };
        if sig_bytes.len() != 64 {
            return false;
        }
        let sig = match ed25519_dalek::Signature::from_slice(&sig_bytes) {
            Ok(s) => s,
            Err(_) => return false,
        };
        self.vk.verify(decision_hash.as_bytes(), &sig).is_ok()
    }
}

// ── App state ────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct AppState {
    storage: Arc<dyn Storage>,
    keys: Arc<SigningKeys>,
    /// In-memory counters (not persisted; reset on restart)
    counters: Arc<std::sync::Mutex<Counters>>,
    /// Rate limit configuration (requests per window per agent+tool)
    /// Wrapped in RwLock so it can be updated at runtime via PUT /config/rate-limit
    rate_limit: Arc<std::sync::RwLock<RateLimitConfig>>,
    /// Admin API key for privileged endpoints (POST /policies, POST /revocations, etc.)
    /// If None, admin endpoints are open (dev mode only — not for production).
    admin_key: Option<String>,
    /// JWT verification config — when set, /govern and /execute require a valid JWT
    /// in the Authorization: Bearer header. The `sub` claim becomes the verified agent_id.
    jwt_config: Option<JwtConfig>,
    /// Circuit breaker state per tool — tracks failures and auto-disables tools
    /// that exceed the failure threshold.
    tool_health: Arc<std::sync::Mutex<std::collections::HashMap<String, ToolHealth>>>,
    /// When each (agent, tool) ran an action it has not yet reported on.
    tool_runs: Arc<std::sync::Mutex<std::collections::HashMap<(String, String), Vec<i64>>>>,
    /// Optional external semantic verifier webhook — the gate POSTs the
    /// justification + action context and expects {allowed, reason, confidence}.
    /// The gate itself performs no LLM analysis; this is a pluggable hook.
    semantic_verifier_url: Option<String>,
    /// If true (the default), deny when the semantic verifier is unreachable or unreadable.
    semantic_fail_closed: bool,
    /// Partition policy — what a revocation check returning a storage *error*
    /// means. `fail_closed` (default) denies: a gate that cannot verify
    /// continuing authority must not assume it. `fail_open` restores the
    /// previous behaviour for development only.
    partition_fail_closed: bool,
    /// Development only (DGV_ALLOW_OPEN_ADMIN=1): with no admin key, admin routes are open to anyone.
    allow_open_admin: bool,
    /// Development only (DGV_ALLOW_UNAUTHENTICATED=1): with no JWT configured, agents are whoever they say they are.
    allow_unauthenticated: bool,
    /// Development only (DGV_ALLOW_UNPOLICIED=1): judge a tool/action that has no policy with the built-in script,
    /// which approves it. Otherwise it is denied.
    allow_unpolicied: bool,
    /// Peer gate base URLs that receive signed revocation broadcasts
    /// (DGV_PEERS, comma-separated). Only locally-originated revocations are
    /// broadcast — gossiped revocations are never re-gossiped, which bounds
    /// propagation and prevents message storms.
    peers: Vec<String>,
    /// Trusted Ed25519 verifying keys for inbound gossip
    /// (DGV_GOSSIP_KEYS, comma-separated hex). A gossip message that does not
    /// verify against one of these keys is rejected — a forged gossip cannot
    /// revoke anyone.
    gossip_keys: Vec<VerifyingKey>,
    /// Maximum delegation chain depth for /delegate (DGV_MAX_DELEGATION_DEPTH,
    /// default 3). A token at depth N cannot mint a child if N+1 would exceed
    /// this bound.
    max_delegation_depth: i64,
    /// Quorum peer gate base URLs for distributed quorum revocation checks (DGV_QUORUM_PEERS, comma-separated)
    quorum_peers: Vec<String>,
    /// Required quorum size (default: (1 + quorum_peers.len()) / 2 + 1)
    quorum_size: usize,
    /// Quorum network timeout in milliseconds (DGV_QUORUM_TIMEOUT_MS, default 1500ms)
    quorum_timeout_ms: u64,
}

/// Circuit breaker state for a single tool.
#[derive(Clone, Debug)]
struct ToolHealth {
    /// Consecutive failures
    consecutive_failures: u32,
    /// When the circuit was last opened (unix ms)
    opened_at_ms: Option<i64>,
    /// Whether the circuit is currently open (blocking requests)
    circuit_open: bool,
}

impl ToolHealth {
    fn new() -> Self {
        Self {
            consecutive_failures: 0,
            opened_at_ms: None,
            circuit_open: false,
        }
    }

    /// Record a failure. Opens the circuit if threshold is exceeded.
    fn record_failure(&mut self, threshold: u32) {
        self.consecutive_failures += 1;
        if self.consecutive_failures >= threshold {
            self.circuit_open = true;
            self.opened_at_ms = Some(now_unix_ms());
        }
    }

    /// Record a success. Resets the failure counter and closes the circuit.
    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.circuit_open = false;
        self.opened_at_ms = None;
    }

    /// Check if the circuit should half-open (allow a test request through).
    fn should_half_open(&self, cooldown_ms: i64) -> bool {
        if !self.circuit_open {
            return false;
        }
        match self.opened_at_ms {
            Some(t) => now_unix_ms() - t > cooldown_ms,
            None => false,
        }
    }
}

/// JWT verification configuration
#[derive(Clone)]
struct JwtConfig {
    /// HS256 shared secret (for dev/test)
    secret: Option<String>,
    /// RS256 public key PEM (for production — verify with issuer's public key)
    public_key_pem: Option<String>,
    /// JWKS URL for fetching public keys (for key rotation)
    jwks_url: Option<String>,
    /// Expected issuer (iss claim)
    issuer: Option<String>,
    /// Expected audience (aud claim)
    audience: Option<String>,
    /// JWKS response cache — avoids fetching on every request.
    /// TTL via DGV_JWKS_CACHE_TTL_MS (default 300s). On unknown kid, one
    /// forced refetch handles key rotation faster than the TTL.
    jwks_cache: Arc<std::sync::Mutex<Option<JwksCacheEntry>>>,
}

struct JwksCacheEntry {
    keys: Vec<JwksKey>,
    fetched_unix_ms: i64,
}

/// JWT claims extracted from the Authorization header
#[derive(Debug, Deserialize)]
struct JwtClaims {
    sub: String,
    /// The tenant the agent belongs to, if any. Decides which tenant policies apply to it.
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    aud: Option<String>,
    #[serde(default)]
    exp: Option<u64>,
    #[serde(default)]
    iat: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
    /// Custom claim for agent role (e.g., "admin", "operator", "agent")
    #[serde(default)]
    #[allow(dead_code)]
    agent_role: Option<String>,
}

#[derive(Clone)]
struct RateLimitConfig {
    /// Max requests per window per agent+tool
    max_requests: i64,
    /// Window size in milliseconds
    window_ms: i64,
    /// Whether rate limiting is enabled
    enabled: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 100,
            window_ms: 60_000, // 1 minute
            enabled: true,
        }
    }
}

#[derive(Default)]
struct Counters {
    decisions_made: u64,
    tokens_issued: u64,
    tokens_consumed: u64,
    denials: u64,
}

// ── Default governance script ────────────────────────────────────────────────

fn default_governance_script(agent_id: &str, tool: &str, action: &str, _params: &Value, risk: f64, context_hash: &str) -> String {
    format!(
        "harmony(1e-12)\n\
         bind_authority(\"{}\", \"agent\", \"{}\")\n\
         bind_objective(\"{}\", [\"{}\"])\n\
         bind_context(\"{}\", \"{}\")\n\
         evolve(2)\n\
         data({})\n\
         check_authority(\"{}\")\n\
         check_objective_drift(\"{}\")\n\
         check_context_drift()\n\
         budget_limit({})\n\
         residual()",
        agent_id,
        tool,
        action,
        action,
        context_hash, // Use provided context hash or computed one
        sha256_hex(tool),
        risk,
        agent_id,
        action,
        risk,
    )
}

// ── Admin auth middleware ────────────────────────────────────────────────────

async fn admin_auth_middleware(
    State(app): State<AppState>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> impl IntoResponse {
    // Without an admin key the admin routes are closed, unless the development switch opens them.
    let Some(ref admin_key) = app.admin_key else {
        if app.allow_open_admin {
            return next.run(request).await;
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "admin_key_not_configured", "hint": "set DGV_ADMIN_KEY"})),
        )
            .into_response();
    };

    // Check X-Admin-Key header
    let provided = headers
        .get("X-Admin-Key")
        .and_then(|v| v.to_str().ok());

    if provided.is_some_and(|given| constant_time_eq(admin_key.as_bytes(), given.as_bytes())) {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "admin_auth_required",
                "hint": "provide X-Admin-Key header",
            })),
        )
            .into_response()
    }
}

/// Routes on which an agent acts. They need a configured login (JWT) unless the development switch is set. The
/// handlers verify the token themselves where they bind it to an agent; for the two that do not, it is checked here.
async fn agent_login_middleware(
    State(app): State<AppState>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> axum::response::Response {
    let refuse = |error: String| {
        (StatusCode::UNAUTHORIZED, Json(json!({"error": error, "hint": "configure DGV_JWT_* or DGV_OIDC_ISSUER"})))
            .into_response()
    };
    match app.jwt_config {
        None if !app.allow_unauthenticated => return refuse("login_not_configured".to_string()),
        Some(ref config) => {
            let path = request.uri().path();
            if path.starts_with("/resolve/") || path == "/tool-health/report" {
                if let Err(e) = verify_jwt(&headers, config).await {
                    return refuse(format!("identity_verification_failed: {}", e));
                }
            }
        }
        None => {}
    }
    next.run(request).await
}

// ── Run IDs ──────────────────────────────────────────────────────────────────
//
// A run_id is a millisecond timestamp, so two requests landing in the same
// millisecond used to receive the same id and collide on decisions.run_id —
// the second decision was then silently not recorded, although the caller had
// already been given a signed verdict. Now monotonic within the process: the
// value is the current millisecond, or one more than the last id issued if
// that is not already later. The format (a decimal millisecond string) is
// unchanged. Two gate instances sharing one database can still, rarely, draw
// the same millisecond; a per-instance suffix would close that but changes the
// id format, so it is deliberately not done here.

static LAST_RUN_ID_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn unique_run_id() -> String {
    use std::sync::atomic::Ordering::SeqCst;
    let now = now_unix_ms().max(0) as u64;
    let mut prev = LAST_RUN_ID_MS.load(SeqCst);
    loop {
        let next = now.max(prev + 1);
        match LAST_RUN_ID_MS.compare_exchange_weak(prev, next, SeqCst, SeqCst) {
            Ok(_) => return next.to_string(),
            Err(actual) => prev = actual,
        }
    }
}

// ── Early denials ────────────────────────────────────────────────────────────
//
// Refusals decided before policy evaluation (failed identity, rate limit,
// open circuit breaker) used to return without ever touching the decision
// chain: counted in /stats at best, but with no signed, chained record. Now
// they go through `early_deny`, which signs and persists them like any other
// DENY, so the chain covers every refusal the gate issues.
//
// Persisting is bounded, because these paths are reachable by unauthenticated
// or abusive callers and each stored decision takes the chain-tail lock: at
// most DGV_EARLY_DENIAL_LOG_MAX_PER_MIN (default 600) per rolling minute are
// written. Beyond that the denial is still enforced, signed in the response
// and counted, but not chained — and `dgv_early_denials_unpersisted_total`
// makes that gap visible instead of silent.

static EARLY_DENIAL_WINDOW: std::sync::Mutex<(i64, u64)> = std::sync::Mutex::new((0, 0));
static DECISIONS_UNPERSISTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static EARLY_DENIALS_UNPERSISTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn early_denial_persist_allowed(now_ms: i64) -> bool {
    let max: u64 = std::env::var("DGV_EARLY_DENIAL_LOG_MAX_PER_MIN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600);
    let mut w = EARLY_DENIAL_WINDOW.lock().unwrap();
    if now_ms - w.0 >= 60_000 {
        *w = (now_ms, 0);
    }
    if w.1 < max {
        w.1 += 1;
        true
    } else {
        false
    }
}

/// Build, sign, count and (budget permitting) persist a DENY that was decided
/// before policy evaluation. `agent_id_verified` is false only when identity
/// verification itself failed, so `replay_inputs.agent_id` is then just the
/// caller's unverified claim and is recorded as such.
///
/// The decision hash is computed over the exact `reason_codes` returned and
/// stored, so `GET /verify/:run_id` and the offline verifier can re-derive it.
async fn early_deny(
    app: &AppState,
    p: &ProposalSubmitted,
    run_id: String,
    reason_codes: Vec<String>,
    approvals_required: u32,
    status: StatusCode,
    agent_id_verified: bool,
) -> (StatusCode, Json<GovernResponse>) {
    let now = now_unix_ms();
    let decision_hash = compute_decision_hash(
        &p.request_id, "DENY", &reason_codes, &p.tool, &p.action, &p.params,
    );
    let signature = app.keys.sign_decision(&decision_hash);
    {
        let mut c = app.counters.lock().unwrap();
        c.decisions_made += 1;
        c.denials += 1;
    }

    if early_denial_persist_allowed(now) {
        let replay_inputs = json!({
            "tool": p.tool,
            "action": p.action,
            "params": p.params,
            "agent_id": p.agent_id,
            "workflow": p.workflow,
            "risk_level": p.risk_level,
            "early_denial": true,
            "agent_id_verified": agent_id_verified,
        });
        let basis = json!({"stage": "before_policy", "agent_id": p.agent_id, "risk_level": p.risk_level,
                           "agent_id_verified": agent_id_verified});
        let replay_inputs = with_basis(&app.keys, &decision_hash, basis, replay_inputs);
        let rec = DecisionRecord {
            run_id: run_id.clone(),
            request_id: p.request_id.clone(),
            decision_hash: decision_hash.clone(),
            gate_state: "DENY".to_string(),
            reason_codes: serde_json::to_string(&reason_codes).unwrap_or_default(),
            replay_inputs: replay_inputs.to_string(),
            signature: signature.clone(),
            created_unix_ms: now,
            parent_decision_hash: None, // set authoritatively by store_decision itself
        };
        if let Err(e) = app.storage.store_decision(rec).await {
            EARLY_DENIALS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            log_event("warn", "early_denial_persist_failed", json!({"error": e.to_string(), "run_id": run_id}));
        }
    } else {
        EARLY_DENIALS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        note_refusals_not_recorded(app).await;
    }

    let decision = DecisionReturned {
        request_id: p.request_id.clone(),
        gate_state: "DENY".to_string(),
        reason_codes,
        approvals_required,
        approvals_received: 0,
        auth_token: None,
        run_id: run_id.clone(),
        decision_hash,
        counterfactual: None,
        pending_token: None,
        retry_after_ms: None,
    };
    (
        status,
        Json(GovernResponse {
            decision,
            evidence_pack_id: run_id,
            signature,
            verifying_key: hex::encode(app.keys.vk.to_bytes()),
        }),
    )
}

// ── Events ───────────────────────────────────────────────────────────────────

/// Writes something that happened besides a verdict into the same signed chain: an approval, a use of a token, a
/// revocation, or that refusals stopped being recorded. Its state is "EVENT": it is not a verdict.
async fn record_event(app: &AppState, reason: String, tool: &str, action: &str, mut basis: Value) -> Result<(), StorageError> {
    let run_id = unique_run_id();
    let request_id = format!("event:{}", run_id);
    let reason_codes = vec![reason];
    let decision_hash = compute_decision_hash(&request_id, "EVENT", &reason_codes, tool, action, &json!({}));
    let signature = app.keys.sign_decision(&decision_hash);
    basis["stage"] = json!("event");
    let inputs = json!({"tool": tool, "action": action, "params": {}, "agent_id": basis["agent_id"].clone()});
    let inputs = with_basis(&app.keys, &decision_hash, basis, inputs);
    let written = app
        .storage
        .store_decision(DecisionRecord {
            run_id,
            request_id,
            decision_hash,
            gate_state: "EVENT".to_string(),
            reason_codes: serde_json::to_string(&reason_codes).unwrap_or_default(),
            replay_inputs: inputs.to_string(),
            signature,
            created_unix_ms: now_unix_ms(),
            parent_decision_hash: None,
        })
        .await;
    if let Err(ref e) = written {
        DECISIONS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        log_event("error", "event_persist_failed", json!({"error": e.to_string()}));
    }
    written
}

/// Refusals the cap has left out since the log last said how many.
static REFUSALS_LEFT_OUT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Once the minute that left refusals out is over, the log says how many.
async fn report_refusals_left_out(app: &AppState) {
    let window = EARLY_DENIAL_WINDOW.lock().unwrap().0;
    if now_unix_ms() - window < 60_000 {
        return;
    }
    let count = REFUSALS_LEFT_OUT.swap(0, std::sync::atomic::Ordering::SeqCst);
    if count > 0 {
        let reason = format!("refusals_left_out: {}", count);
        if record_event(app, reason, "", "", json!({"window_start_unix_ms": window})).await.is_err() {
            REFUSALS_LEFT_OUT.fetch_add(count, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// The first time in a minute that the cap leaves a refusal out, the log says so.
async fn note_refusals_not_recorded(app: &AppState) {
    static MARKED: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN);
    REFUSALS_LEFT_OUT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let window = EARLY_DENIAL_WINDOW.lock().unwrap().0;
    if MARKED.swap(window, std::sync::atomic::Ordering::SeqCst) != window {
        let _ = record_event(app, "refusals_not_recorded: over the per-minute cap".to_string(), "", "",
                             json!({"window_start_unix_ms": window})).await;
    }
}

/// A refusal any caller can cause at will is recorded within the same per-minute cap as early refusals.
async fn record_refusal_event(app: &AppState, reason: String, tool: &str, action: &str, basis: Value) {
    if !early_denial_persist_allowed(now_unix_ms()) {
        EARLY_DENIALS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        note_refusals_not_recorded(app).await;
    } else if record_event(app, reason, tool, action, basis).await.is_err() {
        EARLY_DENIALS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

// ── Decision-export access control ───────────────────────────────────────────
//
// /decisions/export returns replay_inputs (agent_id, params, workflow) for
// every decision, so it must not be world-readable. Access requires either
// X-Export-Key (DGV_EXPORT_KEY — a read-only credential you can hand to an
// auditor) or X-Admin-Key. With neither key configured the endpoint is
// closed (403) unless DGV_EXPORT_PUBLIC=1 is set explicitly for development.

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[allow(clippy::result_large_err)]
fn check_export_access(app: &AppState, headers: &HeaderMap) -> Result<(), axum::response::Response> {
    let export_key = std::env::var("DGV_EXPORT_KEY").ok().filter(|k| !k.is_empty());
    let public = std::env::var("DGV_EXPORT_PUBLIC").map(|v| v == "1" || v == "true").unwrap_or(false);

    if export_key.is_none() && app.admin_key.is_none() {
        if public {
            return Ok(());
        }
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "export_disabled",
                "hint": "set DGV_EXPORT_KEY (or DGV_ADMIN_KEY) to enable /decisions/export, or DGV_EXPORT_PUBLIC=1 for development",
            })),
        )
            .into_response());
    }

    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(|s| s.as_bytes().to_vec());
    let export_ok = matches!((&export_key, header("X-Export-Key")), (Some(k), Some(h)) if constant_time_eq(k.as_bytes(), &h));
    let admin_ok = matches!((&app.admin_key, header("X-Admin-Key")), (Some(k), Some(h)) if constant_time_eq(k.as_bytes(), &h));
    if export_ok || admin_ok {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "export_auth_required",
                "hint": "provide X-Export-Key (or X-Admin-Key)",
            })),
        )
            .into_response())
    }
}

/// The agent whose login a request carries, if logins are configured and it carries a valid one.
async fn signed_in_agent(app: &AppState, headers: &HeaderMap) -> Option<String> {
    let config = app.jwt_config.as_ref()?;
    verify_jwt(headers, config).await.ok().map(|(agent, _)| agent)
}

/// Who may read what an agent asked for, did or filed: the holder of the export or admin key, or one of the agents
/// the record belongs to. A development gate without logins stays open.
#[allow(clippy::result_large_err)]
async fn check_read_access(app: &AppState, headers: &HeaderMap, owners: &[&str]) -> Result<(), axum::response::Response> {
    if app.jwt_config.is_none() && app.allow_unauthenticated {
        return Ok(());
    }
    let Err(refused) = check_export_access(app, headers) else {
        return Ok(());
    };
    match signed_in_agent(app, headers).await {
        Some(agent) if owners.contains(&agent.as_str()) => Ok(()),
        Some(_) => Err((StatusCode::FORBIDDEN, Json(json!({"error": "not_yours_to_read"}))).into_response()),
        None => Err(refused),
    }
}

// ── JWT verification ─────────────────────────────────────────────────────────

/// JWKS response format (RFC 7517)
#[derive(Debug, Deserialize)]
struct JwksResponse {
    keys: Vec<JwksKey>,
}

#[derive(Debug, Deserialize, Clone)]
struct JwksKey {
    kid: String,
    kty: String, // "RSA"
    n: String,   // base64url-encoded modulus
    e: String,   // base64url-encoded exponent
    #[serde(default)]
    #[allow(dead_code)]
    alg: Option<String>,
}

/// Fetch the JWKS document, using the TTL cache when fresh.
async fn fetch_jwks(
    jwks_url: &str,
    cache: &Arc<std::sync::Mutex<Option<JwksCacheEntry>>>,
    force_refresh: bool,
) -> Result<Vec<JwksKey>, String> {
    let ttl_ms: i64 = std::env::var("DGV_JWKS_CACHE_TTL_MS")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(300_000);

    if !force_refresh {
        let cached = cache.lock().unwrap().as_ref().and_then(|e| {
            if now_unix_ms() - e.fetched_unix_ms < ttl_ms {
                Some(e.keys.clone())
            } else {
                None
            }
        });
        if let Some(keys) = cached {
            return Ok(keys);
        }
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default();
    let resp = client.get(jwks_url).send().await
        .map_err(|e| format!("JWKS fetch failed: {}", e))?;
    let jwks: JwksResponse = resp.json().await
        .map_err(|e| format!("JWKS parse failed: {}", e))?;

    *cache.lock().unwrap() = Some(JwksCacheEntry {
        keys: jwks.keys.clone(),
        fetched_unix_ms: now_unix_ms(),
    });
    Ok(jwks.keys)
}

/// Fetch a JWKS and find the key matching the given kid.
/// Uses the TTL cache; on unknown kid with a fresh cache, forces one refetch
/// to handle key rotation without waiting for TTL expiry.
async fn fetch_jwks_key(
    jwks_url: &str,
    kid: &str,
    cache: &Arc<std::sync::Mutex<Option<JwksCacheEntry>>>,
) -> Result<DecodingKey, String> {
    let mut keys = fetch_jwks(jwks_url, cache, false).await?;

    if !keys.iter().any(|k| k.kid == kid) {
        // Unknown kid — may be a key rotation; force one refetch
        keys = fetch_jwks(jwks_url, cache, true).await?;
    }

    let key = keys.iter()
        .find(|k| k.kid == kid)
        .ok_or_else(|| format!("no key found for kid: {}", kid))?;

    if key.kty != "RSA" {
        return Err(format!("unsupported key type: {}", key.kty));
    }

    DecodingKey::from_rsa_components(&key.n, &key.e)
        .map_err(|e| format!("RSA key construction failed: {}", e))
}

/// Verify a JWT from the Authorization header and extract the agent_id.
/// Supports HS256 (shared secret), RS256 (public key PEM), and JWKS (key rotation).
async fn verify_jwt(
    headers: &HeaderMap,
    config: &JwtConfig,
) -> Result<(String, JwtClaims), String> {
    let auth_header = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Authorization header")?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or("Authorization header must be 'Bearer <token>'")?;

    // Determine algorithm from JWT header
    let header = decode_header(token)
        .map_err(|e| format!("JWT header decode failed: {}", e))?;

    // Enforce the expected algorithm for the configured mode — never trust the
    // token's alg header alone (prevents HS256-with-RSA-public-key confusion).
    let expected_alg = if config.jwks_url.is_some() || config.public_key_pem.is_some() {
        Algorithm::RS256
    } else {
        Algorithm::HS256
    };
    if header.alg != expected_alg {
        return Err(format!(
            "algorithm mismatch: expected {:?}, got {:?}",
            expected_alg, header.alg
        ));
    }

    let mut validation = Validation::new(expected_alg);

    if let Some(ref iss) = config.issuer {
        validation.set_issuer(&[iss]);
    }
    if let Some(ref aud) = config.audience {
        validation.set_audience(&[aud]);
    } else {
        // jsonwebtoken defaults validate_aud to true even with no expected
        // audience configured, which rejects any real-world token that
        // simply *has* an `aud` claim (every OIDC token does) — surfaced by
        // testing against a genuine Google-issued token, not caught by any
        // synthetic test. No configured audience means "don't care", not
        // "must be absent".
        validation.validate_aud = false;
    }
    validation.validate_exp = true;
    // clocks differ a little; the library's own allowance is a minute
    validation.leeway = std::env::var("DGV_JWT_LEEWAY_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    // A claim that is only compared when present can be left out: require whatever is configured.
    let mut required = vec!["exp"];
    if config.issuer.is_some() {
        required.push("iss");
    }
    if config.audience.is_some() {
        required.push("aud");
    }
    validation.set_required_spec_claims(&required);

    let key = if let Some(ref jwks_url) = config.jwks_url {
        // JWKS mode — fetch the key by kid (TTL-cached)
        let kid = header.kid.ok_or("JWT missing kid header")?;
        fetch_jwks_key(jwks_url, &kid, &config.jwks_cache).await?
    } else if let Some(ref secret) = config.secret {
        DecodingKey::from_secret(secret.as_bytes())
    } else if let Some(ref pem) = config.public_key_pem {
        DecodingKey::from_rsa_pem(pem.as_bytes())
            .map_err(|e| format!("invalid RSA public key: {}", e))?
    } else {
        return Err("no JWT verification key configured".to_string());
    };

    let claims = decode::<JwtClaims>(token, &key, &validation)
        .map_err(|e| format!("JWT verification failed: {}", e))?;

    let agent_id = claims.claims.sub.clone();
    Ok((agent_id, claims.claims))
}

/// Extract verified agent_id from JWT if JWT auth is configured.
/// Returns Some(agent_id) if JWT is configured and valid, None if JWT not configured,
/// Err(msg) if JWT is configured but invalid.
async fn extract_agent_id(
    headers: &HeaderMap,
    jwt_config: &Option<JwtConfig>,
    request_agent_id: &str,
) -> Result<String, String> {
    match jwt_config {
        Some(config) => {
            let (agent_id, _claims) = verify_jwt(headers, config).await?;
            Ok(agent_id)
        }
        None => Ok(request_agent_id.to_string()),
    }
}

// ── Policy signing ────────────────────────────────────────────────────────────

/// What a policy signature covers: everything the policy decides by, and where
/// it applies. The prefix keeps it from being read as any other signature.
fn policy_message(
    tenant: Option<&str>,
    policy_tool: &str,
    policy_action: &str,
    script: &str,
    approvals_needed: i64,
    justification_needed: i64,
    approvers: &[String],
    amount_param: Option<&str>,
) -> String {
    let mut body = json!({
        "tenant_id": tenant,
        "tool": policy_tool,
        "action": policy_action,
        "script": script,
        "min_approvals": approvals_needed,
        "min_justification_length": justification_needed,
    });
    if !approvers.is_empty() {
        body["approvers"] = json!(approvers);
    }
    if let Some(field) = amount_param {
        body["amount_param"] = json!(field);
    }
    let canonical = serde_jcs::to_string(&body).unwrap_or_else(|_| body.to_string());
    format!("dgv-policy-v2:{}", sha256_hex(&canonical))
}

// ── POST /govern ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct GovernRequest {
    #[serde(flatten)]
    proposal: ProposalSubmitted,
    /// Optional tenant ID for multi-tenant isolation
    tenant_id: Option<String>,
    /// Optional full context hash — if provided, used in bind_context instead of tool+params hash.
    /// This is a SHA-256 hash of the agent's full context (memory state, session data, etc.)
    context_hash: Option<String>,
}

#[derive(Serialize)]
struct GovernResponse {
    decision: DecisionReturned,
    evidence_pack_id: String,
    signature: String,
    verifying_key: String,
}

async fn handle_govern(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GovernRequest>,
) -> impl IntoResponse {
    let mut p = req.proposal;

    // 0. JWT verification — if configured, verify the JWT and use the verified agent_id
    let mut tenant_id = req.tenant_id.clone();
    if let Some(ref config) = app.jwt_config {
        match verify_jwt(&headers, config).await {
            Ok((verified_id, claims)) => {
                // Override the claimed agent_id with the verified one from JWT
                p.agent_id = verified_id;
                // The tenant comes from the signed login. A request may repeat
                // it, but cannot choose another one or add one.
                if tenant_id.is_some() && tenant_id != claims.tenant_id {
                    return early_deny(
                        &app,
                        &p,
                        unique_run_id(),
                        vec!["tenant_mismatch".to_string()],
                        0,
                        StatusCode::OK,
                        true,
                    )
                    .await;
                }
                tenant_id = claims.tenant_id;
            }
            Err(e) => {
                // The agent_id here is only the caller's unverified claim (the
                // JWT failed) — early_deny records it flagged as such.
                return early_deny(
                    &app,
                    &p,
                    unique_run_id(),
                    vec![format!("identity_verification_failed: {}", e)],
                    0,
                    StatusCode::UNAUTHORIZED,
                    false,
                )
                .await;
            }
        }
    }

    // The details of an action are named fields. A list, text or number there cannot be matched against a token,
    // narrowed by a delegation or checked against an amount field.
    if !p.params.is_object() {
        p.params = json!({});
        return early_deny(
            &app,
            &p,
            unique_run_id(),
            vec!["params_must_be_an_object".to_string()],
            0,
            StatusCode::BAD_REQUEST,
            app.jwt_config.is_some(),
        )
        .await;
    }

    if has_inexact_number(&p.params) {
        // recorded without the values: they are not what was sent
        p.params = json!({});
        return early_deny(
            &app,
            &p,
            unique_run_id(),
            vec!["number_not_exact: send very large numbers as text".to_string()],
            0,
            StatusCode::OK,
            app.jwt_config.is_some(),
        )
        .await;
    }

    let request_id = p.request_id.clone();
    let run_id = unique_run_id();
    let now = now_unix_ms();

    // A safety check that could not be made. It refuses once revocation has been looked at, so that an unreadable
    // revocation list is still reported as exactly that.
    let mut unverifiable: Option<&str> = None;

    // 0. Rate limiting (per agent+tool)
    let rl_enabled = { app.rate_limit.read().unwrap().enabled };
    let rl_max = { app.rate_limit.read().unwrap().max_requests };
    let rl_window = { app.rate_limit.read().unwrap().window_ms };
    if rl_enabled {
        let rl_key = format!("govern:{}:{}", p.agent_id, p.tool);
        match app.storage.check_and_increment_rate(&rl_key, rl_max, rl_window).await {
            Ok(false) => {
                return early_deny(
                    &app,
                    &p,
                    run_id,
                    vec!["rate_limit_exceeded".to_string()],
                    1,
                    StatusCode::TOO_MANY_REQUESTS,
                    true,
                )
                .await;
            }
            Err(e) => {
                log_event("warn", "rate_limit_check_failed", json!({"error": e.to_string()}));
                // a limit that cannot be counted is not a limit that was kept
                if app.partition_fail_closed {
                    unverifiable = Some("rate_limit_unavailable");
                }
            }
            Ok(true) => {} // allowed
        }
    }

    // 0b. Circuit breaker — deny if the tool's circuit is open. The mutex
    // guard is confined to this block so no std::sync guard is held across the
    // await in early_deny (keeps the handler future Send).
    let cb_threshold: u32 = std::env::var("DGV_CIRCUIT_BREAKER_THRESHOLD")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    let cb_open = {
        let cb_cooldown_ms: i64 = std::env::var("DGV_CIRCUIT_BREAKER_COOLDOWN_MS")
            .ok().and_then(|v| v.parse().ok()).unwrap_or(30_000);
        let cb_enabled = std::env::var("DGV_CIRCUIT_BREAKER_DISABLED")
            .map(|v| v != "1" && v != "true").unwrap_or(true);

        let mut open = false;
        if cb_enabled {
            let mut health_map = app.tool_health.lock().unwrap();
            let health = health_map.entry(p.tool.clone()).or_insert_with(ToolHealth::new);
            if health.circuit_open {
                if health.should_half_open(cb_cooldown_ms) {
                    // Half-open: allow one probe request through
                    health.circuit_open = false;
                    log_event("warn", "circuit_breaker_half_open", json!({"tool": p.tool}));
                } else {
                    open = true;
                }
            }
        }
        open
    };
    if cb_open {
        return early_deny(
            &app,
            &p,
            run_id,
            vec![format!(
                "circuit_breaker_open: tool {} disabled after {} consecutive failures",
                p.tool, cb_threshold
            )],
            0,
            StatusCode::OK,
            true,
        )
        .await;
    }

    // 1. Check revocation (from persistent storage + quorum when configured)
    // Partition policy: a storage error is not "not revoked". fail_closed
    // denies — continuing authority cannot be verified, so it cannot be
    // assumed. fail_open keeps the old behaviour for development.
    let revocation = match check_revocation_with_quorum(&app, &p.agent_id).await {
        QuorumOutcome::Revoked(rev) => Some(rev),
        QuorumOutcome::ConfirmedClean => None,
        QuorumOutcome::PartitionFailure(e) => {
            // AARM R4 DEFER: when real multi-peer quorum is configured and
            // simply hasn't confirmed within the timeout yet, that's
            // genuinely "pending more information" — not a confirmed
            // revocation. Only takes this path when quorum_size > 1 (a
            // trivial single-vote quorum has no "waiting for more votes"
            // case) and it's specifically an insufficient-votes failure,
            // not a local storage outage (which stays fail-closed DENY).
            if e.starts_with("insufficient quorum") && !app.quorum_peers.is_empty() && app.quorum_size > 1 {
                return build_defer_response(&app, &p, tenant_id.as_deref(), req.context_hash.as_deref(), &request_id, &run_id, now, &e).await;
            }
            if app.partition_fail_closed {
                Some(RevocationRecord {
                    actor_id: p.agent_id.clone(),
                    reason: format!("revocation_check_unavailable: {}", e),
                    revoked_unix_ms: now_unix_ms(),
                    revoked_by: "partition_policy".to_string(),
                })
            } else {
                log_event(
                    "warn",
                    "revocation_check_failed_fail_open",
                    json!({"agent_id": p.agent_id, "error": e}),
                );
                None
            }
        }
    };
    // Only for an agent known not to be revoked: when revocations cannot be read, that is the answer to give.
    if revocation.is_none() {
        // another gate on the same database may have closed the tool
        match refresh_circuit(&app, &p.tool).await {
            Err(e) => {
                log_event("warn", "circuit_state_unreadable", json!({"error": e.to_string()}));
                if app.partition_fail_closed {
                    unverifiable = Some("circuit_state_unavailable");
                }
            }
            Ok(()) if tool_is_closed(&app, &p.tool) => {
                let reason = format!("circuit_breaker_open: tool {} disabled after repeated failures", p.tool);
                return early_deny(&app, &p, run_id, vec![reason], 0, StatusCode::OK, true).await;
            }
            Ok(()) => {}
        }
        if let Some(reason) = unverifiable {
            return early_deny(&app, &p, run_id, vec![reason.to_string()], 0, StatusCode::SERVICE_UNAVAILABLE, true)
                .await;
        }
    }
    return evaluate_and_finalize(
        &app,
        &p,
        tenant_id.as_deref(),
        req.context_hash.as_deref(),
        request_id,
        run_id,
        now,
        revocation,
    )
    .await;
}

/// Steps 2-7 of /govern: policy load, script evaluation, token issuance,
/// and persistence. Takes an already-determined revocation outcome rather
/// than re-checking it, so both the normal handle_govern path and the
/// DEFER-resolution path (POST /resolve/:token_id, once quorum confirms or
/// the pending window expires) share exactly the same finalization logic —
/// no separate, drifting copy of the policy/script evaluation.
async fn evaluate_and_finalize(
    app: &AppState,
    p: &ProposalSubmitted,
    tenant_id: Option<&str>,
    context_hash: Option<&str>,
    request_id: String,
    run_id: String,
    now: i64,
    revocation: Option<RevocationRecord>,
) -> (StatusCode, Json<GovernResponse>) {
    // Everything the verdict depends on, besides what the decision hash already covers. Signed and stored with it.
    let mut basis = json!({
        "stage": "policy",
        "justification_bytes": p.justification.len(),
        "agent_id": p.agent_id,
        "workflow": p.workflow,
        "risk_level": p.risk_level,
        "justification_sha256": sha256_hex(&p.justification),
        "tenant_id": tenant_id,
        "context_hash": context_hash,
        "policy": Value::Null,
        "unpolicied_allowed": false,
        "semantic_verifier": "not_configured",
        "session_context": Value::Null,
    });
    // Every path out of this block, refusals included, is signed and recorded below.
    let (gate_state, reason_codes, pass, policy_min_approvals) = 'decide: {
        let deny = |reason: String, approvals: i64| ("DENY".to_string(), vec![reason], false, approvals);
        if let Some(rev) = revocation {
            basis["revocation"] = json!(rev.reason);
            break 'decide deny(format!("authority_revoked: {}", rev.reason), 0);
        }
        // 2. Load policy from storage (tenant-specific, else global). A failed lookup is not "no policy".
        let tenant_policy = match tenant_id {
            Some(tenant) => app.storage.get_tenant_active_policy(tenant, &p.tool, &p.action).await,
            None => Ok(None),
        };
        // a signature says whether a policy is global or a tenant's
        let applies_to = if matches!(tenant_policy, Ok(Some(_))) { tenant_id } else { None };
        let found = match tenant_policy {
            Ok(None) => app.storage.get_active_policy(&p.tool, &p.action).await,
            other => other,
        };
        let policy = match found {
            Ok(policy) => policy,
            Err(e) => {
                basis["policy_lookup_failed"] = json!(true);
                log_event("error", "policy_lookup_failed", json!({"tool": p.tool, "action": p.action, "error": e.to_string()}));
                // Carry on without a policy only if BOTH development switches ask for it.
                if app.partition_fail_closed || !app.allow_unpolicied {
                    break 'decide deny("policy_lookup_failed".to_string(), 0);
                }
                None
            }
        };
        if let Some(ref pol) = policy {
            basis["policy"] = json!({
                "policy_id": pol.policy_id,
                "policy_version": pol.policy_version,
                "script_sha256": sha256_hex(&pol.script),
                "script": pol.script,
                "min_approvals": pol.min_approvals,
                "min_justification_length": pol.min_justification_length,
                "signed": pol.signature.is_some(),
                "approvers": pol.approvers,
                "amount_param": pol.amount_param,
            });
        } else if app.allow_unpolicied {
            basis["unpolicied_allowed"] = json!(true);
        } else {
            break 'decide deny("no_policy_for_tool_action".to_string(), 0);
        }

        // Verify the policy signature: an unsigned or altered policy approves
        // nothing. Policies saved by an older gate must be saved again.
        if let Some(ref pol) = policy {
            let message = policy_message(
                applies_to,
                &p.tool,
                &p.action,
                &pol.script,
                pol.min_approvals,
                pol.min_justification_length,
                &pol.approvers,
                pol.amount_param.as_deref(),
            );
            let signed = pol.signature.as_deref().is_some_and(|sig| app.keys.verify_signature(&message, sig));
            if !signed {
                basis["policy"]["signature_valid"] = json!(false);
                log_event("warn", "policy_signature_invalid", json!({"tool": pol.tool, "action": pol.action}));
                break 'decide deny("policy_signature_invalid".to_string(), 0);
            }
        }
        let policy_min_approvals = policy.as_ref().map(|p| p.min_approvals).unwrap_or(0);

        // Check minimum justification length (if policy requires it)
        if let Some(ref pol) = policy {
            if pol.min_justification_length > 0
                && p.justification.len() < pol.min_justification_length as usize
            {
                break 'decide deny(
                    format!(
                        "justification_too_short: required {} chars, got {}",
                        pol.min_justification_length,
                        p.justification.len()
                    ),
                    policy_min_approvals,
                );
            }
        }

        if let Some(ref pol) = policy {
            if pol.min_approvals > 0 && distinct(&pol.approvers) < pol.min_approvals {
                break 'decide deny("approvers_not_listed".to_string(), policy_min_approvals);
            }
            if let Some(ref field) = pol.amount_param {
                if let Some(reason) = amount_refusal(&p.params, field, &p.risk_level) {
                    break 'decide deny(reason, policy_min_approvals);
                }
            }
        }

        // Semantic justification verification — pluggable external verifier.
        // The gate performs no LLM analysis itself; if DGV_SEMANTIC_VERIFIER_URL
        // is configured, the justification + action context is POSTed to it and
        // the verdict is enforced. Closed by default: an unreachable or unreadable
        // verifier refuses; DGV_SEMANTIC_FAIL_CLOSED=0 lets the request through.
        let mut semantic_denial: Option<Vec<String>> = None;
        if let Some(ref url) = app.semantic_verifier_url {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_default();
            let body = json!({
                "agent_id": p.agent_id,
                "tool": p.tool,
                "action": p.action,
                "justification": p.justification,
                "params": p.params,
            });
            let mut heard = "allowed";
            match client.post(url).json(&body).send().await {
                Ok(resp) => {
                    match resp.json::<serde_json::Value>().await {
                        Ok(v) => {
                            let allowed = v.get("allowed").and_then(|a| a.as_bool()).unwrap_or(false);
                            if !allowed {
                                heard = "denied";
                                let reason = v.get("reason").and_then(|r| r.as_str())
                                    .unwrap_or("no reason provided");
                                semantic_denial = Some(vec![format!(
                                    "semantic_verification_failed: {}", reason
                                )]);
                            }
                        }
                        Err(e) => {
                            heard = "unparseable";
                            if app.semantic_fail_closed {
                                semantic_denial = Some(vec![format!(
                                    "semantic_verifier_unparseable: {}", e
                                )]);
                            } else {
                                log_event("warn", "semantic_verifier_unparseable", json!({"error": e.to_string(), "mode": "fail_open"}));
                            }
                        }
                    }
                }
                Err(e) => {
                    heard = "unreachable";
                    if app.semantic_fail_closed {
                        semantic_denial = Some(vec![format!(
                            "semantic_verifier_unreachable: {}", e
                        )]);
                    } else {
                        log_event("warn", "semantic_verifier_unreachable", json!({"error": e.to_string(), "mode": "fail_open"}));
                    }
                }
            }
            basis["semantic_verifier"] = json!(heard);
        }
        if let Some(reasons) = semantic_denial {
            basis["semantic_denial"] = json!(reasons);
            break 'decide ("DENY".to_string(), reasons, false, policy_min_approvals);
        }

        // Use context_hash if provided (full context hashing), otherwise hash tool+params
        let context_binding = context_hash
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                sha256_hex(&format!("{}{}", p.tool, p.params))
            });

        basis["context_hash"] = json!(context_binding);
        let script = policy
            .as_ref()
            .map(|p| p.script.clone())
            .unwrap_or_else(|| default_governance_script(&p.agent_id, &p.tool, &p.action, &p.params, p.risk_level.parse::<f64>().unwrap_or(1000.0), &context_binding));

        // 2b. R2: pull accumulated session context for this agent (most recent
        // actions in the same session, newest first) so the script has access
        // to it via bind()/bind_all() — not just a decorative log.
        let session_history = app.storage.get_session_context(&p.agent_id, 10).await.unwrap_or_default();
        let session_ctx_json = json!({
            "session_action_count": session_history.len(),
            "session_actions": session_history.iter().map(|s| json!({
                "tool": s.tool,
                "action": s.action,
                "gate_state": s.gate_state,
                "created_unix_ms": s.created_unix_ms,
            })).collect::<Vec<_>>(),
        });

        basis["session_context"] = session_ctx_json.clone();

        // 3. Evaluate the script
        let (state, reasons, pass) = judge_script(&script, &p.risk_level, &session_ctx_json);
        (state, reasons, pass, policy_min_approvals)
    };

    // 4. Compute and sign decision hash
    let decision_hash = compute_decision_hash(
        &request_id,
        &gate_state,
        &reason_codes,
        &p.tool,
        &p.action,
        &p.params,
    );
    let signature = app.keys.sign_decision(&decision_hash);
    let verifying_key = hex::encode(app.keys.vk.to_bytes());

    // 5. Persist the decision before anything is issued for it
    let replay_inputs = with_basis(&app.keys, &decision_hash, basis, json!({
        "tool": p.tool,
        "action": p.action,
        "params": p.params,
        "agent_id": p.agent_id,
        "workflow": p.workflow,
        "risk_level": p.risk_level,
    }));
    let dec_rec = DecisionRecord {
        run_id: run_id.clone(),
        request_id: request_id.clone(),
        decision_hash: decision_hash.clone(),
        gate_state: gate_state.clone(),
        reason_codes: serde_json::to_string(&reason_codes).unwrap_or_default(),
        replay_inputs: replay_inputs.to_string(),
        signature: signature.clone(),
        created_unix_ms: now,
        parent_decision_hash: None, // set authoritatively by store_decision itself
    };
    if let Err(e) = app.storage.store_decision(dec_rec).await {
        // Make a verdict that is not in the chain visible, and approve nothing
        // that cannot be recorded (DGV_PARTITION_POLICY=fail_open, for
        // development only, still lets it through).
        DECISIONS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        log_event("error", "decision_persist_failed", json!({"error": e.to_string(), "run_id": run_id}));
        if pass && app.partition_fail_closed {
            return refuse_unsaved(app, p, &request_id, &run_id, "decision_not_recorded");
        }
    }

    // 6. Issue auth token if ALLOW
    let auth_token = if pass {
        let token_id = format!("tok_{}", &sha256_hex(&format!("{}{}", request_id, run_id))[..16]);
        let token_rec = TokenRecord {
            token_id: token_id.clone(),
            request_id: request_id.clone(),
            tool: p.tool.clone(),
            action: p.action.clone(),
            params_hash: compute_params_hash(&p.params),
            expires_unix_ms: now + 300_000, // 5 minutes
            consumed: false,
            consumed_unix_ms: None,
            decision_hash: decision_hash.clone(),
            signature: signature.clone(),
            created_unix_ms: now,
            min_approvals: policy_min_approvals,
            granted_to: p.agent_id.clone(),
            parent_token_id: None,
            delegation_depth: 0,
        };
        if let Err(e) = app.storage.store_token(token_rec).await {
            log_event("error", "token_persist_failed", json!({"error": e.to_string(), "run_id": run_id}));
            if app.partition_fail_closed {
                return refuse_unsaved(app, p, &request_id, &run_id, "token_not_stored");
            }
        }
        {
            let mut c = app.counters.lock().unwrap();
            c.tokens_issued += 1;
        }
        Some(AuthTokenIssued {
            token_id,
            request_id: request_id.clone(),
            policy_version: "v1".to_string(),
            tool: p.tool.clone(),
            action: p.action.clone(),
            vendor: "dgv-gate".to_string(),
            amount_cap: p.risk_level.parse::<f64>().unwrap_or(1000.0) as u64,
            expires_unix_ms: (now + 300_000) as u64,
            approver_ids: vec![p.agent_id.clone()],
            signature: signature.clone(),
        })
    } else {
        None
    };

    // 7. Build decision
    let decision = DecisionReturned {
        request_id: request_id.clone(),
        gate_state: gate_state.clone(),
        reason_codes: reason_codes.clone(),
        approvals_required: policy_min_approvals as u32,
        approvals_received: 0,
        auth_token,
        run_id: run_id.clone(),
        decision_hash: decision_hash.clone(),
        counterfactual: None,
        pending_token: None,
        retry_after_ms: None,
    };

    // R2: record this action so it's part of this agent's accumulated
    // session context for the next /govern call.
    let _ = app.storage.record_session_action(SessionActionRecord {
        agent_id: p.agent_id.clone(),
        request_id: request_id.clone(),
        tool: p.tool.clone(),
        action: p.action.clone(),
        risk_level: Some(p.risk_level.clone()),
        gate_state: gate_state.clone(),
        created_unix_ms: now,
    }).await;

    {
        let mut c = app.counters.lock().unwrap();
        c.decisions_made += 1;
        if !pass {
            c.denials += 1;
        }
    }

    let response = GovernResponse {
        decision,
        evidence_pack_id: run_id,
        signature,
        verifying_key,
    };

    (StatusCode::OK, Json(response))
}

/// An approval that cannot be saved is no approval: answer with a signed refusal.
fn refuse_unsaved(
    app: &AppState,
    p: &ProposalSubmitted,
    request_id: &str,
    run_id: &str,
    reason: &str,
) -> (StatusCode, Json<GovernResponse>) {
    let reason_codes = vec![reason.to_string()];
    let decision_hash = compute_decision_hash(request_id, "DENY", &reason_codes, &p.tool, &p.action, &p.params);
    let signature = app.keys.sign_decision(&decision_hash);
    {
        let mut c = app.counters.lock().unwrap();
        c.decisions_made += 1;
        c.denials += 1;
    }
    let decision = DecisionReturned {
        request_id: request_id.to_string(),
        gate_state: "DENY".to_string(),
        reason_codes,
        approvals_required: 0,
        approvals_received: 0,
        auth_token: None,
        run_id: run_id.to_string(),
        decision_hash,
        counterfactual: None,
        pending_token: None,
        retry_after_ms: None,
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(GovernResponse {
            decision,
            evidence_pack_id: run_id.to_string(),
            signature,
            verifying_key: hex::encode(app.keys.vk.to_bytes()),
        }),
    )
}

/// AARM R4 DEFER: persists the proposal so it can be re-evaluated later
/// (POST /resolve/:pending_token) once real multi-peer quorum confirms —
/// or the pending window expires, at which point it fails closed to DENY.
async fn build_defer_response(
    app: &AppState,
    p: &ProposalSubmitted,
    tenant_id: Option<&str>,
    context_hash: Option<&str>,
    request_id: &str,
    run_id: &str,
    now: i64,
    reason: &str,
) -> (StatusCode, Json<GovernResponse>) {
    let defer_window_ms: i64 = std::env::var("DGV_DEFER_WINDOW_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120_000);
    let retry_after_ms = app.quorum_timeout_ms.max(2_000) as i64;

    let pending_token = format!(
        "defer_{}",
        &sha256_hex(&format!("{}{}{}", request_id, run_id, now))[..16]
    );

    let pending_rec = PendingDecisionRecord {
        pending_token: pending_token.clone(),
        request_id: request_id.to_string(),
        agent_id: p.agent_id.clone(),
        workflow: p.workflow.clone(),
        tool: p.tool.clone(),
        action: p.action.clone(),
        params_json: p.params.to_string(),
        justification: p.justification.clone(),
        risk_level: p.risk_level.clone(),
        identity_json: p.identity.to_string(),
        tenant_id: tenant_id.map(|s| s.to_string()),
        context_hash: context_hash.map(|s| s.to_string()),
        reason: reason.to_string(),
        created_unix_ms: now,
        expires_unix_ms: now + defer_window_ms,
        resolved: false,
    };
    let _ = app.storage.store_pending_decision(pending_rec).await;

    let reason_codes = vec![format!("quorum_pending: {}", reason)];
    let decision_hash = compute_decision_hash(request_id, "DEFER", &reason_codes, &p.tool, &p.action, &p.params);
    let signature = app.keys.sign_decision(&decision_hash);
    let basis = json!({"stage": "deferred", "agent_id": p.agent_id, "risk_level": p.risk_level, "waiting_for": reason});
    let inputs = with_basis(&app.keys, &decision_hash, basis, json!({
        "tool": p.tool, "action": p.action, "params": p.params, "agent_id": p.agent_id,
        "workflow": p.workflow, "risk_level": p.risk_level,
    }));
    if let Err(e) = app.storage.store_decision(DecisionRecord {
        run_id: run_id.to_string(),
        request_id: request_id.to_string(),
        decision_hash: decision_hash.clone(),
        gate_state: "DEFER".to_string(),
        reason_codes: serde_json::to_string(&reason_codes).unwrap_or_default(),
        replay_inputs: inputs.to_string(),
        signature: signature.clone(),
        created_unix_ms: now,
        parent_decision_hash: None,
    }).await {
        DECISIONS_UNPERSISTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        log_event("error", "decision_persist_failed", json!({"error": e.to_string(), "run_id": run_id}));
    }

    let decision = DecisionReturned {
        request_id: request_id.to_string(),
        gate_state: "DEFER".to_string(),
        reason_codes,
        approvals_required: 0,
        approvals_received: 0,
        auth_token: None,
        run_id: run_id.to_string(),
        decision_hash,
        counterfactual: None,
        pending_token: Some(pending_token),
        retry_after_ms: Some(retry_after_ms),
    };

    {
        let mut c = app.counters.lock().unwrap();
        c.decisions_made += 1;
    }

    (
        StatusCode::OK,
        Json(GovernResponse {
            decision,
            evidence_pack_id: run_id.to_string(),
            signature,
            verifying_key: hex::encode(app.keys.vk.to_bytes()),
        }),
    )
}

/// Claim a deferred request before deciding it: one caller only, and only if the claim is recorded.
async fn claim_pending(app: &AppState, pending_token: &str) -> Result<(), axum::response::Response> {
    match app.storage.mark_pending_resolved(pending_token).await {
        Ok(()) => Ok(()),
        Err(StorageError::Conflict) => {
            Err((StatusCode::CONFLICT, Json(json!({"error": "already_resolved"}))).into_response())
        }
        Err(e) => {
            log_event("error", "resolve_not_recorded", json!({"error": e.to_string()}));
            Err((StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "resolve_not_recorded"}))).into_response())
        }
    }
}

/// POST /resolve/:pending_token — re-checks quorum for a DEFER'd proposal.
/// Still pending → returns DEFER again. Quorum now clean/revoked → runs the
/// exact same evaluate_and_finalize path a normal /govern call would have
/// used. Expired without resolving → fails closed to DENY, same as the
/// existing partition_fail_closed default elsewhere in this gate.
async fn handle_resolve(
    State(app): State<AppState>,
    Path(pending_token): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let pending = match app.storage.get_pending_decision(&pending_token).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "unknown_pending_token"})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };

    // Deciding a request is for the agent that made it: anyone else would take the decision, and its token.
    if let Some(ref config) = app.jwt_config {
        match verify_jwt(&headers, config).await {
            Ok((agent, _)) if agent == pending.agent_id => {}
            Ok(_) => {
                return (StatusCode::FORBIDDEN, Json(json!({"error": "requester_mismatch"}))).into_response();
            }
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("identity_verification_failed: {}", e)})),
                )
                    .into_response();
            }
        }
    }

    if pending.resolved {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "already_resolved"})),
        )
            .into_response();
    }

    let now = now_unix_ms();
    let params: Value = serde_json::from_str(&pending.params_json).unwrap_or(Value::Null);
    let identity: Value = serde_json::from_str(&pending.identity_json).unwrap_or(Value::Null);
    let p = ProposalSubmitted {
        request_id: pending.request_id.clone(),
        agent_id: pending.agent_id.clone(),
        workflow: pending.workflow.clone(),
        tool: pending.tool.clone(),
        action: pending.action.clone(),
        params,
        justification: pending.justification.clone(),
        llm_trace: None,
        risk_level: pending.risk_level.clone(),
        identity,
        proposer_identity: None,
        target_system: None,
        intended_action: None,
        intended_consequence: None,
        requested_authority: None,
        scope: None,
        evidence_references: None,
        risk_class: None,
        current_policy_version: None,
        expected_state_transition: None,
        boundary_conditions: None,
        proposed_replay_context: None,
    };

    if now > pending.expires_unix_ms {
        if let Err(refused) = claim_pending(&app, &pending_token).await {
            return refused;
        }
        let expired_reason = format!("defer_window_expired: {}", pending.reason);
        let revocation = Some(RevocationRecord {
            actor_id: pending.agent_id.clone(),
            reason: expired_reason,
            revoked_unix_ms: now,
            revoked_by: "defer_policy".to_string(),
        });
        let (status, body) = evaluate_and_finalize(
            &app,
            &p,
            pending.tenant_id.as_deref(),
            pending.context_hash.as_deref(),
            pending.request_id.clone(),
            unique_run_id(),
            now,
            revocation,
        )
        .await;
        return (status, body).into_response();
    }

    let revocation = match check_revocation_with_quorum(&app, &pending.agent_id).await {
        QuorumOutcome::Revoked(rev) => Some(rev),
        QuorumOutcome::ConfirmedClean => None,
        QuorumOutcome::PartitionFailure(e) => {
            // Still can't confirm — remains DEFER, same pending_token, until
            // it either resolves or expires above.
            let retry_after_ms = app.quorum_timeout_ms.max(2_000) as i64;
            let reason_codes = vec![format!("quorum_pending: {}", e)];
            let decision_hash = compute_decision_hash(&pending.request_id, "DEFER", &reason_codes, &pending.tool, &pending.action, &p.params);
            let signature = app.keys.sign_decision(&decision_hash);
            let run_id = unique_run_id();
            let decision = DecisionReturned {
                request_id: pending.request_id.clone(),
                gate_state: "DEFER".to_string(),
                reason_codes,
                approvals_required: 0,
                approvals_received: 0,
                auth_token: None,
                run_id: run_id.clone(),
                decision_hash,
                counterfactual: None,
                pending_token: Some(pending_token.clone()),
                retry_after_ms: Some(retry_after_ms),
            };
            return (
                StatusCode::OK,
                Json(GovernResponse {
                    decision,
                    evidence_pack_id: run_id,
                    signature,
                    verifying_key: hex::encode(app.keys.vk.to_bytes()),
                }),
            )
                .into_response();
        }
    };

    if let Err(refused) = claim_pending(&app, &pending_token).await {
        return refused;
    }
    let (status, body) = evaluate_and_finalize(
        &app,
        &p,
        pending.tenant_id.as_deref(),
        pending.context_hash.as_deref(),
        pending.request_id.clone(),
        unique_run_id(),
        now,
        revocation,
    )
    .await;
    (status, body).into_response()
}

// ── POST /execute ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ExecuteRequest {
    token_id: String,
    executor_id: String,
    tool: String,
    action: String,
    params: Value,
}

#[derive(Serialize)]
struct ExecuteResponse {
    allowed: bool,
    deny_reason: Option<String>,
    receipt: Value,
    run_id: String,
}

/// POST /execute. Every outcome goes into the log; a use is recorded before the caller is told it may act.
async fn handle_execute(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ExecuteRequest>,
) -> (StatusCode, Json<ExecuteResponse>) {
    let (token_id, executor) = (req.token_id.clone(), req.executor_id.clone());
    let (tool, action) = (req.tool.clone(), req.action.clone());
    let (status, Json(mut answer)) = decide_execute(State(app.clone()), headers, Json(req)).await;
    let basis = json!({"agent_id": executor, "token_id": token_id, "run_id": answer.run_id});
    if answer.allowed {
        if record_event(&app, "token_used".to_string(), &tool, &action, basis).await.is_err()
            && app.partition_fail_closed {
            answer.allowed = false;
            answer.deny_reason = Some("use_not_recorded".to_string());
            answer.receipt = json!({"run_id": answer.run_id, "verified": false});
            return (StatusCode::SERVICE_UNAVAILABLE, Json(answer));
        }
    } else {
        let reason = format!("use_refused: {}", answer.deny_reason.as_deref().unwrap_or(""));
        record_refusal_event(&app, reason, &tool, &action, basis).await;
    }
    (status, Json(answer))
}

async fn decide_execute(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ExecuteRequest>,
) -> (StatusCode, Json<ExecuteResponse>) {
    let now = now_unix_ms();
    let run_id = unique_run_id();

    // 0. JWT verification — if configured, verify the JWT
    if app.jwt_config.is_some() {
        // The login must be the agent named as executor: naming another agent
        // would otherwise let anyone with a login use that agent's token.
        let refused = match extract_agent_id(&headers, &app.jwt_config, &req.executor_id).await {
            Ok(verified) if verified == req.executor_id => None,
            Ok(_) => Some((StatusCode::FORBIDDEN, "executor_identity_mismatch".to_string())),
            Err(e) => Some((StatusCode::UNAUTHORIZED, format!("identity_verification_failed: {}", e))),
        };
        if let Some((status, reason)) = refused {
            return (
                status,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some(reason),
                    receipt: json!({"run_id": run_id, "verified": false}),
                    run_id,
                }),
            );
        }
    }

    // 0. Rate limiting (per executor+tool)
    let rl_enabled = { app.rate_limit.read().unwrap().enabled };
    let rl_max = { app.rate_limit.read().unwrap().max_requests };
    let rl_window = { app.rate_limit.read().unwrap().window_ms };
    if rl_enabled {
        let rl_key = format!("execute:{}:{}", req.executor_id, req.tool);
        match app.storage.check_and_increment_rate(&rl_key, rl_max, rl_window).await {
            Ok(false) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ExecuteResponse {
                        allowed: false,
                        deny_reason: Some("rate_limit_exceeded".to_string()),
                        receipt: json!({"run_id": run_id, "verified": false, "rate_limited": true}),
                        run_id,
                    }),
                );
            }
            Err(e) => {
                log_event("warn", "rate_limit_check_failed", json!({"error": e.to_string()}));
                if app.partition_fail_closed {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(ExecuteResponse {
                            allowed: false,
                            deny_reason: Some("rate_limit_unavailable".to_string()),
                            receipt: json!({"run_id": run_id, "verified": false}),
                            run_id,
                        }),
                    );
                }
            }
            Ok(true) => {}
        }
    }

    // 1. Look up token from persistent storage
    let token = match app.storage.get_token(&req.token_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some("token_not_found".to_string()),
                    receipt: json!({"run_id": run_id, "verified": false}),
                    run_id,
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some(format!("storage_error: {}", e)),
                    receipt: json!({"run_id": run_id, "verified": false}),
                    run_id,
                }),
            );
        }
    };

    // 2. Verify signature
    if !app.keys.verify_signature(&token.decision_hash, &token.signature) {
        return (
            StatusCode::FORBIDDEN,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("token_signature_invalid".to_string()),
                receipt: json!({"run_id": run_id, "verified": false}),
                run_id,
            }),
        );
    }

    // 3. Check expiry
    if now > token.expires_unix_ms {
        return (
            StatusCode::FORBIDDEN,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("token_expired".to_string()),
                receipt: json!({"run_id": run_id, "verified": false, "expires_unix_ms": token.expires_unix_ms, "now_unix_ms": now}),
                run_id,
            }),
        );
    }

    // 3b. Grantee binding — a token is usable only by the agent it was granted
    // to (the /govern proposer, or the delegatee for delegated tokens).
    // Tokens predating this field (empty granted_to) skip the check.
    if !token.granted_to.is_empty() && token.granted_to != req.executor_id {
        return (
            StatusCode::FORBIDDEN,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("token_grantee_mismatch".to_string()),
                receipt: json!({
                    "run_id": run_id,
                    "verified": false,
                    "granted_to": token.granted_to,
                    "executor_id": req.executor_id,
                }),
                run_id,
            }),
        );
    }

    // 4. Verify token matches this action
    if token.tool != req.tool || token.action != req.action {
        return (
            StatusCode::FORBIDDEN,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("token_action_mismatch".to_string()),
                receipt: json!({
                    "run_id": run_id,
                    "verified": false,
                    "expected_tool": token.tool,
                    "expected_action": token.action,
                    "actual_tool": req.tool,
                    "actual_action": req.action,
                }),
                run_id,
            }),
        );
    }

    // 5. Verify params hash
    let actual_params_hash = compute_params_hash(&req.params);
    if token.params_hash != actual_params_hash {
        return (
            StatusCode::FORBIDDEN,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("token_params_mismatch".to_string()),
                receipt: json!({
                    "run_id": run_id,
                    "verified": false,
                    "expected_params_hash": token.params_hash,
                    "actual_params_hash": actual_params_hash,
                }),
                run_id,
            }),
        );
    }

    // 6. Check revocation (T₁ authority check with quorum when configured)
    // Partition policy applies here too: a storage error at T₁ means
    // continuing authority cannot be verified.
    match check_revocation_with_quorum(&app, &req.executor_id).await {
        QuorumOutcome::Revoked(rev) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some(format!("authority_revoked_at_t1: {}", rev.reason)),
                    receipt: json!({"run_id": run_id, "verified": false, "revocation": rev.reason}),
                    run_id,
                }),
            );
        }
        QuorumOutcome::ConfirmedClean => {}
        QuorumOutcome::PartitionFailure(e) => {
            if app.partition_fail_closed {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ExecuteResponse {
                        allowed: false,
                        deny_reason: Some(format!(
                            "revocation_check_unavailable_at_t1: {}",
                            e
                        )),
                        receipt: json!({"run_id": run_id, "verified": false, "partition": true}),
                        run_id,
                    }),
                );
            }
            log_event(
                "warn",
                "revocation_check_failed_fail_open_t1",
                json!({"executor_id": req.executor_id, "error": e}),
            );
        }
    }

    // 6a. Delegation chain revocation — a delegated token's authority flows
    // from its ancestors; if any ancestor's grantee (i.e. delegator) is
    // revoked, delegated authority dies with it. Nothing runs unless every
    // ancestor can be read and checked; the bound only stops a looping chain.
    {
        let mut ancestor = token.parent_token_id.clone();
        let mut remaining = app.max_delegation_depth.max(8);
        while let Some(pid) = ancestor {
            let found = if remaining > 0 {
                app.storage.get_token(&pid).await.map_err(|e| e.to_string())
            } else {
                Err("chain is longer than the delegation limit".to_string())
            };
            remaining -= 1;
            let ptok = match found {
                Ok(Some(t)) => t,
                unreadable => {
                    let why = unreadable.err().unwrap_or_else(|| "parent record not found".to_string());
                    log_event("error", "delegation_chain_unverifiable", json!({"run_id": run_id, "error": why}));
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(ExecuteResponse {
                            allowed: false,
                            deny_reason: Some("delegation_chain_unverifiable".to_string()),
                            receipt: json!({"run_id": run_id, "verified": false}),
                            run_id,
                        }),
                    );
                }
            };
            if !ptok.granted_to.is_empty() {
                match check_revocation_with_quorum(&app, &ptok.granted_to).await {
                    QuorumOutcome::Revoked(rev) => {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(ExecuteResponse {
                                allowed: false,
                                deny_reason: Some(format!(
                                    "delegated_authority_revoked: ancestor {} revoked ({})",
                                    ptok.granted_to, rev.reason
                                )),
                                receipt: json!({"run_id": run_id, "verified": false, "revoked_ancestor": ptok.granted_to}),
                                run_id,
                            }),
                        );
                    }
                    QuorumOutcome::ConfirmedClean => {}
                    QuorumOutcome::PartitionFailure(e) => {
                        if app.partition_fail_closed {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(ExecuteResponse {
                                    allowed: false,
                                    deny_reason: Some(format!("ancestor_revocation_check_unavailable: {}", e)),
                                    receipt: json!({"run_id": run_id, "verified": false, "partition": true}),
                                    run_id,
                                }),
                            );
                        }
                    }
                }
            }
            ancestor = ptok.parent_token_id;
        }
    }

    // The policy the approval was given under must still say the same.
    let listed = match approval_policy_still_holds(&app, &token).await {
        Ok(listed) => listed,
        Err((status, reason)) => {
            return (
                status,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some(reason.to_string()),
                    receipt: json!({"run_id": run_id, "verified": false}),
                    run_id,
                }),
            );
        }
    };

    // A tool closed after failures runs nothing, whenever the approval was given.
    if refresh_circuit(&app, &token.tool).await.is_err() && app.partition_fail_closed {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("circuit_state_unavailable".to_string()),
                receipt: json!({"run_id": run_id, "verified": false}),
                run_id,
            }),
        );
    }
    if tool_is_closed(&app, &token.tool) {
        return (
            StatusCode::FORBIDDEN,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some("circuit_breaker_open".to_string()),
                receipt: json!({"run_id": run_id, "verified": false}),
                run_id,
            }),
        );
    }

    // 6b. Check approvals — if the policy required min_approvals, verify count
    if token.min_approvals > 0 {
        // Approvals are counted now, at the time of use: one from an identity since revoked no longer counts.
        let approvers = match app.storage.list_approvers(&req.token_id).await {
            Ok(list) => list,
            Err(e) => {
                log_event("error", "approvals_unreadable", json!({"run_id": run_id, "error": e.to_string()}));
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ExecuteResponse {
                        allowed: false,
                        deny_reason: Some("approvals_unreadable".to_string()),
                        receipt: json!({"run_id": run_id, "verified": false}),
                        run_id,
                    }),
                );
            }
        };
        let mut approval_count: i64 = 0;
        let mut unverifiable = false;
        for approver in &approvers {
            if approval_count >= token.min_approvals {
                break;
            }
            if !listed.contains(approver) {
                continue;
            }
            match check_revocation_with_quorum(&app, approver).await {
                QuorumOutcome::Revoked(_) => {}
                QuorumOutcome::ConfirmedClean => approval_count += 1,
                QuorumOutcome::PartitionFailure(e) => {
                    if app.partition_fail_closed {
                        unverifiable = true;
                    } else {
                        log_event("warn", "approver_revocation_check_fail_open_t1", json!({"error": e}));
                        approval_count += 1;
                    }
                }
            }
        }
        if approval_count < token.min_approvals && unverifiable {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some("approver_revocation_check_unavailable".to_string()),
                    receipt: json!({"run_id": run_id, "verified": false, "partition": true}),
                    run_id,
                }),
            );
        }
        if approval_count < token.min_approvals {
            return (
                StatusCode::FORBIDDEN,
                Json(ExecuteResponse {
                    allowed: false,
                    deny_reason: Some(format!(
                        "insufficient_approvals: {} required, {} received",
                        token.min_approvals, approval_count
                    )),
                    receipt: json!({
                        "run_id": run_id,
                        "verified": false,
                        "approvals_required": token.min_approvals,
                        "approvals_received": approval_count,
                    }),
                    run_id,
                }),
            );
        }
    }

    // 7. Mark token consumed (atomic). Nothing runs unless this use is recorded.
    if let Err(e) = app.storage.mark_token_consumed(&req.token_id, now).await {
        let (status, reason) = match e {
            StorageError::Conflict => (StatusCode::FORBIDDEN, "token_already_consumed"),
            other => {
                log_event("error", "token_use_not_recorded", json!({"run_id": run_id, "error": other.to_string()}));
                (StatusCode::SERVICE_UNAVAILABLE, "token_use_not_recorded")
            }
        };
        return (
            status,
            Json(ExecuteResponse {
                allowed: false,
                deny_reason: Some(reason.to_string()),
                receipt: json!({"run_id": run_id, "verified": false}),
                run_id,
            }),
        );
    }

    {
        let mut c = app.counters.lock().unwrap();
        c.tokens_consumed += 1;
    }
    {
        // this run may be reported on, once (see /tool-health/report)
        let mut runs = app.tool_runs.lock().unwrap();
        let times = runs.entry((req.executor_id.clone(), req.tool.clone())).or_default();
        times.retain(|t| now - *t <= RUN_REPORT_WINDOW_MS);
        if times.len() >= MAX_UNREPORTED_RUNS {
            times.remove(0);
        }
        times.push(now);
    }

    // 8. Build receipt
    let receipt = json!({
        "token_id": req.token_id,
        "executor_id": req.executor_id,
        "tool": req.tool,
        "action": req.action,
        "params_hash": actual_params_hash,
        "consumed_unix_ms": now,
        "verified": true,
        "signature": token.signature,
    });

    (
        StatusCode::OK,
        Json(ExecuteResponse {
            allowed: true,
            deny_reason: None,
            receipt,
            run_id,
        }),
    )
}

/// What the approval at the start of a token's chain was decided on, as the gate signed it.
async fn signed_basis_of(app: &AppState, token: &TokenRecord) -> Result<(TokenRecord, Value), (StatusCode, &'static str)> {
    let unverifiable = (StatusCode::SERVICE_UNAVAILABLE, "approval_policy_unverifiable");
    let mut root = token.clone();
    let mut remaining = app.max_delegation_depth.max(8);
    while let Some(parent) = root.parent_token_id.clone() {
        if remaining == 0 {
            return Err(unverifiable);
        }
        remaining -= 1;
        root = app.storage.get_token(&parent).await.ok().flatten().ok_or(unverifiable)?;
    }
    let record = app.storage.get_decision_issued_at(&root.decision_hash, root.created_unix_ms).await.ok().flatten()
        .ok_or(unverifiable)?;
    let inputs: Value = serde_json::from_str(&record.replay_inputs).map_err(|_| unverifiable)?;
    let basis = inputs["basis"].clone();
    let from_gate = decision_basis_message(&root.decision_hash, &basis)
        .zip(inputs["basis_signature"].as_str())
        .is_some_and(|(message, signature)| app.keys.verify_signature(&message, signature));
    if !from_gate {
        return Err(unverifiable);
    }
    Ok((root, basis))
}

/// The identities a signed basis names as approvers.
fn listed_approvers(basis: &Value) -> Vec<String> {
    basis["policy"]["approvers"].as_array()
        .map(|list| list.iter().filter_map(|a| a.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Refuses a token whose approval was given under a policy that no longer says the same: rules, required approvals,
/// approvers, justification length and amount field. A delegated token is judged by the approval at the start of its
/// chain. Whatever cannot be read or checked is not "unchanged". Answers who may approve it.
async fn approval_policy_still_holds(app: &AppState, token: &TokenRecord) -> Result<Vec<String>, (StatusCode, &'static str)> {
    let unverifiable = (StatusCode::SERVICE_UNAVAILABLE, "approval_policy_unverifiable");
    let (root, basis) = signed_basis_of(app, token).await?;
    let tenant = basis["tenant_id"].as_str();
    let tenant_policy = match tenant {
        Some(tenant) => app.storage.get_tenant_active_policy(tenant, &root.tool, &root.action).await,
        None => Ok(None),
    };
    let applies_to = if matches!(tenant_policy, Ok(Some(_))) { tenant } else { None };
    let current = match tenant_policy {
        Ok(None) => app.storage.get_active_policy(&root.tool, &root.action).await,
        other => other,
    }
    .map_err(|_| unverifiable)?;
    let approved = &basis["policy"];
    let holds = match current {
        // approved without a policy (development setting only)
        None => approved.is_null() && app.allow_unpolicied,
        Some(now) => {
            let message = policy_message(applies_to, &root.tool, &root.action, &now.script, now.min_approvals,
                                         now.min_justification_length, &now.approvers, now.amount_param.as_deref());
            now.signature.as_deref().is_some_and(|s| app.keys.verify_signature(&message, s))
                && approved["script"].as_str() == Some(now.script.as_str())
                && approved["min_approvals"].as_i64() == Some(now.min_approvals)
                && approved["min_justification_length"].as_i64() == Some(now.min_justification_length)
                && listed_approvers(&basis) == now.approvers
                && approved["amount_param"].as_str() == now.amount_param.as_deref()
        }
    };
    if holds {
        Ok(listed_approvers(&basis))
    } else {
        Err((StatusCode::FORBIDDEN, "policy_changed_since_approval"))
    }
}

/// How many different identities a list names.
pub(crate) fn distinct(names: &[String]) -> i64 {
    names.iter().filter(|n| !n.is_empty()).collect::<std::collections::HashSet<_>>().len() as i64
}

/// A plain non-negative decimal, written one way: no sign, no leading or trailing zeros.
fn plain_decimal(text: &str) -> Option<String> {
    let text = text.trim();
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(part) || (text.contains('.') && part.is_empty()) {
        return None;
    }
    let whole = whole.trim_start_matches('0');
    let part = part.trim_end_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    Some(if part.is_empty() { whole.to_string() } else { format!("{}.{}", whole, part) })
}

/// Why the detail a policy names does not hold the declared amount, if it does not.
pub(crate) fn amount_refusal(params: &Value, field: &str, declared: &str) -> Option<String> {
    let found = match params.get(field) {
        Some(Value::Number(n)) => plain_decimal(&n.to_string()),
        Some(Value::String(s)) => plain_decimal(s),
        _ => None,
    };
    match (found, plain_decimal(declared)) {
        (None, _) => Some(format!("amount_missing: the details hold no plain amount in '{}'", field)),
        (Some(a), Some(b)) if a == b || a == format!("{}.0", b) => None,
        _ => Some(format!("amount_mismatch: '{}' differs from the declared amount", field)),
    }
}

/// A delegated action keeps every detail it was given: fields may not be left out, and a list may only lose whole
/// entries. (`json_subset` still decides whether the values are no wider.)
fn keeps_every_detail(child: &Value, parent: &Value) -> bool {
    match (child, parent) {
        (Value::Object(c), Value::Object(p)) => c.len() == p.len()
            && p.iter().all(|(k, pv)| c.get(k).is_some_and(|cv| keeps_every_detail(cv, pv))),
        (Value::Array(c), Value::Array(p)) => {
            let mut left: std::collections::HashMap<String, usize> = Default::default();
            for entry in p {
                *left.entry(entry.to_string()).or_insert(0) += 1;
            }
            c.iter().all(|entry| match left.get_mut(&entry.to_string()) {
                Some(n) if *n > 0 => {
                    *n -= 1;
                    true
                }
                _ => false,
            })
        }
        _ => child == parent,
    }
}

// ── GET /verify/:run_id ─────────────────────────────────────────────────────

#[derive(Serialize)]
struct VerifyResponse {
    run_id: String,
    verified: bool,
    stored_decision_hash: Option<String>,
    rederived_decision_hash: Option<String>,
    gate_state: Option<String>,
    reason_codes: Option<Value>,
    created_unix_ms: Option<i64>,
    /// The recorded inputs of the decision, and whether the gate's signature over them holds. Absent for decisions
    /// made before this was recorded, and for those decided before policy evaluation or deferred.
    #[serde(skip_serializing_if = "Option::is_none")]
    basis: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    basis_verified: Option<bool>,
}

async fn handle_verify(
    State(app): State<AppState>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    match app.storage.get_decision(&run_id).await {
        Ok(Some(d)) => {
            let replay: Value = serde_json::from_str(&d.replay_inputs).unwrap_or(json!({}));
            let tool = replay.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            let action = replay.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let params = replay.get("params").cloned().unwrap_or(json!({}));
            let reason_codes: Vec<String> = serde_json::from_str(&d.reason_codes).unwrap_or_default();
            let rederived = compute_decision_hash(&d.request_id, &d.gate_state, &reason_codes, tool, action, &params);
            let basis = replay.get("basis").cloned();
            // The inputs name the agent and its recent actions: shown only with export or admin access.
            let may_read_basis = check_export_access(&app, &headers).is_ok();
            let basis_verified = basis.as_ref().map(|b| {
                let signature = replay.get("basis_signature").and_then(|v| v.as_str()).unwrap_or("");
                decision_basis_message(&d.decision_hash, b).is_some_and(|m| app.keys.verify_signature(&m, signature))
            });
            let verified = rederived == d.decision_hash && basis_verified != Some(false);

            // Metering: every completed check against a real, stored decision is a
            // billable verification event, regardless of whether it came back
            // verified — the caller consumed a check either way. A 404 (no such
            // decision) below is not metered, since nothing was actually verified.
            let api_key_id = headers
                .get("X-Api-Key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let event = VerificationEventRecord {
                id: hex::encode(rand::random::<[u8; 16]>()),
                run_id: Some(run_id.clone()),
                verified,
                source: "verify_run_id".to_string(),
                api_key_id,
                created_unix_ms: now_unix_ms(),
            };
            if let Err(e) = app.storage.record_verification_event(event).await {
                log_event("warn", "verification_event_record_failed", json!({"error": e.to_string(), "run_id": run_id}));
            }

            (
                StatusCode::OK,
                Json(VerifyResponse {
                    run_id,
                    verified,
                    stored_decision_hash: Some(d.decision_hash),
                    rederived_decision_hash: Some(rederived),
                    gate_state: Some(d.gate_state),
                    reason_codes: Some(json!(reason_codes)),
                    created_unix_ms: Some(d.created_unix_ms),
                    basis: basis.filter(|_| may_read_basis),
                    basis_verified,
                }),
            )
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(VerifyResponse {
                run_id,
                verified: false,
                stored_decision_hash: None,
                rederived_decision_hash: None,
                gate_state: None,
                reason_codes: None,
                created_unix_ms: None,
                basis: None,
                basis_verified: None,
            }),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(VerifyResponse {
                run_id,
                verified: false,
                stored_decision_hash: None,
                rederived_decision_hash: None,
                gate_state: None,
                reason_codes: None,
                created_unix_ms: None,
                basis: None,
                basis_verified: None,
            }),
        ),
    }
}

/// Storage returns decisions ordered by `created_unix_ms`, but chain order is
/// the order in which decisions won the chain-tail lock. Under concurrency the
/// two differ (the timestamp is taken before the lock), which made a correct
/// chain look broken to the offline verifier. Reorder a batch by following
/// parent_decision_hash links; anything unreachable keeps timestamp order at
/// the end rather than being dropped.
fn order_by_chain(decisions: Vec<DecisionRecord>) -> Vec<DecisionRecord> {
    use std::collections::HashMap;
    let by_hash: HashMap<&str, usize> = decisions.iter().enumerate().map(|(i, d)| (d.decision_hash.as_str(), i)).collect();
    let mut child_of: HashMap<&str, usize> = HashMap::new();
    let mut heads: Vec<usize> = Vec::new();
    for (i, d) in decisions.iter().enumerate() {
        match d.parent_decision_hash.as_deref() {
            Some(parent) if by_hash.contains_key(parent) => {
                child_of.insert(parent, i);
            }
            _ => heads.push(i), // first ever record, or parent lies outside this batch
        }
    }
    let mut placed = vec![false; decisions.len()];
    let mut order: Vec<usize> = Vec::with_capacity(decisions.len());
    for h in heads {
        let mut cur = Some(h);
        while let Some(i) = cur {
            if placed[i] {
                break;
            }
            placed[i] = true;
            order.push(i);
            cur = child_of.get(decisions[i].decision_hash.as_str()).copied();
        }
    }
    for (i, was) in placed.iter().enumerate() {
        if !was {
            order.push(i);
        }
    }
    let mut slots: Vec<Option<DecisionRecord>> = decisions.into_iter().map(Some).collect();
    order.into_iter().filter_map(|i| slots[i].take()).collect()
}

/// GET /decisions/export — a flat, hash-chained batch of past decisions for
/// offline audit. Each record's `parent_decision_hash` links to the previous
/// record's `decision_hash` (set authoritatively by `store_decision`, never
/// by a caller), so a verifier holding only this exported JSON — no network
/// access, no running gate — can confirm: (1) each record's own hash is a
/// correct RFC-8785-canonical re-derivation of its fields, (2) each record's
/// Ed25519 signature over that hash is genuine, and (3) the chain of
/// `parent_decision_hash` links is unbroken across the whole batch, so no
/// record could have been silently inserted, deleted, or reordered.
#[derive(Deserialize)]
struct ExportDecisionsQuery {
    after: Option<i64>,
    limit: Option<i64>,
    /// `redact=true` drops params, agent_id and workflow from each record.
    /// Chain contiguity and Ed25519 signatures remain verifiable, but the
    /// decision hash can no longer be re-derived (it covers the params), so
    /// the offline verifier reports that check as skipped, not passed.
    redact: Option<bool>,
}

/// The text a log head signs. The format is fixed: offline checkers rebuild it.
fn log_head_message(count: i64, head_decision_hash: &str, generated_unix_ms: i64) -> String {
    format!("dgv-log-head-v1|{}|{}|{}", count, head_decision_hash, generated_unix_ms)
}

/// GET /decisions/head: where the log stands, signed by the gate. Kept somewhere the database cannot reach, a head
/// later shows that records up to that moment were not removed. Needs the export or admin key.
async fn handle_log_head(State(app): State<AppState>, headers: HeaderMap) -> axum::response::Response {
    if let Err(resp) = check_export_access(&app, &headers) {
        return resp;
    }
    match app.storage.log_head().await {
        Ok(head) => {
            let hash = head.head_decision_hash.unwrap_or_default();
            let generated = now_unix_ms();
            let signature = app.keys.sign_decision(&log_head_message(head.count, &hash, generated));
            (
                StatusCode::OK,
                Json(json!({
                    "version": 1,
                    "count": head.count,
                    "head_decision_hash": hash,
                    "generated_unix_ms": generated,
                    "verifying_key": hex::encode(app.keys.vk.to_bytes()),
                    "signature": signature,
                })),
            )
                .into_response()
        }
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": format!("storage_error: {}", e)}))).into_response(),
    }
}

async fn handle_export_decisions(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ExportDecisionsQuery>,
) -> axum::response::Response {
    if let Err(resp) = check_export_access(&app, &headers) {
        return resp;
    }
    let redact = q.redact.unwrap_or(false);
    let after = q.after.unwrap_or(0);
    let limit = q.limit.unwrap_or(500).clamp(1, 2000);
    let page = match app.storage.list_decisions_chained(after, limit).await {
        // The next page starts after the last time reached. Records made in that same millisecond and cut off by
        // the limit would be skipped, so a full page is completed with every record of its last millisecond.
        Ok(mut page) if page.len() as i64 >= limit => {
            let last_ms = page.iter().map(|d| d.created_unix_ms).max().unwrap_or(after);
            match app.storage.list_decisions_chained(last_ms - 1, 2000).await {
                Ok(rest) => {
                    let have: std::collections::HashSet<String> = page.iter().map(|d| d.run_id.clone()).collect();
                    page.extend(rest.into_iter().filter(|d| d.created_unix_ms == last_ms && !have.contains(&d.run_id)));
                    Ok(page)
                }
                Err(e) => Err(e),
            }
        }
        other => other,
    };
    match page {
        Ok(decisions) => {
            let next_after = decisions.iter().map(|d| d.created_unix_ms).max();
            let decisions = order_by_chain(decisions);
            let items: Vec<Value> = decisions
                .into_iter()
                .map(|d| {
                    let mut replay = serde_json::from_str::<Value>(&d.replay_inputs).unwrap_or(json!({}));
                    if redact {
                        replay = json!({
                            "tool": replay.get("tool").cloned().unwrap_or(Value::Null),
                            "action": replay.get("action").cloned().unwrap_or(Value::Null),
                            "params_redacted": true,
                        });
                    }
                    json!({
                        "run_id": d.run_id,
                        "request_id": d.request_id,
                        "decision_hash": d.decision_hash,
                        "parent_decision_hash": d.parent_decision_hash,
                        "gate_state": d.gate_state,
                        "reason_codes": serde_json::from_str::<Value>(&d.reason_codes).unwrap_or(json!([])),
                        "replay_inputs": replay,
                        "signature": d.signature,
                        "created_unix_ms": d.created_unix_ms,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "decisions": items,
                    "count": items.len(),
                    "verifying_key": hex::encode(app.keys.vk.to_bytes()),
                    "next_after": next_after,
                    "redacted": redact,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        )
            .into_response(),
    }
}

// ── POST /policies ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct StorePolicyRequest {
    tool: String,
    action: String,
    script: String,
    policy_version: Option<String>,
    /// Minimum approvals required before execution (default 0)
    min_approvals: Option<i64>,
    /// Minimum justification length in characters (default 0)
    min_justification_length: Option<i64>,
    /// Who may approve (required when approvals are)
    approvers: Option<Vec<String>>,
    /// The detail that must hold the declared amount
    amount_param: Option<String>,
}

#[derive(Serialize)]
struct StorePolicyResponse {
    policy_id: String,
    active: bool,
    signature: String,
}

async fn handle_store_policy(
    State(app): State<AppState>,
    Json(req): Json<StorePolicyRequest>,
) -> impl IntoResponse {
    let policy_id = format!("pol_{}", &sha256_hex(&format!("{}{}{}", req.tool, req.action, now_unix_ms()))[..16]);
    // Sign the policy script — prevents tampering with stored policies
    let approvers = req.approvers.clone().unwrap_or_default();
    if req.min_approvals.unwrap_or(0) > distinct(&approvers) {
        return (StatusCode::BAD_REQUEST, Json(StorePolicyResponse { policy_id: "error: list at least as many approvers as approvals are required".to_string(), active: false, signature: String::new() }));
    }
    let sig = app.keys.sign_decision(&policy_message(None, &req.tool, &req.action, &req.script, req.min_approvals.unwrap_or(0), req.min_justification_length.unwrap_or(0), &approvers, req.amount_param.as_deref()));
    let rec = PolicyRecord {
        policy_id: policy_id.clone(),
        tool: req.tool,
        action: req.action,
        script: req.script,
        policy_version: req.policy_version.unwrap_or_else(|| "v1".to_string()),
        created_unix_ms: now_unix_ms(),
        active: true,
        signature: Some(sig.clone()),
        min_approvals: req.min_approvals.unwrap_or(0),
        min_justification_length: req.min_justification_length.unwrap_or(0),
        approvers,
        amount_param: req.amount_param,
    };
    match app.storage.store_policy(rec).await {
        Ok(()) => (StatusCode::OK, Json(StorePolicyResponse { policy_id, active: true, signature: sig })),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(StorePolicyResponse { policy_id: format!("error: {}", e), active: false, signature: String::new() })),
    }
}

// ── GET /policies/:tool/:action ────────────────────────────────────────────

/// Rules are for those who run the gate: the export or admin key.
async fn handle_get_policy(
    State(app): State<AppState>,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
) -> axum::response::Response {
    if let Err(refused) = check_export_access(&app, &headers) {
        return refused;
    }
    handle_get_policy_answer(State(app), Path(path)).await.into_response()
}

async fn handle_get_policy_answer(
    State(app): State<AppState>,
    Path((tool, action)): Path<(String, String)>,
) -> impl IntoResponse {
    match app.storage.get_active_policy(&tool, &action).await {
        Ok(Some(p)) => (StatusCode::OK, Json(serde_json::to_value(p).unwrap_or_default())),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({"error": "no_active_policy"}))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))),
    }
}

// ── POST /revocations ────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct RevokeRequest {
    actor_id: String,
    reason: String,
    revoked_by: String,
}

async fn handle_revoke(
    State(app): State<AppState>,
    Json(req): Json<RevokeRequest>,
) -> impl IntoResponse {
    let rec = RevocationRecord {
        actor_id: req.actor_id,
        reason: req.reason,
        revoked_unix_ms: now_unix_ms(),
        revoked_by: req.revoked_by,
    };
    match app.storage.store_revocation(rec.clone()).await {
        Ok(()) => {
            broadcast_revocation(&app, &rec);
            let basis = json!({"agent_id": rec.actor_id, "revoked_by": rec.revoked_by, "why": rec.reason});
            let recorded = record_event(&app, "revoked".to_string(), "", "", basis).await.is_ok();
            (StatusCode::OK, Json(json!({"revoked": true, "recorded": recorded, "peers": app.peers.len()})))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))),
    }
}

// ── Revocation gossip ───────────────────────────────────────────────────────
// Signed, one-hop broadcast of locally-originated revocations to peer gates.
// This is authenticated *propagation*, not consensus: peers merge via
// idempotent upsert, and received gossip is never re-gossiped.

#[derive(Serialize, Deserialize, Clone)]
struct GossipRevocation {
    actor_id: String,
    reason: String,
    revoked_unix_ms: i64,
    revoked_by: String,
    /// Hex of the originating gate's verifying key — identifies the signer
    /// and is bound into the signature.
    origin: String,
    signature: String,
}

fn gossip_canonical(g: &GossipRevocation) -> String {
    format!(
        "dgv-revocation-v1|{}|{}|{}|{}|{}",
        g.actor_id, g.reason, g.revoked_unix_ms, g.revoked_by, g.origin
    )
}

fn broadcast_revocation(app: &AppState, rec: &RevocationRecord) {
    if app.peers.is_empty() {
        return;
    }
    let origin = hex::encode(app.keys.vk.to_bytes());
    let mut msg = GossipRevocation {
        actor_id: rec.actor_id.clone(),
        reason: rec.reason.clone(),
        revoked_unix_ms: rec.revoked_unix_ms,
        revoked_by: rec.revoked_by.clone(),
        origin: origin.clone(),
        signature: String::new(),
    };
    let sig = app.keys.sk.sign(gossip_canonical(&msg).as_bytes());
    msg.signature = hex::encode(sig.to_bytes());

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap_or_default();
    for peer in &app.peers {
        let url = format!("{}/revocations/gossip", peer);
        let body = msg.clone();
        let c = client.clone();
        tokio::spawn(async move {
            match c.post(&url).json(&body).send().await {
                Ok(r) if r.status().is_success() => {}
                Ok(r) => log_event("warn", "gossip_rejected", json!({"peer": url, "status": r.status().as_u16()})),
                Err(e) => log_event("warn", "gossip_unreachable", json!({"peer": url, "error": e.to_string()})),
            }
        });
    }
}

/// POST /revocations/gossip — receive a signed revocation from a peer gate.
/// The signature must verify against DGV_GOSSIP_KEYS; otherwise the message
/// is forged and rejected. Received gossip is merged via idempotent upsert
/// and is never re-broadcast (one-hop bound, no storms).
async fn handle_gossip_revocation(
    State(app): State<AppState>,
    Json(msg): Json<GossipRevocation>,
) -> impl IntoResponse {
    if app.gossip_keys.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "gossip_not_configured"})),
        );
    }
    let sig_bytes = match hex::decode(&msg.signature)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
    {
        Some(b) => b,
        None => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "invalid_signature: malformed hex"})),
            );
        }
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    let canonical = gossip_canonical(&msg);
    if !app.gossip_keys.iter().any(|vk| vk.verify(canonical.as_bytes(), &sig).is_ok()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid_signature: untrusted signer"})),
        );
    }

    // Merge with a monotonicity guard: an existing revocation with a newer
    // timestamp wins, so stale gossip cannot weaken the recorded state.
    match app.storage.check_revocation(&msg.actor_id).await {
        Ok(Some(existing)) if existing.revoked_unix_ms >= msg.revoked_unix_ms => {
            return (
                StatusCode::OK,
                Json(json!({"stored": false, "reason": "already_known_or_newer"})),
            );
        }
        Ok(_) => {}
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": format!("storage_error: {}", e)})),
            );
        }
    }
    // Store byte-identically to the origin's record — digests only converge
    // if every node holds the same canonical entries. The signer is already
    // established by signature verification, so no provenance rewrite is
    // needed in the record itself.
    let rec = RevocationRecord {
        actor_id: msg.actor_id,
        reason: msg.reason,
        revoked_unix_ms: msg.revoked_unix_ms,
        revoked_by: msg.revoked_by,
    };
    let basis = json!({"agent_id": rec.actor_id, "revoked_by": rec.revoked_by, "why": rec.reason, "from_peer": true});
    match app.storage.store_revocation(rec).await {
        Ok(()) => {
            let recorded = record_event(&app, "revoked".to_string(), "", "", basis).await.is_ok();
            (StatusCode::OK, Json(json!({"stored": true, "recorded": recorded})))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

/// GET /revocations/digest — cheap divergence detector. Sorts revocations by
/// actor_id, hashes a canonical line per entry; two nodes with identical
/// revocation state produce identical digests.
async fn handle_revocations_digest(State(app): State<AppState>) -> impl IntoResponse {
    match app.storage.list_revocations().await {
        Ok(mut list) => {
            list.sort_by(|a, b| a.actor_id.cmp(&b.actor_id));
            let canonical: String = list
                .iter()
                .map(|r| format!("{}|{}|{}|{}", r.actor_id, r.revoked_unix_ms, r.revoked_by, r.reason))
                .collect::<Vec<_>>()
                .join("\n");
            let max_ts = list.iter().map(|r| r.revoked_unix_ms).max().unwrap_or(0);
            (
                StatusCode::OK,
                Json(json!({
                    "count": list.len(),
                    "max_revoked_unix_ms": max_ts,
                    "sha256": sha256_hex(&canonical),
                })),
            )
        }
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

// ── GET /revocations ────────────────────────────────────────────────────────

async fn list_revocations(State(app): State<AppState>) -> impl IntoResponse {
    match app.storage.list_revocations().await {
        Ok(list) => (StatusCode::OK, Json(serde_json::to_value(list).unwrap_or_default())),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))),
    }
}

// ── GET /usage/verifications — billing readiness ────────────────────────────

#[derive(Deserialize)]
struct UsageVerificationsQuery {
    since_unix_ms: Option<i64>,
    api_key_id: Option<String>,
}

/// Admin-only: how many `/verify/:run_id` calls have completed since a given
/// time, optionally scoped to one API key. Exists so metered billing can be
/// switched on later without a gap — the counting has been live since the
/// route was added, not backfilled from logs.
async fn handle_usage_verifications(
    State(app): State<AppState>,
    Query(q): Query<UsageVerificationsQuery>,
) -> impl IntoResponse {
    let since = q.since_unix_ms.unwrap_or(0);
    match app
        .storage
        .verification_usage_summary(since, q.api_key_id.as_deref())
        .await
    {
        Ok(summary) => (StatusCode::OK, Json(serde_json::to_value(summary).unwrap_or_default())),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))),
    }
}

// ── GET /session/:agent_id — R2 accumulated context, inspectable ───────────

async fn handle_get_session_context(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    if let Err(refused) = check_read_access(&app, &headers, &[agent_id.as_str()]).await {
        return refused;
    }
    match app.storage.get_session_context(&agent_id, 10).await {
        Ok(list) => (
            StatusCode::OK,
            Json(json!({ "agent_id": agent_id, "action_count": list.len(), "actions": list })),
        )
            .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))).into_response(),
    }
}

// ── Quorum & Merkle Anti-Entropy ─────────────────────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug)]
struct QuorumCheckRequest {
    actor_id: String,
    nonce: String,
    timestamp_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct QuorumCheckResponse {
    actor_id: String,
    status: String,
    record: Option<RevocationRecord>,
    responder_vk: String,
    nonce: String,
    timestamp_ms: i64,
    signature: String,
}

fn quorum_canonical(
    actor_id: &str,
    status: &str,
    nonce: &str,
    timestamp_ms: i64,
    responder_vk: &str,
) -> String {
    format!(
        "dgv-quorum-v1|{}|{}|{}|{}|{}",
        actor_id, status, nonce, timestamp_ms, responder_vk
    )
}

/// POST /revocations/quorum-check — peer query for continuing authority check.
async fn handle_quorum_check(
    State(app): State<AppState>,
    Json(req): Json<QuorumCheckRequest>,
) -> impl IntoResponse {
    let now = now_unix_ms();
    if (now - req.timestamp_ms).abs() > 60_000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "clock_skew_exceeded"})),
        );
    }

    let (status, record) = match app.storage.check_revocation(&req.actor_id).await {
        Ok(Some(rev)) => ("revoked", Some(rev)),
        Ok(None) => ("clean", None),
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": format!("storage_error: {}", e)})),
            );
        }
    };

    let responder_vk = hex::encode(app.keys.vk.to_bytes());
    let canonical = quorum_canonical(&req.actor_id, status, &req.nonce, now, &responder_vk);
    let sig = app.keys.sk.sign(canonical.as_bytes());

    (
        StatusCode::OK,
        Json(json!(QuorumCheckResponse {
            actor_id: req.actor_id,
            status: status.to_string(),
            record,
            responder_vk,
            nonce: req.nonce,
            timestamp_ms: now,
            signature: hex::encode(sig.to_bytes()),
        })),
    )
}

enum QuorumOutcome {
    ConfirmedClean,
    Revoked(RevocationRecord),
    PartitionFailure(String),
}

async fn check_revocation_with_quorum(
    app: &AppState,
    actor_id: &str,
) -> QuorumOutcome {
    match app.storage.check_revocation(actor_id).await {
        Ok(Some(rev)) => return QuorumOutcome::Revoked(rev),
        Ok(None) => {}
        Err(e) => {
            return QuorumOutcome::PartitionFailure(format!("local storage error: {}", e));
        }
    }

    if app.quorum_peers.is_empty() {
        // No peers: the pure core still enforces quorum_size (fail-closed if > 1).
        return match qcore::decide(false, &[], app.quorum_size) {
            qcore::Outcome::ConfirmedClean => QuorumOutcome::ConfirmedClean,
            _ => QuorumOutcome::PartitionFailure(format!(
                "insufficient quorum: 1 clean vote out of {} required (no peers configured)",
                app.quorum_size
            )),
        };
    }

    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let now_ms = now_unix_ms();
    let req_body = QuorumCheckRequest {
        actor_id: actor_id.to_string(),
        nonce: nonce.clone(),
        timestamp_ms: now_ms,
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(app.quorum_timeout_ms))
        .build()
        .unwrap_or_default();

    let mut tasks = Vec::new();
    for peer in &app.quorum_peers {
        let url = format!("{}/revocations/quorum-check", peer);
        let c = client.clone();
        let body = req_body.clone();
        tasks.push(async move {
            c.post(&url).json(&body).send().await
        });
    }

    let results = futures::future::join_all(tasks).await;
    let mut votes: Vec<qcore::Vote> = Vec::with_capacity(app.quorum_peers.len());
    let mut revoked_rec: Option<RevocationRecord> = None;

    for res in results {
        if let Ok(resp) = res {
            if resp.status().is_success() {
                if let Ok(qc) = resp.json::<QuorumCheckResponse>().await {
                    if qc.nonce != nonce || qc.actor_id != actor_id {
                        continue;
                    }
                    if (now_unix_ms() - qc.timestamp_ms).abs() > 60_000 {
                        continue;
                    }
                    if let Ok(sig_bytes) = hex::decode(&qc.signature) {
                        if sig_bytes.len() == 64 {
                            if let Ok(sig) = ed25519_dalek::Signature::from_slice(&sig_bytes) {
                                if let Ok(vk_bytes) = hex::decode(&qc.responder_vk) {
                                    if vk_bytes.len() == 32 {
                                        if let Ok(vk) = VerifyingKey::from_bytes(&vk_bytes.try_into().unwrap_or([0u8; 32])) {
                                            let canonical = quorum_canonical(
                                                &qc.actor_id,
                                                &qc.status,
                                                &qc.nonce,
                                                qc.timestamp_ms,
                                                &qc.responder_vk,
                                            );
                                            // No listed key, no vote: a peer that cannot be told from a stranger confirms nothing.
                                            let is_trusted = app.gossip_keys.iter().any(|k| k == &vk);
                                            if is_trusted && vk.verify(canonical.as_bytes(), &sig).is_ok() {
                                                if qc.status == "revoked" {
                                                    // A valid signed "revoked" always denies, with or
                                                    // without a record (fail closed).
                                                    votes.push(qcore::Vote::Revoked);
                                                    // the signature does not cover the record: keep it only if it is about this agent
                                                    if let Some(rec) = qc.record.filter(|r| r.actor_id == actor_id) {
                                                        if app.storage.store_revocation(rec.clone()).await.is_ok() {
                                                            let basis = json!({"agent_id": rec.actor_id, "revoked_by": rec.revoked_by, "why": rec.reason, "from_peer": true});
                                                            let _ = record_event(app, "revoked".to_string(), "", "", basis).await;
                                                        }
                                                        revoked_rec = Some(rec);
                                                        break;
                                                    }
                                                } else if qc.status == "clean" {
                                                    votes.push(qcore::Vote::Clean);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Peers that produced no valid vote abstain; the pure core never needs them.
    while votes.len() < app.quorum_peers.len() && !votes.contains(&qcore::Vote::Revoked) {
        votes.push(qcore::Vote::Abstain);
    }
    match qcore::decide(false, &votes, app.quorum_size) {
        qcore::Outcome::ConfirmedClean => QuorumOutcome::ConfirmedClean,
        qcore::Outcome::Revoked => match revoked_rec {
            Some(rec) => QuorumOutcome::Revoked(rec),
            None => QuorumOutcome::PartitionFailure(
                "peer reported revocation without a record; denying (fail closed)".to_string(),
            ),
        },
        qcore::Outcome::PartitionFailure => QuorumOutcome::PartitionFailure(format!(
            "insufficient quorum: received {} clean votes out of {} required",
            qcore::clean_votes(&votes),
            app.quorum_size
        )),
    }
}

// ── Merkle Anti-Entropy ──────────────────────────────────────────────────────

fn merkle_bucket_char(actor_id: &str) -> char {
    let h = sha256_hex(actor_id);
    h.chars().next().unwrap_or('0')
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct MerkleBucketSummary {
    count: usize,
    hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct MerkleTreeSummary {
    count: usize,
    tree_root: String,
    buckets: std::collections::BTreeMap<String, MerkleBucketSummary>,
}

fn compute_merkle_tree(mut list: Vec<RevocationRecord>) -> MerkleTreeSummary {
    list.sort_by(|a, b| a.actor_id.cmp(&b.actor_id));
    let mut bucket_records: std::collections::BTreeMap<char, Vec<RevocationRecord>> =
        std::collections::BTreeMap::new();
    for c in "0123456789abcdef".chars() {
        bucket_records.insert(c, Vec::new());
    }
    for r in list {
        let b = merkle_bucket_char(&r.actor_id);
        bucket_records.entry(b).or_default().push(r);
    }

    let mut buckets = std::collections::BTreeMap::new();
    let mut concatenated_hashes = String::new();

    for (c, recs) in bucket_records {
        let canonical: String = recs
            .iter()
            .map(|r| {
                format!(
                    "{}|{}|{}|{}",
                    r.actor_id, r.revoked_unix_ms, r.revoked_by, r.reason
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let h = sha256_hex(&canonical);
        concatenated_hashes.push_str(&h);
        buckets.insert(
            c.to_string(),
            MerkleBucketSummary {
                count: recs.len(),
                hash: h,
            },
        );
    }

    let tree_root = sha256_hex(&concatenated_hashes);
    let total_count = buckets.values().map(|b| b.count).sum();

    MerkleTreeSummary {
        count: total_count,
        tree_root,
        buckets,
    }
}

/// GET /revocations/merkle — returns 16-bucket prefix Merkle tree of revocations.
async fn handle_revocations_merkle(State(app): State<AppState>) -> impl IntoResponse {
    match app.storage.list_revocations().await {
        Ok(list) => {
            let tree = compute_merkle_tree(list);
            (StatusCode::OK, Json(json!(tree)))
        }
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

/// GET /revocations/bucket/:prefix — returns records in a specific 1-char prefix bucket ('0'..'f').
async fn handle_revocations_bucket(
    State(app): State<AppState>,
    Path(prefix): Path<String>,
) -> impl IntoResponse {
    let p_char = match prefix.chars().next() {
        Some(c) if c.is_ascii_hexdigit() => c.to_ascii_lowercase(),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_prefix: must be single hex char [0-9a-f]"})),
            );
        }
    };

    match app.storage.list_revocations().await {
        Ok(list) => {
            let filtered: Vec<RevocationRecord> = list
                .into_iter()
                .filter(|r| merkle_bucket_char(&r.actor_id) == p_char)
                .collect();
            (StatusCode::OK, Json(json!({
                "prefix": p_char.to_string(),
                "count": filtered.len(),
                "records": filtered,
            })))
        }
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": e.to_string()})),
        ),
    }
}

#[derive(Deserialize)]
struct ReconcileRequest {
    peer: String,
}

#[derive(Serialize)]
struct ReconcileResponse {
    reconciled: bool,
    divergent: bool,
    differing_buckets: Vec<String>,
    pulled_count: usize,
    pushed_count: usize,
    tree_root: String,
}

async fn reconcile_with_peer(
    app: &AppState,
    peer_url: &str,
) -> Result<ReconcileResponse, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;

    let peer_merkle_url = format!("{}/revocations/merkle", peer_url.trim_end_matches('/'));
    let resp = client.get(&peer_merkle_url).send().await.map_err(|e| format!("peer unreachable: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("peer returned HTTP {}", resp.status()));
    }
    let peer_tree = resp.json::<MerkleTreeSummary>().await.map_err(|e| format!("invalid peer response: {}", e))?;

    let local_list = app.storage.list_revocations().await.map_err(|e| e.to_string())?;
    let local_tree = compute_merkle_tree(local_list.clone());

    if local_tree.tree_root == peer_tree.tree_root {
        return Ok(ReconcileResponse {
            reconciled: true,
            divergent: false,
            differing_buckets: Vec::new(),
            pulled_count: 0,
            pushed_count: 0,
            tree_root: local_tree.tree_root,
        });
    }

    let mut differing = Vec::new();
    for c in "0123456789abcdef".chars() {
        let key = c.to_string();
        let local_hash = local_tree.buckets.get(&key).map(|b| &b.hash);
        let peer_hash = peer_tree.buckets.get(&key).map(|b| &b.hash);
        if local_hash != peer_hash {
            differing.push(key);
        }
    }

    let mut pulled_count = 0usize;
    let mut pushed_count = 0usize;

    for prefix in &differing {
        let bucket_url = format!("{}/revocations/bucket/{}", peer_url.trim_end_matches('/'), prefix);
        if let Ok(b_resp) = client.get(&bucket_url).send().await {
            if b_resp.status().is_success() {
                if let Ok(data) = b_resp.json::<serde_json::Value>().await {
                    if let Some(records) = data.get("records").and_then(|v| v.as_array()) {
                        for item in records {
                            if let Ok(rec) = serde_json::from_value::<RevocationRecord>(item.clone()) {
                                match app.storage.check_revocation(&rec.actor_id).await {
                                    Ok(Some(existing)) if existing.revoked_unix_ms >= rec.revoked_unix_ms => {}
                                    _ => {
                                        let basis = json!({"agent_id": rec.actor_id, "revoked_by": rec.revoked_by, "why": rec.reason, "from_peer": true});
                                        if app.storage.store_revocation(rec).await.is_ok() {
                                            pulled_count += 1;
                                            let _ = record_event(app, "revoked".to_string(), "", "", basis).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let p_char = prefix.chars().next().unwrap_or('0');
        for local_rec in &local_list {
            if merkle_bucket_char(&local_rec.actor_id) == p_char {
                let origin = hex::encode(app.keys.vk.to_bytes());
                let mut msg = GossipRevocation {
                    actor_id: local_rec.actor_id.clone(),
                    reason: local_rec.reason.clone(),
                    revoked_unix_ms: local_rec.revoked_unix_ms,
                    revoked_by: local_rec.revoked_by.clone(),
                    origin: origin.clone(),
                    signature: String::new(),
                };
                let sig = app.keys.sk.sign(gossip_canonical(&msg).as_bytes());
                msg.signature = hex::encode(sig.to_bytes());

                let gossip_url = format!("{}/revocations/gossip", peer_url.trim_end_matches('/'));
                if client.post(&gossip_url).json(&msg).send().await.is_ok() {
                    pushed_count += 1;
                }
            }
        }
    }

    let new_list = app.storage.list_revocations().await.map_err(|e| e.to_string())?;
    let new_tree = compute_merkle_tree(new_list);

    Ok(ReconcileResponse {
        reconciled: true,
        divergent: true,
        differing_buckets: differing,
        pulled_count,
        pushed_count,
        tree_root: new_tree.tree_root,
    })
}

/// POST /revocations/reconcile — trigger divergence reconciliation against a peer.
async fn handle_reconcile(
    State(app): State<AppState>,
    Json(req): Json<ReconcileRequest>,
) -> impl IntoResponse {
    match reconcile_with_peer(&app, &req.peer).await {
        Ok(resp) => (StatusCode::OK, Json(json!(resp))),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": e})),
        ),
    }
}

// ── POST /tenant/:tenant_id/policies ────────────────────────────────────────

#[derive(Deserialize)]
struct StoreTenantPolicyRequest {
    tool: String,
    action: String,
    script: String,
    policy_version: Option<String>,
    min_approvals: Option<i64>,
    min_justification_length: Option<i64>,
    approvers: Option<Vec<String>>,
    amount_param: Option<String>,
}

async fn handle_store_tenant_policy(
    State(app): State<AppState>,
    Path(tenant_id): Path<String>,
    Json(req): Json<StoreTenantPolicyRequest>,
) -> impl IntoResponse {
    let policy_id = format!("tpol_{}", &sha256_hex(&format!("{}{}{}{}", tenant_id, req.tool, req.action, now_unix_ms()))[..16]);
    let approvers = req.approvers.clone().unwrap_or_default();
    if req.min_approvals.unwrap_or(0) > distinct(&approvers) {
        return (StatusCode::BAD_REQUEST, Json(StorePolicyResponse { policy_id: "error: list at least as many approvers as approvals are required".to_string(), active: false, signature: String::new() }));
    }
    let sig = app.keys.sign_decision(&policy_message(Some(&tenant_id), &req.tool, &req.action, &req.script, req.min_approvals.unwrap_or(0), req.min_justification_length.unwrap_or(0), &approvers, req.amount_param.as_deref()));
    let rec = PolicyRecord {
        policy_id: policy_id.clone(),
        tool: req.tool,
        action: req.action,
        script: req.script,
        policy_version: req.policy_version.unwrap_or_else(|| "v1".to_string()),
        created_unix_ms: now_unix_ms(),
        active: true,
        signature: Some(sig.clone()),
        min_approvals: req.min_approvals.unwrap_or(0),
        min_justification_length: req.min_justification_length.unwrap_or(0),
        approvers,
        amount_param: req.amount_param,
    };
    match app.storage.store_tenant_policy(&tenant_id, rec).await {
        Ok(()) => (StatusCode::OK, Json(StorePolicyResponse { policy_id, active: true, signature: sig })),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(StorePolicyResponse { policy_id: format!("error: {}", e), active: false, signature: String::new() })),
    }
}

// ── GET/PUT /config/rate-limit ───────────────────────────────────────────────

#[derive(Serialize, Deserialize, Clone)]
struct RateLimitConfigResponse {
    max_requests: i64,
    window_ms: i64,
    enabled: bool,
}

async fn handle_get_rate_limit(State(app): State<AppState>) -> impl IntoResponse {
    let rl = app.rate_limit.read().unwrap();
    (
        StatusCode::OK,
        Json(RateLimitConfigResponse {
            max_requests: rl.max_requests,
            window_ms: rl.window_ms,
            enabled: rl.enabled,
        }),
    )
}

#[derive(Deserialize)]
struct UpdateRateLimitRequest {
    max_requests: Option<i64>,
    window_ms: Option<i64>,
    enabled: Option<bool>,
}

// Updates the shared rate limit config in-place via RwLock write.
async fn handle_update_rate_limit(
    State(app): State<AppState>,
    Json(req): Json<UpdateRateLimitRequest>,
) -> impl IntoResponse {
    {
        let mut rl = app.rate_limit.write().unwrap();
        if let Some(max) = req.max_requests {
            rl.max_requests = max;
        }
        if let Some(window) = req.window_ms {
            rl.window_ms = window;
        }
        if let Some(enabled) = req.enabled {
            rl.enabled = enabled;
        }
    }
    let rl = app.rate_limit.read().unwrap();
    (
        StatusCode::OK,
        Json(RateLimitConfigResponse {
            max_requests: rl.max_requests,
            window_ms: rl.window_ms,
            enabled: rl.enabled,
        }),
    )
}

// ── POST /policies/load-file ────────────────────────────────────────────────
//
// Load policies from a YAML file. The file format is:
//
// policies:
//   - tool: send_email
//     action: send
//     script: |
//       harmony(1e-12)
//       bind_authority(...)
//       residual()
//   - tool: delete_file
//     action: delete
//     script: |
//       harmony(1e-12)
//       bind_authority(...)
//       residual()
//
// tenant_policies:
//   acme-corp:
//     - tool: send_email
//       action: send
//       script: |
//         harmony(1e-12)
//         residual()

#[derive(Deserialize)]
struct LoadPolicyFileRequest {
    file_path: String,
}

#[derive(Deserialize)]
struct YamlPolicyFile {
    policies: Option<Vec<YamlPolicyEntry>>,
    tenant_policies: Option<std::collections::HashMap<String, Vec<YamlPolicyEntry>>>,
}

#[derive(Deserialize)]
struct YamlPolicyEntry {
    tool: String,
    action: String,
    script: String,
    policy_version: Option<String>,
    amount_param: Option<String>,
}

async fn handle_load_policy_file(
    State(app): State<AppState>,
    Json(req): Json<LoadPolicyFileRequest>,
) -> impl IntoResponse {
    // Read the file
    let content = match std::fs::read_to_string(&req.file_path) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("failed to read file: {}", e), "loaded": 0})),
            )
        }
    };

    // Parse as YAML (we accept JSON too since YAML is a superset)
    let parsed: YamlPolicyFile = match serde_json::from_str(&content)
        .or_else(|_| serde_yaml::from_str(&content))
    {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("failed to parse: {}", e), "loaded": 0})),
            )
        }
    };

    let mut loaded = 0i64;
    let mut errors: Vec<String> = Vec::new();

    // Load global policies
    if let Some(policies) = parsed.policies {
        for entry in policies {
            let policy_id = format!("pol_{}", &sha256_hex(&format!("{}{}{}{}", entry.tool, entry.action, entry.script, now_unix_ms()))[..16]);
            let sig = app.keys.sign_decision(&policy_message(None, &entry.tool, &entry.action, &entry.script, 0, 0, &[], entry.amount_param.as_deref()));
            let rec = PolicyRecord {
                policy_id: policy_id.clone(),
                tool: entry.tool.clone(),
                action: entry.action.clone(),
                script: entry.script.clone(),
                policy_version: entry.policy_version.unwrap_or_else(|| "v1".to_string()),
                created_unix_ms: now_unix_ms(),
                active: true,
                signature: Some(sig),
                min_approvals: 0,
                min_justification_length: 0,
                approvers: Vec::new(),
                amount_param: entry.amount_param.clone(),
            };
            match app.storage.store_policy(rec).await {
                Ok(()) => loaded += 1,
                Err(e) => errors.push(format!("{} {}: {}", entry.tool, entry.action, e)),
            }
        }
    }

    // Load tenant policies
    if let Some(tenant_policies) = parsed.tenant_policies {
        for (tenant_id, policies) in tenant_policies {
            for entry in policies {
                let policy_id = format!("tpol_{}", &sha256_hex(&format!("{}{}{}{}{}", tenant_id, entry.tool, entry.action, entry.script, now_unix_ms()))[..16]);
                let sig = app.keys.sign_decision(&policy_message(Some(&tenant_id), &entry.tool, &entry.action, &entry.script, 0, 0, &[], entry.amount_param.as_deref()));
                let rec = PolicyRecord {
                    policy_id: policy_id.clone(),
                    tool: entry.tool.clone(),
                    action: entry.action.clone(),
                    script: entry.script.clone(),
                    policy_version: entry.policy_version.unwrap_or_else(|| "v1".to_string()),
                    created_unix_ms: now_unix_ms(),
                    active: true,
                    signature: Some(sig),
                    min_approvals: 0,
                    min_justification_length: 0,
                    approvers: Vec::new(),
                    amount_param: entry.amount_param.clone(),
                };
                match app.storage.store_tenant_policy(&tenant_id, rec).await {
                    Ok(()) => loaded += 1,
                    Err(e) => errors.push(format!("tenant {} {} {}: {}", tenant_id, entry.tool, entry.action, e)),
                }
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "loaded": loaded,
            "errors": errors,
        })),
    )
}

// ── POST /approve/:token_id ────────────────────────────────────────────────

#[derive(Deserialize)]
struct ApproveRequest {
    approver_id: String,
}

#[derive(Serialize)]
#[allow(dead_code)]
struct ApproveResponse {
    approved: bool,
    token_id: String,
    approval_count: i64,
}

/// POST /approve/:token_id. Approvals and refused approvals go into the log.
async fn handle_approve(
    State(app): State<AppState>,
    Path(token_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ApproveRequest>,
) -> (StatusCode, Json<Value>) {
    let (token, claimed) = (token_id.clone(), req.approver_id.clone());
    let (status, body) = decide_approve(State(app.clone()), Path(token_id), headers, Json(req)).await;
    if status != StatusCode::OK {
        let reason = format!("approval_refused: {}", body.0["error"].as_str().unwrap_or(""));
        record_refusal_event(&app, reason, "", "", json!({"agent_id": claimed, "token_id": token})).await;
    }
    (status, body)
}

async fn decide_approve(
    State(app): State<AppState>,
    Path(token_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ApproveRequest>,
) -> (StatusCode, Json<Value>) {
    // JWT verification — if configured, verify the approver's identity
    let verified_approver = if app.jwt_config.is_some() {
        match extract_agent_id(&headers, &app.jwt_config, &req.approver_id).await {
            Ok(id) => Some(id),
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("approver_identity_verification_failed: {}", e)})),
                );
            }
        }
    } else {
        None
    };
    let approver_id = verified_approver.unwrap_or_else(|| req.approver_id.clone());
    // Verify the token exists
    let token = match app.storage.get_token(&token_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "token_not_found", "token_id": token_id})),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("storage_error: {}", e)})),
            );
        }
    };

    // Check token isn't consumed
    if token.consumed {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "token_already_consumed", "token_id": token_id})),
        );
    }

    // Nobody approves their own request: not the holder of the token, nor any
    // agent it was delegated from. A chain that cannot be read approves nothing.
    let mut link = Some(token.clone());
    let mut remaining = app.max_delegation_depth.max(8);
    while let Some(current) = link {
        if current.granted_to == approver_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "self_approval_not_allowed", "token_id": token_id})),
            );
        }
        link = match current.parent_token_id {
            None => None,
            Some(parent_id) => {
                let found = if remaining > 0 {
                    app.storage.get_token(&parent_id).await.ok().flatten()
                } else {
                    None
                };
                remaining -= 1;
                match found {
                    Some(parent) => Some(parent),
                    None => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": "delegation_chain_unverifiable", "token_id": token_id})),
                        );
                    }
                }
            }
        };
    }

    // Where approvals are required, only those the policy named when the request was approved may give them.
    if token.min_approvals > 0 {
        match signed_basis_of(&app, &token).await {
            Ok((_, basis)) if listed_approvers(&basis).contains(&approver_id) => {}
            Ok(_) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "approver_not_listed", "token_id": token_id})),
                );
            }
            Err((status, reason)) => {
                return (status, Json(json!({"error": reason, "token_id": token_id})));
            }
        }
    }

    // A revoked identity approves nothing.
    match check_revocation_with_quorum(&app, &approver_id).await {
        QuorumOutcome::Revoked(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "approver_revoked", "token_id": token_id})),
            );
        }
        QuorumOutcome::ConfirmedClean => {}
        QuorumOutcome::PartitionFailure(e) => {
            if app.partition_fail_closed {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error": "approver_revocation_check_unavailable", "detail": e})),
                );
            }
            log_event("warn", "approver_revocation_check_fail_open", json!({"error": e}));
        }
    }

    // Sign the approval with the gate's key (approvals are gate-signed)
    let approval_sig = app.keys.sign_decision(&format!("approve:{}:{}", token_id, approver_id));

    let rec = ApprovalRecord {
        token_id: token_id.clone(),
        approver_id: approver_id.clone(),
        approved_unix_ms: now_unix_ms(),
        signature: approval_sig,
    };

    // recorded first: an approval that is not in the log does not count
    let basis = json!({"agent_id": approver_id, "token_id": token_id});
    if record_event(&app, "approval_recorded".to_string(), &token.tool, &token.action, basis).await.is_err()
        && app.partition_fail_closed {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "approval_not_recorded"})));
    }

    match app.storage.store_approval(rec).await {
        Ok(()) => {
            let count = app.storage.count_approvals(&token_id).await.unwrap_or(0);
            (
                StatusCode::OK,
                Json(json!({
                    "approved": true,
                    "token_id": token_id,
                    "approval_count": count,
                    "min_approvals": token.min_approvals,
                })),
            )
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("store_failed: {}", e)})),
        ),
    }
}

// ── Tool health / circuit breaker endpoints ─────────────────────────────────
//
// The gate authorizes tool calls but does not execute them — it cannot observe
// downstream failures itself. Callers report execution outcomes via
/// How long after a run its outcome may be reported.
const RUN_REPORT_WINDOW_MS: i64 = 600_000;
/// Unreported runs remembered for one agent and tool.
const MAX_UNREPORTED_RUNS: usize = 1000;

// POST /tool-health/report. After DGV_CIRCUIT_BREAKER_THRESHOLD consecutive
// failures (default 5), the circuit opens and /govern denies new proposals for
// that tool until DGV_CIRCUIT_BREAKER_COOLDOWN_MS (default 30s) elapses.

#[derive(Deserialize)]
struct ToolHealthReport {
    tool: String,
    success: bool,
    /// Optional detail — e.g. downstream error message, recorded in evidence
    detail: Option<String>,
}

async fn handle_tool_health_report(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ToolHealthReport>,
) -> impl IntoResponse {
    // With logins configured, an agent reports only on runs it has just made,
    // one report for each: otherwise anyone could block a tool for everyone.
    if let Some(ref config) = app.jwt_config {
        let agent = match verify_jwt(&headers, config).await {
            Ok((agent, _)) => agent,
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("identity_verification_failed: {}", e)})),
                );
            }
        };
        let now = now_unix_ms();
        let run_used = app.tool_runs.lock().unwrap().get_mut(&(agent, req.tool.clone())).and_then(|times| {
            times.retain(|t| now - *t <= RUN_REPORT_WINDOW_MS);
            times.pop()
        });
        if run_used.is_none() {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "no_run_to_report", "tool": req.tool})));
        }
    }

    let cb_threshold: u32 = std::env::var("DGV_CIRCUIT_BREAKER_THRESHOLD")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(5);

    // count on top of what is stored
    let _ = refresh_circuit(&app, &req.tool).await;
    let (circuit_open, failures) = {
        let mut health_map = app.tool_health.lock().unwrap();
        let health = health_map.entry(req.tool.clone()).or_insert_with(ToolHealth::new);
        if req.success {
            health.record_success();
        } else {
            health.record_failure(cb_threshold);
        }
        (health.circuit_open, health.consecutive_failures)
    };
    save_circuit(&app, &req.tool).await;
    (
        StatusCode::OK,
        Json(json!({
            "tool": req.tool,
            "circuit_open": circuit_open,
            "consecutive_failures": failures,
        })),
    )
}

/// Whether a tool is closed right now. It reopens for a trial when the cooldown has passed.
fn tool_is_closed(app: &AppState, tool: &str) -> bool {
    if std::env::var("DGV_CIRCUIT_BREAKER_DISABLED").is_ok_and(|v| v == "1" || v == "true") {
        return false;
    }
    let cooldown_ms: i64 = std::env::var("DGV_CIRCUIT_BREAKER_COOLDOWN_MS")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(30_000);
    app.tool_health.lock().unwrap().get(tool).is_some_and(|h| h.circuit_open && !h.should_half_open(cooldown_ms))
}

/// Take the stored state of a tool's circuit breaker: another gate on the same database may have changed it.
async fn refresh_circuit(app: &AppState, tool: &str) -> Result<(), StorageError> {
    let stored = app.storage.list_tool_circuits().await?.into_iter().find(|c| c.tool == tool);
    if let Some(c) = stored {
        app.tool_health.lock().unwrap().insert(c.tool, ToolHealth {
            consecutive_failures: u32::try_from(c.consecutive_failures).unwrap_or(u32::MAX),
            opened_at_ms: c.opened_at_ms,
            circuit_open: c.circuit_open,
        });
    }
    Ok(())
}

/// Keep a tool's circuit breaker, so that a restart does not forget it.
async fn save_circuit(app: &AppState, tool: &str) {
    let state = app.tool_health.lock().unwrap().get(tool).cloned();
    let Some(health) = state else { return };
    let record = dgv_storage::ToolCircuitRecord {
        tool: tool.to_string(),
        consecutive_failures: i64::from(health.consecutive_failures),
        opened_at_ms: health.opened_at_ms,
        circuit_open: health.circuit_open,
    };
    if let Err(e) = app.storage.save_tool_circuit(record).await {
        log_event("error", "circuit_not_saved", json!({"tool": tool, "error": e.to_string()}));
    }
}

/// GET /tool-health — circuit breaker state for all tracked tools
async fn handle_tool_health(State(app): State<AppState>) -> impl IntoResponse {
    let health_map = app.tool_health.lock().unwrap();
    let tools: serde_json::Map<String, serde_json::Value> = health_map
        .iter()
        .map(|(tool, h)| {
            (tool.clone(), json!({
                "circuit_open": h.circuit_open,
                "consecutive_failures": h.consecutive_failures,
                "opened_at_ms": h.opened_at_ms,
            }))
        })
        .collect();
    (StatusCode::OK, Json(json!({ "tools": tools })))
}

/// POST /tool-health/reset/:tool — manually reset a circuit (admin)
async fn handle_tool_health_reset(
    State(app): State<AppState>,
    Path(tool): Path<String>,
) -> impl IntoResponse {
    if let Some(h) = app.tool_health.lock().unwrap().get_mut(&tool) {
        h.record_success();
    }
    save_circuit(&app, &tool).await;
    (StatusCode::OK, Json(json!({"tool": tool, "circuit_open": false})))
}

// ── Agent keys (admin-provisioned Ed25519 keys, used by delegation) ──────────

#[derive(Deserialize)]
struct RegisterAgentKeyRequest {
    agent_id: String,
    /// hex-encoded Ed25519 public key (64 hex chars = 32 bytes)
    public_key_hex: String,
}

async fn handle_register_agent_key(
    State(app): State<AppState>,
    Json(req): Json<RegisterAgentKeyRequest>,
) -> impl IntoResponse {
    // Validate the public key parses as Ed25519
    let key_bytes = match hex::decode(&req.public_key_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_public_key: expected 64 hex chars (32 bytes)"})),
            );
        }
    };
    if ed25519_dalek::VerifyingKey::from_bytes(&key_bytes.try_into().unwrap()).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_public_key: not a valid Ed25519 key"})),
        );
    }

    let rec = AgentKeyRecord {
        agent_id: req.agent_id.clone(),
        public_key_hex: req.public_key_hex.clone(),
        registered_unix_ms: now_unix_ms(),
        active: true,
    };
    match app.storage.register_agent_key(rec).await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({"registered": true, "agent_id": req.agent_id})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("store_failed: {}", e)})),
        ),
    }
}

/// GET /agents/keys/:agent_id — public key lookup in the trusted registry.
async fn handle_get_agent_key(
    State(app): State<AppState>,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    match app.storage.get_agent_key(&agent_id).await {
        Ok(Some(k)) => (
            StatusCode::OK,
            Json(json!({
                "agent_id": k.agent_id,
                "public_key_hex": k.public_key_hex,
                "registered_unix_ms": k.registered_unix_ms,
                "active": k.active,
            })),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "agent_key_not_found", "agent_id": agent_id})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        ),
    }
}

async fn handle_deactivate_agent_key(
    State(app): State<AppState>,
    Path(agent_id): Path<String>,
) -> impl IntoResponse {
    match app.storage.deactivate_agent_key(&agent_id).await {
        Ok(()) => (StatusCode::OK, Json(json!({"deactivated": true, "agent_id": agent_id}))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("store_failed: {}", e)})),
        ),
    }
}

/// Canonical string the delegator signs — binds the delegation request.
fn delegate_canonical_string(
    parent_token_id: &str,
    delegator_id: &str,
    delegatee_id: &str,
    params_hash: &str,
    expires_unix_ms: i64,
) -> String {
    format!(
        "dgv-delegate-v1|{}|{}|{}|{}|{}",
        parent_token_id, delegator_id, delegatee_id, params_hash, expires_unix_ms
    )
}

#[derive(Deserialize)]
struct DelegateRequest {
    parent_token_id: String,
    /// Must equal the parent token's granted_to — proven by signature, not claim.
    delegator_id: String,
    delegatee_id: String,
    /// Narrowed params — must be a JSON subset of the parent's params
    /// (omit keys to narrow; values may never be added or changed). Absent =
    /// inherit unchanged.
    params: Option<Value>,
    /// Requested child expiry — must not exceed the parent's expiry.
    expires_unix_ms: Option<i64>,
    /// Delegator's Ed25519 signature (hex) over the canonical delegation string.
    signature: String,
}

/// POST /delegate — mint a strictly-narrower child token from a live parent
/// token. Authority can only decay: same tool+action, params ⊆ parent's,
/// expiry ≤ parent's, approvals inherited, depth bounded. Every delegation is
/// signed by the delegator's registered key and recorded as a receipt-chain
/// DelegationRecord.
async fn handle_delegate(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DelegateRequest>,
) -> impl IntoResponse {
    let now = now_unix_ms();

    // 0. JWT — if configured, the verified sub must equal delegator_id
    if app.jwt_config.is_some() {
        match extract_agent_id(&headers, &app.jwt_config, &req.delegator_id).await {
            Ok(v) if v == req.delegator_id => {}
            Ok(_) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "delegator_mismatch: JWT sub != delegator_id"})),
                );
            }
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("identity_verification_failed: {}", e)})),
                );
            }
        }
    }

    // 1. Parent token must exist, be unconsumed, and unexpired
    let parent = match app.storage.get_token(&req.parent_token_id).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "parent_token_not_found"})),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("storage_error: {}", e)})),
            );
        }
    };
    if parent.consumed {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "parent_token_consumed"})),
        );
    }
    if !dcore::parent_live(parent.expires_unix_ms, now) {
        return (
            StatusCode::GONE,
            Json(json!({"error": "parent_token_expired"})),
        );
    }

    // 2. Delegator must be the parent token's grantee
    if parent.granted_to.is_empty() || parent.granted_to != req.delegator_id {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "delegator_mismatch",
                "granted_to": parent.granted_to,
            })),
        );
    }

    // 3. Depth bound — authority decays with each hop
    let child_depth = match dcore::child_depth(parent.delegation_depth, app.max_delegation_depth) {
        Some(d) => d,
        None => {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "delegation_depth_exceeded",
                "max": app.max_delegation_depth,
                "parent_depth": parent.delegation_depth,
            })),
        );
        }
    };

    // 4. Recover the parent's raw params for the subset check
    let parent_decision = match app.storage.get_decision_by_hash(&parent.decision_hash).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "parent_params_unavailable"})),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("storage_error: {}", e)})),
            );
        }
    };
    let replay: Value = serde_json::from_str(&parent_decision.replay_inputs)
        .unwrap_or(json!({}));
    let parent_params = replay.get("params").cloned().unwrap_or(json!({}));
    if compute_params_hash(&parent_params) != parent.params_hash {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "parent_params_unavailable"})),
        );
    }

    // 5. Child params must be a subset of the parent's — never wider
    let child_params = req.params.clone().unwrap_or_else(|| parent_params.clone());
    if !json_subset(&child_params, &parent_params) || !keeps_every_detail(&child_params, &parent_params) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "params_not_narrower"})),
        );
    }
    let child_params_hash = compute_params_hash(&child_params);

    // 6. Child expiry can only tighten the parent's
    let child_expiry = match dcore::child_expiry(parent.expires_unix_ms, req.expires_unix_ms, now) {
        dcore::Expiry::Ok(e) => e,
        dcore::Expiry::ExceedsParent => {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "expiry_exceeds_parent",
                "parent_expires_unix_ms": parent.expires_unix_ms,
            })),
        );
        }
        dcore::Expiry::InPast => {
        return (
            StatusCode::GONE,
            Json(json!({"error": "child_expiry_in_past"})),
        );
        }
    };

    // 7. Delegator must hold a registered, active key — verify the signature
    let delegator_key = match app.storage.get_agent_key(&req.delegator_id).await {
        Ok(Some(k)) if k.active => k,
        Ok(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "unregistered_delegator", "delegator_id": req.delegator_id})),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("storage_error: {}", e)})),
            );
        }
    };
    let canonical = delegate_canonical_string(
        &req.parent_token_id, &req.delegator_id, &req.delegatee_id,
        &child_params_hash, child_expiry,
    );
    let sig_ok = hex::decode(&delegator_key.public_key_hex)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
        .zip(hex::decode(&req.signature).ok()
            .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
            .map(|b| ed25519_dalek::Signature::from_bytes(&b)))
        .map_or(false, |(vk, sig)| {
            vk.verify(canonical.as_bytes(), &sig).is_ok()
        });
    if !sig_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid_delegation_signature"})),
        );
    }

    // 8. Revocation checks — delegator and delegatee (partition policy applies)
    for (actor, kind) in [(&req.delegator_id, "delegator"), (&req.delegatee_id, "delegatee")] {
        match check_revocation_with_quorum(&app, actor).await {
            QuorumOutcome::Revoked(_) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": format!("{}_revoked", kind), "actor_id": actor})),
                );
            }
            QuorumOutcome::ConfirmedClean => {}
            QuorumOutcome::PartitionFailure(e) => {
                if app.partition_fail_closed {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"error": "revocation_check_unavailable", "detail": e})),
                    );
                }
                log_event("warn", "delegate_revocation_check_fail_open",
                    json!({"actor": actor, "error": e}));
            }
        }
    }

    // Delegating hands the authority on: the parent token is used up here, so
    // one approval never runs twice.
    if let Err(e) = app.storage.mark_token_consumed(&req.parent_token_id, now).await {
        return match e {
            StorageError::Conflict => (StatusCode::FORBIDDEN, Json(json!({"error": "parent_token_consumed"}))),
            other => {
                log_event("error", "delegation_not_recorded", json!({"error": other.to_string()}));
                (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "delegation_not_recorded"})))
            }
        };
    }

    // 9. Mint the child token — same tool+action, narrowed params/expiry,
    //    approvals inherited (never reduced)
    let delegation_id = format!("dlg_{}", &sha256_hex(&format!(
        "{}{}{}", req.parent_token_id, req.delegatee_id, now))[..16]);
    let child_token_id = format!("tok_{}", &sha256_hex(&format!(
        "{}{}", delegation_id, child_params_hash))[..16]);
    // the token's own id keeps two delegations from ever sharing a decision hash
    let child_request_id = format!("deleg:{}:{}", child_token_id, parent.request_id);
    let child_reasons = vec!["delegated".to_string()];
    // hashed like every other decision, so that the exported log verifies and replays
    let child_decision_hash = compute_decision_hash(
        &child_request_id, "ALLOW", &child_reasons, &parent.tool, &parent.action, &child_params,
    );
    let child_sig = app.keys.sign_decision(&child_decision_hash);

    let child = TokenRecord {
        token_id: child_token_id.clone(),
        request_id: child_request_id.clone(),
        tool: parent.tool.clone(),
        action: parent.action.clone(),
        params_hash: child_params_hash.clone(),
        expires_unix_ms: child_expiry,
        consumed: false,
        consumed_unix_ms: None,
        decision_hash: child_decision_hash.clone(),
        signature: child_sig.clone(),
        created_unix_ms: now,
        min_approvals: parent.min_approvals,
        granted_to: req.delegatee_id.clone(),
        parent_token_id: Some(req.parent_token_id.clone()),
        delegation_depth: child_depth,
    };
    let drec = DelegationRecord {
        delegation_id: delegation_id.clone(),
        parent_token_id: req.parent_token_id.clone(),
        child_token_id: child_token_id.clone(),
        delegator_id: req.delegator_id.clone(),
        delegatee_id: req.delegatee_id.clone(),
        signature: req.signature.clone(),
        created_unix_ms: now,
    };
    // Persist a decision record for the delegated grant — makes the child
    // token's params recoverable for further delegation and keeps the grant
    // auditable as a governance event.
    let child_run_id = unique_run_id();
    let basis = json!({
        "stage": "delegation",
        "agent_id": req.delegatee_id,
        "delegator_id": req.delegator_id,
        "parent_token_id": req.parent_token_id,
        "child_token_id": child_token_id,
        "expires_unix_ms": child_expiry,
    });
    let child_inputs = with_basis(&app.keys, &child_decision_hash, basis, json!({
        "tool": parent.tool,
        "action": parent.action,
        "params": child_params,
        "agent_id": req.delegatee_id,
        "workflow": "delegation",
        "delegated_from": req.parent_token_id,
    }));
    if let Err(e) = app.storage.store_decision(DecisionRecord {
        run_id: child_run_id,
        request_id: child_request_id.clone(),
        decision_hash: child_decision_hash.clone(),
        gate_state: "ALLOW".to_string(),
        reason_codes: serde_json::to_string(&child_reasons).unwrap_or_default(),
        replay_inputs: child_inputs.to_string(),
        signature: child_sig.clone(),
        created_unix_ms: now,
        parent_decision_hash: None, // set authoritatively by store_decision itself
    }).await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": format!("store_failed: {}", e)})),
        );
    }
    if let Err(e) = app.storage.store_delegation(drec).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("store_failed: {}", e)})),
        );
    }
    // last, so that no usable token exists without its records
    if let Err(e) = app.storage.store_token(child).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("store_failed: {}", e)})),
        );
    }
    log_event("info", "delegation_issued", json!({
        "delegation_id": delegation_id,
        "delegator": req.delegator_id,
        "delegatee": req.delegatee_id,
        "depth": child_depth,
    }));
    (
        StatusCode::OK,
        Json(json!({
            "delegated": true,
            "delegation_id": delegation_id,
            "parent_token_id": req.parent_token_id,
            "child_token_id": child_token_id,
            "delegation_depth": child_depth,
            "tool": parent.tool,
            "action": parent.action,
            "expires_unix_ms": child_expiry,
            "gate_signature": child_sig,
            "verifying_key": hex::encode(app.keys.vk.to_bytes()),
        })),
    )
}

/// GET /delegations/:token_id — walk the delegation chain upward, returning
/// the lineage root→...→this token. Audit endpoint.
async fn handle_delegation_chain(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> impl IntoResponse {
    let mut chain = Vec::new();
    let mut cursor = token_id.clone();
    for _ in 0..8 {
        match app.storage.get_delegation(&cursor).await {
            Ok(Some(d)) => {
                cursor = d.parent_token_id.clone();
                chain.push(d);
            }
            Ok(None) => break,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": format!("storage_error: {}", e)})),
                )
                    .into_response();
            }
        }
    }
    chain.reverse();
    // those who handed this authority on, or were handed it
    let parties: Vec<&str> =
        chain.iter().flat_map(|d| [d.delegator_id.as_str(), d.delegatee_id.as_str()]).collect();
    if let Err(refused) = check_read_access(&app, &headers, &parties).await {
        return refused;
    }
    (
        StatusCode::OK,
        Json(json!({"token_id": token_id, "chain": chain, "depth": chain.len()})),
    )
        .into_response()
}

// ── GET /policies/:tool/:action/versions — policy version history ────────────

/// Rules are for those who run the gate: the export or admin key.
async fn handle_policy_versions(
    State(app): State<AppState>,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
) -> axum::response::Response {
    if let Err(refused) = check_export_access(&app, &headers) {
        return refused;
    }
    handle_policy_versions_answer(State(app), Path(path)).await.into_response()
}

async fn handle_policy_versions_answer(
    State(app): State<AppState>,
    Path((tool, action)): Path<(String, String)>,
) -> impl IntoResponse {
    match app.storage.list_policy_versions(&tool, &action).await {
        Ok(versions) => (
            StatusCode::OK,
            Json(json!({
                "tool": tool,
                "action": action,
                "versions": versions,
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        ),
    }
}

// ── POST /policies/:policy_id/rollback — reactivate a previous version ───────

async fn handle_policy_rollback(
    State(app): State<AppState>,
    Path(policy_id): Path<String>,
) -> impl IntoResponse {
    match app.storage.reactivate_policy(&policy_id).await {
        Ok(()) => {
            log_event("info", "policy_rollback", json!({"policy_id": policy_id}));
            (
                StatusCode::OK,
                Json(json!({"rolled_back": true, "policy_id": policy_id})),
            )
        }
        Err(StorageError::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "policy_not_found", "policy_id": policy_id})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        ),
    }
}

// ── GET /.well-known/dgv — public discovery document ────────────────────────
// Versioned bootstrap metadata for CLI/agent enrollment: what this gate
// speaks, where the endpoints are, which auth modes are live. No credentials,
// no policy content — safe to serve unauthenticated (like Blue's
// /.well-known/metaharness).

async fn handle_well_known(State(app): State<AppState>) -> impl IntoResponse {
    let jwt_mode = match &app.jwt_config {
        Some(c) if c.jwks_url.is_some() => "jwks",
        Some(c) if c.public_key_pem.is_some() => "rs256",
        Some(_) => "hs256",
        None => "disabled",
    };
    Json(json!({
        "service": "dgv-gate",
        "contract_version": 1,
        "gate_version": GATE_VERSION,
        "source_sha256": env!("DGV_SOURCE_SHA256"),
        "auth": {
            "jwt_mode": jwt_mode,
            "admin_key_required": app.admin_key.is_some(),
        },
        "endpoints": {
            "govern": "/govern",
            "execute": "/execute",
            "verify": "/verify/:run_id",
            "governance_revision": "/governance/revision",
            "evidence_artifacts": "/evidence/artifacts",
            "health": "/health",
            "metrics": "/metrics",
        },
        "capabilities": {
            "delegation": "dgv-delegate-v1",
            "quorum": !app.quorum_peers.is_empty(),
            "quorum_size": app.quorum_size,
            "merkle_anti_entropy": true,
            "partition_policy": if app.partition_fail_closed { "fail_closed" } else { "fail_open" },
            "evidence_registry": true,
        },
        "generated_unix_ms": now_unix_ms(),
    }))
}

// ── GET /governance/revision — desired-state digest for drift detection ─────
// Canonical digest over every active policy (tool|action|version|signature)
// combined with the revocation set digest. Clients cache the applied revision
// and compare — `dgv verify` exits non-zero on drift.

async fn handle_governance_revision(State(app): State<AppState>) -> impl IntoResponse {
    let policies = match app.storage.list_active_policies().await {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": format!("storage_error: {}", e)})),
            )
                .into_response()
        }
    };
    let revocations = app.storage.list_revocations().await.unwrap_or_default();

    let mut lines: Vec<String> = policies
        .iter()
        .map(|p| {
            format!(
                "{}|{}|{}|{}|{}",
                p.policy_id,
                p.tool,
                p.action,
                p.policy_version,
                p.signature.as_deref().unwrap_or("")
            )
        })
        .collect();
    lines.sort();
    let policies_digest = sha256_hex(&lines.join("\n"));

    let mut rlines: Vec<String> = revocations
        .iter()
        .map(|r| format!("{}|{}|{}", r.actor_id, r.reason, r.revoked_unix_ms))
        .collect();
    rlines.sort();
    let revocations_digest = sha256_hex(&rlines.join("\n"));

    let revision = sha256_hex(&format!("{}|{}", policies_digest, revocations_digest));

    Json(json!({
        "revision": revision,
        "policies_digest": policies_digest,
        "revocations_digest": revocations_digest,
        "active_policies": policies.len(),
        "revocations": revocations.len(),
        "contract_version": 1,
        "generated_unix_ms": now_unix_ms(),
    }))
    .into_response()
}

// ── POST /evidence/artifacts — hash-verified artifact registration ───────────
// Content-addressed evidence registry. The blob lives in client storage
// (content_ref: "s3://…", "file://…"); for small artifacts a base64 inline
// payload is accepted and its sha256 is verified against the declared digest.
// registered_by binds to the verified JWT subject when JWT auth is enabled.

#[derive(Deserialize)]
struct EvidenceRegisterRequest {
    artifact_id: Option<String>,
    sha256: String,
    size_bytes: Option<i64>,
    content_ref: Option<String>,
    content_b64: Option<String>,
    metadata: Option<Value>,
    registered_by: Option<String>,
}

const MAX_INLINE_ARTIFACT_BYTES: usize = 262_144;

async fn handle_register_evidence(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EvidenceRegisterRequest>,
) -> impl IntoResponse {
    use base64::Engine;
    let run_id = unique_run_id();

    // Identity: with logins configured, an artifact is registered under the
    // signed-in agent and no other name.
    let registered_by = if app.jwt_config.is_some() {
        match extract_agent_id(&headers, &app.jwt_config, "").await {
            Ok(verified) => {
                if req.registered_by.as_deref().is_some_and(|claimed| claimed != verified) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({"error": "registered_by_mismatch", "run_id": run_id})),
                    )
                        .into_response();
                }
                verified
            }
            Err(e) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": format!("identity_verification_failed: {}", e), "run_id": run_id})),
                )
                    .into_response();
            }
        }
    } else {
        req.registered_by.clone().unwrap_or_else(|| "anonymous".to_string())
    };

    let mut verified = false;
    let mut size_bytes = req.size_bytes.unwrap_or(0);
    if let Some(ref b64) = req.content_b64 {
        match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(bytes) => {
                if bytes.len() > MAX_INLINE_ARTIFACT_BYTES {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(json!({"error": "inline_artifact_too_large", "max_bytes": MAX_INLINE_ARTIFACT_BYTES})),
                    )
                        .into_response();
                }
                let actual = {
                    let mut h = Sha256::new();
                    h.update(&bytes);
                    hex::encode(h.finalize())
                };
                if actual != req.sha256.to_lowercase() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "error": "hash_mismatch",
                            "declared_sha256": req.sha256,
                            "actual_sha256": actual,
                        })),
                    )
                        .into_response();
                }
                verified = true;
                size_bytes = bytes.len() as i64;
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid_base64: {}", e)})),
                )
                    .into_response();
            }
        }
    }

    let artifact_id = req
        .artifact_id
        .clone()
        .unwrap_or_else(|| format!("ev-{}", run_id));
    let record = EvidenceArtifactRecord {
        artifact_id: artifact_id.clone(),
        sha256: req.sha256.to_lowercase(),
        size_bytes,
        content_ref: req.content_ref.clone().or(if req.content_b64.is_some() {
            Some("inline".to_string())
        } else {
            None
        }),
        content_b64: req.content_b64.clone(),
        verified,
        metadata: req.metadata.as_ref().map(|m| m.to_string()),
        registered_by,
        registered_unix_ms: now_unix_ms(),
    };
    match app.storage.insert_evidence_artifact(record).await {
        Err(StorageError::Conflict) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "artifact_already_registered", "artifact_id": artifact_id})),
        )
            .into_response(),
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!({
                "artifact_id": artifact_id,
                "verified": verified,
                "size_bytes": size_bytes,
                "run_id": run_id,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        )
            .into_response(),
    }
}

/// Referenced evidence (`content_ref` set, no inline bytes) is registered on
/// trust alone — the declared sha256/size are never checked against real
/// content. This endpoint closes that gap for the one case the gate can
/// safely verify itself: an https:// reference it can fetch directly. The
/// gate deliberately never receives or stores the bytes — it streams them
/// once, hashes them, and keeps only the verdict — so this stays cheap and
/// doesn't turn the gate into an artifact store.
const MAX_VERIFY_FETCH_BYTES: usize = 50 * 1024 * 1024;

/// Whether an address is on the public internet. Whoever files a reference chooses where the gate connects, so the
/// gate's own machine, its networks and other special ranges are all refused.
fn is_public_address(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (b & 0xc0) == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b & 0xfe) == 18))
        }
        // global unicast only, without the blocks that are reserved or that carry an IPv4 address inside
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && (s[1] < 0x0200 || s[1] == 0x0db8))
                && s[0] != 0x2002
                && s[0] != 0x3fff
        }
    }
}

/// A client that can reach only the addresses the reference's host was checked to have: no redirects, no proxy, and
/// no second name lookup that could answer differently.
async fn evidence_fetch_client(content_ref: &str) -> Result<(reqwest::Client, reqwest::Url), (StatusCode, String)> {
    let refused = |why: &str| (StatusCode::BAD_REQUEST, why.to_string());
    let url = reqwest::Url::parse(content_ref).map_err(|_| refused("content_ref_not_a_url"))?;
    let host = url.host_str().ok_or_else(|| refused("content_ref_not_a_url"))?.to_string();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port_or_known_default().unwrap_or(443);
    let addresses: Vec<std::net::SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "fetch_failed: the host name was not found".to_string()))?
        .collect();
    if addresses.is_empty() || addresses.iter().any(|a| !is_public_address(a.ip())) {
        return Err(refused("content_ref_address_not_allowed"));
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(&host, &addresses)
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("fetch_unavailable: {}", e)))?;
    Ok((client, url))
}

#[derive(Serialize)]
struct EvidenceVerifyResult {
    artifact_id: String,
    verified: bool,
    declared_sha256: String,
    actual_sha256: String,
    declared_size_bytes: i64,
    actual_size_bytes: i64,
}

async fn handle_verify_evidence(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(artifact_id): Path<String>,
) -> impl IntoResponse {
    if app.jwt_config.is_some() {
        if let Err(e) = extract_agent_id(&headers, &app.jwt_config, "").await {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": format!("identity_verification_failed: {}", e)})),
            )
                .into_response();
        }
    }

    let found = match readable_evidence(&app, &headers, &artifact_id).await {
        Ok(found) => found,
        Err(refused) => return refused,
    };
    let mut record = match found {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "artifact_not_found", "artifact_id": artifact_id})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("storage_error: {}", e)})),
            )
                .into_response();
        }
    };

    let content_ref = match &record.content_ref {
        Some(r) if r == "inline" => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "already_verified_at_registration", "hint": "inline artifacts are hashed against their content_b64 when registered"})),
            )
                .into_response();
        }
        Some(r) => r.clone(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "no_content_ref_to_verify"})),
            )
                .into_response();
        }
    };

    if !content_ref.starts_with("https://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "unsupported_content_ref_scheme",
                "hint": "the gate can only fetch and verify https:// references directly; other schemes (s3://, file://, …) need out-of-band verification",
            })),
        )
            .into_response();
    }

    let declared_sha256 = record.sha256.to_lowercase();
    let declared_size_bytes = record.size_bytes;

    let (client, url) = match evidence_fetch_client(&content_ref).await {
        Ok(ready) => ready,
        Err((status, error)) => return (status, Json(json!({"error": error}))).into_response(),
    };

    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("fetch_failed: {}", e)})),
            )
                .into_response();
        }
    };
    if !resp.status().is_success() {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": format!("fetch_failed: upstream returned http {}", resp.status())})),
        )
            .into_response();
    }
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_VERIFY_FETCH_BYTES {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error": "content_too_large_to_verify", "max_bytes": MAX_VERIFY_FETCH_BYTES})),
            )
                .into_response();
        }
    }

    use futures::StreamExt;
    let mut hasher = Sha256::new();
    let mut total: usize = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({"error": format!("fetch_failed: {}", e)})),
                )
                    .into_response();
            }
        };
        total += chunk.len();
        if total > MAX_VERIFY_FETCH_BYTES {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error": "content_too_large_to_verify", "max_bytes": MAX_VERIFY_FETCH_BYTES})),
            )
                .into_response();
        }
        hasher.update(&chunk);
    }

    let actual_sha256 = hex::encode(hasher.finalize());
    let actual_size_bytes = total as i64;
    let matched = actual_sha256 == declared_sha256;

    if matched {
        log_event("info", "evidence_verified", json!({"artifact_id": artifact_id, "size_bytes": actual_size_bytes}));
    } else {
        log_event("warn", "evidence_verify_mismatch", json!({
            "artifact_id": artifact_id,
            "declared_sha256": declared_sha256,
            "actual_sha256": actual_sha256,
        }));
    }

    record.verified = matched;
    record.size_bytes = actual_size_bytes;
    if let Err(e) = app.storage.store_evidence_artifact(record).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        )
            .into_response();
    }

    let status = if matched { StatusCode::OK } else { StatusCode::CONFLICT };
    (
        status,
        Json(json!(EvidenceVerifyResult {
            artifact_id,
            verified: matched,
            declared_sha256,
            actual_sha256,
            declared_size_bytes,
            actual_size_bytes,
        })),
    )
        .into_response()
}

/// An artifact for a caller who may read it. A caller who may not is told the same whether or not it exists.
#[allow(clippy::result_large_err)]
async fn readable_evidence(
    app: &AppState,
    headers: &HeaderMap,
    artifact_id: &str,
) -> Result<Result<Option<EvidenceArtifactRecord>, StorageError>, axum::response::Response> {
    let found = app.storage.get_evidence_artifact(artifact_id).await;
    let owner = found.as_ref().ok().and_then(|a| a.as_ref()).map(|a| a.registered_by.as_str());
    check_read_access(app, headers, owner.as_slice()).await?;
    Ok(found)
}

async fn handle_get_evidence(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(artifact_id): Path<String>,
) -> impl IntoResponse {
    let found = match readable_evidence(&app, &headers, &artifact_id).await {
        Ok(found) => found,
        Err(refused) => return refused,
    };
    match found {
        Ok(Some(a)) => (
            StatusCode::OK,
            Json(serde_json::to_value(&a).unwrap_or(json!({}))),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "artifact_not_found", "artifact_id": artifact_id})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        )
            .into_response(),
    }
}

/// GET /evidence/artifacts/:artifact_id/slsa — the same registered evidence,
/// reshaped as a SLSA v1.0 provenance predicate (in-toto Statement) so
/// existing supply-chain tooling (`slsa-verifier`, `in-toto`) can consume a
/// DGV evidence artifact without any DGV-specific integration. Reflects the
/// artifact's actual `verified` state honestly — this describes what was
/// recorded, not a certification that it's trustworthy.
async fn handle_evidence_slsa_provenance(
    State(app): State<AppState>,
    headers: HeaderMap,
    Path(artifact_id): Path<String>,
) -> impl IntoResponse {
    let found = match readable_evidence(&app, &headers, &artifact_id).await {
        Ok(found) => found,
        Err(refused) => return refused,
    };
    match found {
        Ok(Some(a)) => {
            let started_on = chrono::DateTime::from_timestamp_millis(a.registered_unix_ms)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_default();
            let statement = json!({
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{
                    "name": format!("pkg:dgv/evidence/{}", a.artifact_id),
                    "digest": { "sha256": a.sha256 },
                }],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {
                    "buildDefinition": {
                        "buildType": "https://dgv.gate/schema/evidence-artifact/v1",
                        "externalParameters": {
                            "artifact_id": a.artifact_id,
                            "content_ref": a.content_ref,
                            "size_bytes": a.size_bytes,
                            "verified": a.verified,
                            "registered_by": a.registered_by,
                        },
                    },
                    "runDetails": {
                        "builder": { "id": "dgv-gate", "version": "0.4.0" },
                        "metadata": { "startedOn": started_on },
                    },
                },
            });
            (StatusCode::OK, Json(statement)).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "artifact_not_found", "artifact_id": artifact_id})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        )
            .into_response(),
    }
}

async fn handle_list_evidence(State(app): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    // everything for a key holder, otherwise only what the signed-in agent filed itself
    let mut only: Option<String> = None;
    if let Err(refused) = check_read_access(&app, &headers, &[]).await {
        match signed_in_agent(&app, &headers).await {
            Some(agent) => only = Some(agent),
            None => return refused,
        }
    }
    match app.storage.list_evidence_artifacts(200).await {
        Ok(items) => {
            let stripped: Vec<Value> = items
                .iter()
                .filter(|a| only.as_ref().is_none_or(|agent| &a.registered_by == agent))
                .map(|a| {
                    let mut v = serde_json::to_value(a).unwrap_or(json!({}));
                    // listings never carry inline payloads
                    if let Some(obj) = v.as_object_mut() {
                        obj.remove("content_b64");
                    }
                    v
                })
                .collect();
            (StatusCode::OK, Json(json!({"artifacts": stripped}))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("storage_error: {}", e)})),
        )
            .into_response(),
    }
}

// ── GET /health ─────────────────────────────────────────────────────────────

async fn handle_health(State(app): State<AppState>) -> impl IntoResponse {
    let storage_ok = app.storage.ping().await.is_ok();
    let uptime_ms = START_UNIX_MS.get().map(|t| now_unix_ms() - t).unwrap_or(0);
    let jwt_mode = match &app.jwt_config {
        Some(c) if c.jwks_url.is_some() => "jwks",
        Some(c) if c.public_key_pem.is_some() => "rs256",
        Some(_) => "hs256",
        None => "disabled",
    };
    (
        if storage_ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE },
        Json(json!({
            "status": if storage_ok { "ok" } else { "degraded" },
            "version": "0.4.0",
            "storage": if storage_ok { "connected" } else { "disconnected" },
            "uptime_ms": uptime_ms,
            "signing_key_loaded": true,
            "jwt_mode": jwt_mode,
            "admin_auth": app.admin_key.is_some(),
            "partition_policy": if app.partition_fail_closed { "fail_closed" } else { "fail_open" },
            "gossip_peers": app.peers.len(),
            "gossip_trusted_keys": app.gossip_keys.len(),
            "quorum_enabled": !app.quorum_peers.is_empty(),
            "quorum_peers": app.quorum_peers.len(),
            "quorum_size": app.quorum_size,
            "verifying_key": hex::encode(app.keys.vk.to_bytes()),
        })),
    )
}

// ── GET /metrics — Prometheus text exposition format ─────────────────────────

async fn handle_metrics(State(app): State<AppState>) -> impl IntoResponse {
    let c = app.counters.lock().unwrap();
    let health_map = app.tool_health.lock().unwrap();
    let uptime_ms = START_UNIX_MS.get().map(|t| now_unix_ms() - t).unwrap_or(0);

    let mut out = String::new();
    out.push_str("# HELP dgv_decisions_total Total governance decisions evaluated\n");
    out.push_str("# TYPE dgv_decisions_total counter\n");
    out.push_str(&format!("dgv_decisions_total {}\n", c.decisions_made));
    out.push_str("# HELP dgv_denials_total Total denied decisions\n");
    out.push_str("# TYPE dgv_denials_total counter\n");
    out.push_str(&format!("dgv_denials_total {}\n", c.denials));
    out.push_str("# HELP dgv_tokens_issued_total Total auth tokens issued\n");
    out.push_str("# TYPE dgv_tokens_issued_total counter\n");
    out.push_str(&format!("dgv_tokens_issued_total {}\n", c.tokens_issued));
    out.push_str("# HELP dgv_tokens_consumed_total Total auth tokens consumed\n");
    out.push_str("# TYPE dgv_tokens_consumed_total counter\n");
    out.push_str(&format!("dgv_tokens_consumed_total {}\n", c.tokens_consumed));
    out.push_str("# HELP dgv_early_denials_unpersisted_total Pre-evaluation denials enforced and counted but not written to the decision chain (persist budget exceeded or storage error)\n");
    out.push_str("# TYPE dgv_early_denials_unpersisted_total counter\n");
    out.push_str(&format!(
        "dgv_early_denials_unpersisted_total {}\n",
        EARLY_DENIALS_UNPERSISTED.load(std::sync::atomic::Ordering::Relaxed)
    ));
    out.push_str("# HELP dgv_decisions_unpersisted_total Decisions returned to callers whose chain record failed to persist (storage error or id conflict)\n");
    out.push_str("# TYPE dgv_decisions_unpersisted_total counter\n");
    out.push_str(&format!(
        "dgv_decisions_unpersisted_total {}\n",
        DECISIONS_UNPERSISTED.load(std::sync::atomic::Ordering::Relaxed)
    ));
    out.push_str("# HELP dgv_uptime_ms Gate uptime in milliseconds\n");
    out.push_str("# TYPE dgv_uptime_ms gauge\n");
    out.push_str(&format!("dgv_uptime_ms {}\n", uptime_ms));
    out.push_str("# HELP dgv_circuit_open Per-tool circuit breaker state (1=open, 0=closed)\n");
    out.push_str("# TYPE dgv_circuit_open gauge\n");
    for (tool, h) in health_map.iter() {
        out.push_str(&format!(
            "dgv_circuit_open{{tool=\"{}\"}} {}\n",
            tool.replace('\\', "\\\\").replace('"', "\\\""),
            if h.circuit_open { 1 } else { 0 }
        ));
    }
    out.push_str("# HELP dgv_tool_consecutive_failures Consecutive reported failures per tool\n");
    out.push_str("# TYPE dgv_tool_consecutive_failures gauge\n");
    for (tool, h) in health_map.iter() {
        out.push_str(&format!(
            "dgv_tool_consecutive_failures{{tool=\"{}\"}} {}\n",
            tool.replace('\\', "\\\\").replace('"', "\\\""),
            h.consecutive_failures
        ));
    }

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        out,
    )
}

// ── GET /stats ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct StatsResponse {
    decisions_made: u64,
    tokens_issued: u64,
    tokens_consumed: u64,
    denials: u64,
}

async fn handle_stats(State(app): State<AppState>) -> impl IntoResponse {
    let c = app.counters.lock().unwrap();
    (
        StatusCode::OK,
        Json(StatsResponse {
            decisions_made: c.decisions_made,
            tokens_issued: c.tokens_issued,
            tokens_consumed: c.tokens_consumed,
            denials: c.denials,
        }),
    )
}

// ── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("replay") {
        std::process::exit(replay::run_cli(&args[1..]));
    }
    if args.first().map(String::as_str) == Some("check") {
        std::process::exit(check::run_cli(&args[1..]));
    }
    START_UNIX_MS.set(now_unix_ms()).ok();
    println!("--- DGV ENFORCEMENT GATE v{} ({}) ---", GATE_VERSION, &env!("DGV_SOURCE_SHA256")[..12]);
    println!("Phase 2: Persistent storage + policy loading + revocation + multi-tenant");

    // Parse storage backend from env: DGV_STORAGE=sqlite|postgres, DGV_DATABASE_URL=...
    let storage_backend = std::env::var("DGV_STORAGE").unwrap_or_else(|_| "sqlite".to_string());
    let database_url = std::env::var("DGV_DATABASE_URL").unwrap_or_else(|_| {
        if storage_backend == "postgres" {
            "postgres://localhost/dgv_gate".to_string()
        } else {
            "sqlite://dgv_gate.db".to_string()
        }
    });

    log_event("info", "storage_config", json!({"backend": storage_backend, "url": database_url}));

    let storage: Arc<dyn Storage> = match storage_backend.as_str() {
        "postgres" => match PostgresStorage::new(&database_url).await {
            Ok(s) => Arc::new(s) as Arc<dyn Storage>,
            Err(e) => {
                // Postgres unreachable at boot: come up degraded rather than
                // crash-looping. Every storage call fails -> partition policy
                // applies -> fail_closed denies. A background task retries the
                // schema migration until Postgres returns (self-healing).
                log_event("warn", "storage_initial_connect_failed", json!({"error": e.to_string(), "behavior": "degraded_boot_fail_closed"}));
                let lazy = PostgresStorage::new_lazy(&database_url)
                    .expect("failed to build lazy postgres pool");
                let retry = Arc::new(lazy);
                let retry_task = retry.clone();
                tokio::spawn(async move {
                    loop {
                        match retry_task.migrate().await {
                            Ok(()) => {
                                log_event("info", "storage_recovered", json!({"backend": "postgres"}));
                                break;
                            }
                            Err(e) => {
                                log_event("warn", "storage_migrate_retry", json!({"error": e.to_string()}));
                                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            }
                        }
                    }
                });
                retry as Arc<dyn Storage>
            }
        },
        _ => Arc::new(
            SqliteStorage::new(&database_url)
                .await
                .expect("failed to open sqlite"),
        ),
    };

    let key_path = std::env::var("DGV_SIGNING_KEY").unwrap_or_else(|_| "dgv_signing_key.hex".to_string());
    let keys = Arc::new(SigningKeys::load_or_create(&key_path));
    println!("Verifying key: {}", hex::encode(keys.vk.to_bytes()));

    // Rate limit configuration from env (mutable at runtime via PUT /config/rate-limit)
    let rate_limit = RateLimitConfig {
        max_requests: std::env::var("DGV_RATE_LIMIT_MAX")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(100),
        window_ms: std::env::var("DGV_RATE_LIMIT_WINDOW_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(60_000),
        enabled: std::env::var("DGV_RATE_LIMIT_DISABLED").is_err(),
    };
    println!(
        "Rate limit: {} requests per {}ms (enabled: {})",
        rate_limit.max_requests, rate_limit.window_ms, rate_limit.enabled
    );

    // Admin API key — if DGV_ADMIN_KEY is set, admin endpoints require X-Admin-Key header
    let admin_key = std::env::var("DGV_ADMIN_KEY").ok().filter(|k| !k.is_empty());
    if admin_key.is_some() {
        println!("Admin auth: enabled (X-Admin-Key required for admin endpoints)");
    } else {
        println!("Admin auth: disabled (DGV_ADMIN_KEY not set — dev mode only)");
    }

    // JWT verification — if DGV_JWT_SECRET, DGV_JWT_PUBLIC_KEY, DGV_JWT_JWKS_URL,
    // or DGV_OIDC_ISSUER is set, /govern and /execute require a valid JWT.
    // The sub claim becomes the agent_id.
    // DGV_OIDC_ISSUER triggers OIDC discovery: fetches
    //   {issuer}/.well-known/openid-configuration
    // and uses its jwks_uri + issuer for RS256 validation.
    let jwt_config = {
        let secret = std::env::var("DGV_JWT_SECRET").ok();
        let public_key_pem = std::env::var("DGV_JWT_PUBLIC_KEY").ok();
        let mut jwks_url = std::env::var("DGV_JWT_JWKS_URL").ok();
        let mut issuer = std::env::var("DGV_JWT_ISSUER").ok();
        let audience = std::env::var("DGV_JWT_AUDIENCE").ok();

        // OIDC discovery — resolve jwks_uri from the issuer's metadata document
        if let Ok(oidc_issuer) = std::env::var("DGV_OIDC_ISSUER") {
            let discovery_url = format!(
                "{}/.well-known/openid-configuration",
                oidc_issuer.trim_end_matches('/')
            );
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_default()
                .get(&discovery_url)
                .send()
                .await
            {
                Ok(resp) => match resp.json::<serde_json::Value>().await {
                    Ok(doc) => {
                        match doc.get("jwks_uri").and_then(|v| v.as_str()) {
                            Some(uri) => {
                                jwks_url = Some(uri.to_string());
                                // Prefer the discovered issuer for validation
                                if issuer.is_none() {
                                    issuer = doc.get("issuer")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string())
                                        .or(Some(oidc_issuer.clone()));
                                }
                                log_event("info", "oidc_discovery", json!({"jwks_uri": uri}));
                            }
                            None => log_event("warn", "oidc_discovery_no_jwks_uri", json!({})),
                        }
                    }
                    Err(e) => log_event("warn", "oidc_discovery_parse_failed", json!({"error": e.to_string()})),
                },
                Err(e) => log_event("warn", "oidc_discovery_fetch_failed", json!({"error": e.to_string()})),
            }
        }

        // An explicitly configured OIDC issuer whose discovery failed must not
        // silently drop to unauthenticated mode — that turns a typo'd issuer
        // into "JWT off" with only a warn-level log. Refuse to start unless a
        // fallback mode (JWKS URL / pinned key / secret) is also set.
        if std::env::var("DGV_OIDC_ISSUER").is_ok()
            && jwks_url.is_none()
            && public_key_pem.is_none()
            && secret.is_none()
        {
            eprintln!(
                "FATAL: DGV_OIDC_ISSUER is set but discovery failed and no \
                 DGV_JWT_JWKS_URL / DGV_JWT_PUBLIC_KEY / DGV_JWT_SECRET fallback \
                 is configured. The gate would run with identity verification \
                 disabled. Fix the issuer, set a fallback, or unset DGV_OIDC_ISSUER."
            );
            std::process::exit(1);
        }

        if secret.is_some() || public_key_pem.is_some() || jwks_url.is_some() {
            let mode = if jwks_url.is_some() { "JWKS" } else if public_key_pem.is_some() { "RS256" } else { "HS256" };
            log_event("info", "jwt_auth_enabled", json!({"mode": mode}));
            Some(JwtConfig {
                secret,
                public_key_pem,
                jwks_url,
                issuer,
                audience,
                jwks_cache: Arc::new(std::sync::Mutex::new(None)),
            })
        } else {
            log_event("info", "jwt_auth_disabled", json!({}));
            None
        }
    };

    // Semantic verifier webhook — optional external service for justification analysis.
    // The gate performs no LLM analysis itself; this delegates to a pluggable verifier.
    let semantic_verifier_url = std::env::var("DGV_SEMANTIC_VERIFIER_URL").ok();
    let semantic_fail_closed = match std::env::var("DGV_SEMANTIC_FAIL_CLOSED")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "1" | "true" => true,
        "0" | "false" => false,
        other => {
            eprintln!("FATAL: DGV_SEMANTIC_FAIL_CLOSED must be 1, true, 0 or false, got '{}'", other);
            std::process::exit(2);
        }
    };
    if semantic_verifier_url.is_some() {
        log_event("info", "semantic_verifier_enabled", json!({"fail_closed": semantic_fail_closed}));
    }

    // Partition policy — what a revocation-check storage error means.
    // fail_closed (default): deny — unverifiable continuing authority is not authority.
    // fail_open: legacy behaviour, development only.
    let partition_fail_closed = match std::env::var("DGV_PARTITION_POLICY")
        .unwrap_or_else(|_| "fail_closed".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "fail_closed" => true,
        "fail_open" => {
            log_event("warn", "partition_policy_fail_open", json!({"note": "revocation check failures will be treated as not-revoked — dev only"}));
            false
        }
        other => {
            eprintln!("FATAL: DGV_PARTITION_POLICY must be fail_closed or fail_open, got '{}'", other);
            std::process::exit(2);
        }
    };
    log_event("info", "partition_policy", json!({"mode": if partition_fail_closed { "fail_closed" } else { "fail_open" }}));

    // Gossip peers — comma-separated base URLs receiving signed revocation
    // broadcasts. Only locally-originated revocations are broadcast.
    let peers: Vec<String> = std::env::var("DGV_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Trusted Ed25519 verifying keys (hex) for inbound gossip verification.
    let gossip_keys: Vec<VerifyingKey> = std::env::var("DGV_GOSSIP_KEYS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .filter_map(|hex_key| {
            match hex::decode(&hex_key)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            {
                Some(vk) => Some(vk),
                None => {
                    eprintln!("FATAL: DGV_GOSSIP_KEYS contains an invalid Ed25519 key: '{}'", hex_key);
                    std::process::exit(2);
                }
            }
        })
        .collect();
    if !peers.is_empty() || !gossip_keys.is_empty() {
        log_event("info", "gossip_config", json!({"peers": peers.len(), "trusted_keys": gossip_keys.len()}));
    }

    let max_delegation_depth: i64 = std::env::var("DGV_MAX_DELEGATION_DEPTH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);

    // Quorum peers — comma-separated base URLs participating in quorum checks
    let quorum_peers: Vec<String> = std::env::var("DGV_QUORUM_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let cluster_size = 1 + quorum_peers.len();
    let default_quorum = (cluster_size / 2) + 1;
    let quorum_size = std::env::var("DGV_QUORUM_SIZE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default_quorum);

    let quorum_timeout_ms = std::env::var("DGV_QUORUM_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1500);

    if !quorum_peers.is_empty() && gossip_keys.is_empty() {
        eprintln!("WARNING: DGV_QUORUM_PEERS is set without DGV_GOSSIP_KEYS: no peer answer will count.");
    }

    if !quorum_peers.is_empty() {
        log_event("info", "quorum_config", json!({
            "quorum_peers": quorum_peers.len(),
            "quorum_size": quorum_size,
            "timeout_ms": quorum_timeout_ms
        }));
    }

    let anti_entropy_secs: u64 = std::env::var("DGV_ANTI_ENTROPY_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let switch = |name: &str| std::env::var(name).is_ok_and(|v| v == "1");
    let allow_open_admin = switch("DGV_ALLOW_OPEN_ADMIN");
    let allow_unauthenticated = switch("DGV_ALLOW_UNAUTHENTICATED");
    if admin_key.is_none() {
        eprintln!("{}", if allow_open_admin {
            "WARNING: DGV_ALLOW_OPEN_ADMIN=1: ANYONE can change policies, keys and revocations. Development only."
        } else {
            "Admin routes are CLOSED: set DGV_ADMIN_KEY."
        });
    }
    if jwt_config.is_none() {
        eprintln!("{}", if allow_unauthenticated {
            "WARNING: DGV_ALLOW_UNAUTHENTICATED=1: agents are not authenticated. Development only."
        } else {
            "Agent routes are CLOSED: configure DGV_JWT_* or DGV_OIDC_ISSUER."
        });
    }
    let allow_unpolicied = std::env::var("DGV_ALLOW_UNPOLICIED").is_ok_and(|v| v == "1");
    if allow_unpolicied {
        eprintln!("WARNING: DGV_ALLOW_UNPOLICIED=1: actions that have no policy are APPROVED. Development only.");
    }
    let app_state = AppState {
        allow_unpolicied,
        allow_open_admin,
        allow_unauthenticated,
        storage,
        keys,
        counters: Arc::new(std::sync::Mutex::new(Counters::default())),
        rate_limit: Arc::new(std::sync::RwLock::new(rate_limit)),
        admin_key: admin_key.clone(),
        jwt_config,
        tool_health: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        tool_runs: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        semantic_verifier_url,
        semantic_fail_closed,
        partition_fail_closed,
        peers,
        gossip_keys,
        max_delegation_depth,
        quorum_peers,
        quorum_size,
        quorum_timeout_ms,
    };

    {
        let bg_app = app_state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                interval.tick().await;
                report_refusals_left_out(&bg_app).await;
            }
        });
    }

    // tools that were closed stay closed
    match app_state.storage.list_tool_circuits().await {
        Ok(circuits) => {
            let mut health_map = app_state.tool_health.lock().unwrap();
            for c in circuits {
                health_map.insert(c.tool, ToolHealth {
                    consecutive_failures: u32::try_from(c.consecutive_failures).unwrap_or(u32::MAX),
                    opened_at_ms: c.opened_at_ms,
                    circuit_open: c.circuit_open,
                });
            }
        }
        Err(e) => log_event("error", "circuits_not_loaded", json!({"error": e.to_string()})),
    }

    if anti_entropy_secs > 0 && !app_state.peers.is_empty() {
        let bg_app = app_state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(anti_entropy_secs));
            loop {
                interval.tick().await;
                for peer in &bg_app.peers {
                    match reconcile_with_peer(&bg_app, peer).await {
                        Ok(res) if res.divergent => {
                            log_event("info", "anti_entropy_reconciled", json!({
                                "peer": peer,
                                "pulled": res.pulled_count,
                                "pushed": res.pushed_count,
                                "differing_buckets": res.differing_buckets
                            }));
                        }
                        _ => {}
                    }
                }
            }
        });
        log_event("info", "anti_entropy_enabled", json!({"interval_secs": anti_entropy_secs}));
    }

    // Public routes (no auth required)
    let public_routes = Router::new()
        .route("/verify/:run_id", get(handle_verify))
        .route("/decisions/export", get(handle_export_decisions))
        .route("/decisions/head", get(handle_log_head))
        .route("/health", get(handle_health))
        .route("/metrics", get(handle_metrics))
        .route("/stats", get(handle_stats))
        .route("/policies/:tool/:action", get(handle_get_policy))
        .route("/revocations", get(list_revocations))
        .route("/revocations/gossip", post(handle_gossip_revocation))
        .route("/revocations/digest", get(handle_revocations_digest))
        .route("/revocations/quorum-check", post(handle_quorum_check))
        .route("/revocations/merkle", get(handle_revocations_merkle))
        .route("/revocations/bucket/:prefix", get(handle_revocations_bucket))
        .route("/tool-health", get(handle_tool_health))
        .route("/session/:agent_id", get(handle_get_session_context))
        .route("/agents/keys/:agent_id", get(handle_get_agent_key))
        .route("/delegations/:token_id", get(handle_delegation_chain))
        .route("/policies/:tool/:action/versions", get(handle_policy_versions))
        .route("/config/rate-limit", get(handle_get_rate_limit))
        .route("/.well-known/dgv", get(handle_well_known))
        .route("/governance/revision", get(handle_governance_revision))
        .route("/evidence/artifacts", get(handle_list_evidence))
        .route("/evidence/artifacts/:artifact_id", get(handle_get_evidence))
        .route("/evidence/artifacts/:artifact_id/slsa", get(handle_evidence_slsa_provenance));

    // Routes on which an agent acts (need a configured login)
    let agent_routes = Router::new()
        .route("/govern", post(handle_govern))
        .route("/execute", post(handle_execute))
        .route("/approve/:token_id", post(handle_approve))
        .route("/delegate", post(handle_delegate))
        .route("/resolve/:pending_token", post(handle_resolve))
        .route("/tool-health/report", post(handle_tool_health_report))
        .route("/evidence/artifacts", post(handle_register_evidence))
        .route("/evidence/artifacts/:artifact_id/verify", post(handle_verify_evidence))
        .route_layer(middleware::from_fn_with_state(app_state.clone(), agent_login_middleware));

    // Admin routes (require X-Admin-Key)
    let admin_routes = Router::new()
        .route("/policies", post(handle_store_policy))
        .route("/policies/load-file", post(handle_load_policy_file))
        .route("/revocations", post(handle_revoke))
        // pulls revocations from the server it is given, so only the administrator may name one
        .route("/revocations/reconcile", post(handle_reconcile))
        .route("/tenant/:tenant_id/policies", post(handle_store_tenant_policy))
        .route("/config/rate-limit", put(handle_update_rate_limit))
        .route("/tool-health/reset/:tool", post(handle_tool_health_reset))
        .route("/agents/keys", post(handle_register_agent_key))
        .route("/agents/keys/:agent_id", delete(handle_deactivate_agent_key))
        .route("/policies/:policy_id/rollback", post(handle_policy_rollback))
        .route("/usage/verifications", get(handle_usage_verifications))
        .route_layer(middleware::from_fn_with_state(
            app_state.clone(),
            admin_auth_middleware,
        ));

    // CORS — permissive in dev, restrictive in production via DGV_CORS_ORIGINS
    let cors_origins = std::env::var("DGV_CORS_ORIGINS")
        .unwrap_or_default();
    let cors = if cors_origins == "*" {
        CorsLayer::permissive()
    } else {
        let origins: Vec<axum::http::HeaderValue> = cors_origins
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(tower_http::cors::AllowOrigin::list(origins))
            .allow_methods([axum::http::Method::GET, axum::http::Method::POST, axum::http::Method::PUT])
            .allow_headers(Any)
    };
    log_event("info", "cors_config", json!({"mode": if cors_origins == "*" { "permissive" } else { "restricted" }}));

    let app = public_routes
        .merge(agent_routes)
        .merge(admin_routes)
        .with_state(app_state)
        .layer(cors);

    let addr = std::env::var("DGV_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:7878".to_string());
    println!("Listening on http://{}", addr);
    println!("");
    println!("Endpoints:");
    println!("  POST /govern                        - evaluate proposal, return signed decision");
    println!("  POST /execute                       - verify token, mark consumed, return receipt");
    println!("  POST /approve/:token_id             - approve a token (for multi-approval policies)");
    println!("  GET  /verify/:run_id               - re-derive decision hash, compare to stored");
    println!("  GET  /health                        - liveness probe");
    println!("  GET  /stats                         - decision/token counters");
    println!("  GET  /policies/:tool/:action        - get active policy");
    println!("  GET  /revocations                   - list revocations");
    println!("  GET  /config/rate-limit             - get rate limit config");
    println!("  ── Admin endpoints (require X-Admin-Key) ──");
    println!("  POST /policies                      - store a policy (signed)");
    println!("  POST /policies/load-file            - load policies from YAML/JSON file");
    println!("  POST /revocations                   - revoke an actor");
    println!("  POST /tenant/:tenant_id/policies    - store tenant-specific policy (signed)");
    println!("  PUT  /config/rate-limit             - update rate limit config");
    println!("  GET  /usage/verifications           - verification counts (billing readiness)");

    log_event("info", "listening", json!({"addr": addr}));
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();
    log_event("info", "shutdown_complete", json!({}));
}

/// Drain in-flight requests on SIGTERM/SIGINT (or Ctrl+C on any platform).
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => { log_event("info", "shutdown_initiated", json!({"signal": "SIGINT"})); },
        _ = terminate => { log_event("info", "shutdown_initiated", json!({"signal": "SIGTERM"})); },
    }
}

#[cfg(test)]
mod gap_checks {
    use super::{has_inexact_number, is_public_address};
    use serde_json::Value;

    #[test]
    fn only_public_addresses_are_fetched() {
        for address in ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public_address(address.parse().unwrap()), "{}", address);
        }
        for address in [
            "127.0.0.1", "127.9.9.9", "0.0.0.0", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
            "100.64.0.1", "192.0.0.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1",
            "fc00::1", "fd12::1", "ff02::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::1",
            "2001:0:1::1", "2001:db8::1",
        ] {
            assert!(!is_public_address(address.parse().unwrap()), "{}", address);
        }
    }

    #[test]
    fn numbers_that_cannot_be_kept_exactly_are_found() {
        let parse = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        for exact in [
            r#"{"n": 18446744073709551615}"#, r#"{"n": -9223372036854775808}"#, r#"{"n": 9007199254740993}"#,
            r#"{"n": 1.5, "s": "18446744073709551616", "l": [0, -2.25]}"#,
        ] {
            assert!(!has_inexact_number(&parse(exact)), "{}", exact);
        }
        for inexact in [
            r#"{"n": 18446744073709551616}"#, r#"{"n": -9223372036854775809}"#, r#"{"a": [{"b": 1e300}]}"#,
            r#"{"n": 9007199254740993.0}"#,
        ] {
            assert!(has_inexact_number(&parse(inexact)), "{}", inexact);
        }
    }
}

#[cfg(test)]
mod adversarial_semantics {
    use super::*;

    // ── json_subset: delegation scope narrowing ──────────────────────────────

    #[test]
    fn semantic_deny_wildcard_scope_widening_in_delegation() {
        // "*" is an opaque string, never a wildcard: a child cannot claim it,
        // and a parent "*" does not grant the child any specific value.
        assert!(!json_subset(&json!({"to": "*"}), &json!({"to": "a@x.com"})));
        assert!(!json_subset(&json!({"to": "a@x.com"}), &json!({"to": "*"})));
        assert!(!json_subset(&json!({"to": ["*"]}), &json!({"to": ["a@x.com", "b@x.com"]})));
        assert!(!json_subset(&json!({"to": ["a@x.com"]}), &json!({"to": ["*"]})));
    }

    #[test]
    fn semantic_deny_path_traversal_resource_normalization() {
        // Strings are compared byte-for-byte; no normalization that could
        // make a widened path look equal to a narrow one.
        let parent = json!({"path": "/data/reports/q1"});
        for evil in ["/data/reports/../secrets", "/data/reports/q1/../../secrets",
                     "/data/reports/./q1", "/data//reports/q1", "/data/reports/q1/",
                     "/data/reports/%2e%2e/secrets", "/DATA/reports/q1"] {
            assert!(!json_subset(&json!({"path": evil}), &parent), "accepted {evil}");
        }
        assert!(json_subset(&json!({"path": "/data/reports/q1"}), &parent));
    }

    #[test]
    fn semantic_deny_case_fold_privilege_escalation_bypass() {
        let parent = json!({"role": "reader", "scope": ["read"]});
        assert!(!json_subset(&json!({"role": "Reader"}), &parent));
        assert!(!json_subset(&json!({"role": "READER"}), &parent));
        assert!(!json_subset(&json!({"scope": ["READ"]}), &parent));
        // Unicode look-alikes (Kelvin sign U+212A, fullwidth) are different strings.
        assert!(!json_subset(&json!({"role": "\u{FF52}eader"}), &parent));
        assert!(!json_subset(&json!({"scope": ["rea\u{0064}\u{200B}"]}), &parent));
    }

    #[test]
    fn json_subset_structural_edges_fail_closed() {
        // adding a key, null-vs-missing, type confusion, number representation
        assert!(!json_subset(&json!({"a":1,"extra":1}), &json!({"a":1})));
        assert!(!json_subset(&json!({"a":null}), &json!({})));
        assert!(!json_subset(&json!({"a":{}}), &json!({"a":[]})));
        assert!(!json_subset(&json!([1]), &json!({"0":1})));
        assert!(!json_subset(&json!({"n":1}), &json!({"n":1.0})));
        assert!(!json_subset(&json!({"n":"1"}), &json!({"n":1})));
        assert!(!json_subset(&json!({"b":true}), &json!({"b":"true"})));
        // narrowing is allowed
        assert!(json_subset(&json!({}), &json!({"a":1,"b":[1,2]})));
        assert!(json_subset(&json!({"b":[]}), &json!({"a":1,"b":[1,2]})));
        assert!(json_subset(&json!({"b":[2,1]}), &json!({"b":[1,2]})));
        // a list may not repeat an entry; each needs its own
        assert!(!json_subset(&json!({"b":[2,2]}), &json!({"b":[1,2]})));
        assert!(json_subset(&json!([{"a":1},{}]), &json!([{"a":1,"cap":5},{"a":1}])));
        assert!(!json_subset(&json!([{"a":1},{"a":1}]), &json!([{"a":1},{"a":2}])));
    }

    #[test]
    fn json_subset_deep_nesting_terminates() {
        let mut v = json!("leaf");
        for _ in 0..100 { v = json!({"k": v}); }          // within serde_json's 128 parse limit
        assert!(json_subset(&v, &v));
        let mut w = json!("other");
        for _ in 0..100 { w = json!({"k": w}); }
        assert!(!json_subset(&w, &v));
    }

    // ── compute_decision_hash: canonicalization ──────────────────────────────

    fn h(params: Value) -> String {
        compute_decision_hash("r1", "ALLOW", &[], "t", "send", &params)
    }

    #[test]
    fn psr001_nested_args_key_ordering_invariant() {
        let a: Value = serde_json::from_str(r#"{"z":{"y":1,"x":[{"b":1,"a":2}]},"a":true}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":true,"z":{"x":[{"a":2,"b":1}],"y":1}}"#).unwrap();
        assert_eq!(h(a), h(b));
    }

    #[test]
    fn psr001_array_order_and_reason_code_order_matter() {
        assert_ne!(h(json!({"a":[1,2]})), h(json!({"a":[2,1]})));
        let r1 = compute_decision_hash("r","DENY",&["a".into(),"b".into()],"t","x",&json!({}));
        let r2 = compute_decision_hash("r","DENY",&["b".into(),"a".into()],"t","x",&json!({}));
        assert_ne!(r1, r2);
    }

    #[test]
    fn psr001_golden_digest_is_pinned() {
        // Cross-implementation anchor: sha256 of the RFC 8785 string
        // {"action":"send","gate_state":"ALLOW","params":{"a":"x","b":[1,2]},"reason_codes":[],"request_id":"r1","tool":"t"}
        assert_eq!(h(json!({"b":[1,2],"a":"x"})),
                   "9c0776f24efeb7a97c8a5ed1852722e90c30f6752b2f51882ccc398f7a7aee1e");
    }

    /// Distinct integers must never share a digest, including above 2^53.
    #[test]
    fn psr001_canonical_integers_above_2_pow_53_exact() {
        let a = h(json!({"n": 9007199254740993u64}));   // 2^53 + 1
        let b = h(json!({"n": 9007199254740992u64}));   // 2^53
        assert_ne!(a, b, "2^53+1 collides with 2^53");
        assert_ne!(h(json!({"n": u64::MAX})), h(json!({"n": u64::MAX - 1})));
        assert_ne!(h(json!({"n": i64::MIN})), h(json!({"n": i64::MIN + 1})));
        assert_ne!(h(json!({"n": [9007199254740993u64]})), h(json!({"n": [9007199254740992u64]})));
        assert_ne!(h(json!({"n": {"m": -9007199254740993i64}})), h(json!({"n": {"m": -9007199254740992i64}})));
    }

    /// Safe integers keep their plain encoding (existing receipts stay
    /// verifiable) and a big integer cannot alias a string of the same digits.
    #[test]
    fn psr001_safe_integers_unchanged_and_big_int_tag_cannot_alias() {
        assert_ne!(h(json!({"n": 9007199254740991u64})), h(json!({"n": 9007199254740990u64})));
        assert_ne!(h(json!({"n": -9007199254740991i64})), h(json!({"n": -9007199254740990i64})));
        assert_ne!(h(json!({"n": 9007199254740993u64})), h(json!({"n": "9007199254740993"})));
        assert_eq!(exact_big_ints(&json!({"n": 9007199254740991u64})), json!({"n": 9007199254740991u64}));
        assert_eq!(exact_big_ints(&json!({"n": 9007199254740992u64})), json!({"n": {"$dgv_int": "9007199254740992"}}));
        assert_eq!(exact_big_ints(&json!({"n": 1.5})), json!({"n": 1.5}));
    }

    /// Shared cross-implementation vectors: the Rust gate is the source of
    /// truth. `scripts/decision_hash_vectors.json` is checked here and by
    /// `test_decision_hash_vectors.py` against the Python offline verifier.
    /// Regenerate with DGV_WRITE_VECTORS=1.
    #[test]
    fn psr001_cross_impl_vectors_match_file() {
        let cases: Vec<(&str, &str)> = vec![
            ("plain", r#"{"b":[1,2],"a":"x"}"#),
            ("nested_key_order", r#"{"z":{"y":1,"x":[{"b":1,"a":2}]},"a":true}"#),
            ("safe_int_max", r#"{"n":9007199254740991}"#),
            ("safe_int_min", r#"{"n":-9007199254740991}"#),
            ("big_int_2_53", r#"{"n":9007199254740992}"#),
            ("big_int_2_53_plus_1", r#"{"n":9007199254740993}"#),
            ("big_int_u64_max", r#"{"n":18446744073709551615}"#),
            ("big_int_i64_min", r#"{"n":-9223372036854775808}"#),
            ("big_int_nested", r#"{"a":[{"b":9007199254740993}]}"#),
            ("float_integral", r#"{"x":1.0}"#),
            ("float_neg_zero", r#"{"x":-0.0}"#),
            ("float_exp", r#"{"x":1e2}"#),
            ("float_frac", r#"{"x":0.1}"#),
            ("float_small", r#"{"x":1e-7}"#),
            ("float_large", r#"{"x":1.5e300}"#),
            ("unicode_literal", "{\"k\":\"\u{e9}\"}"),
            ("unicode_nfd", "{\"k\":\"e\u{301}\"}"),
            ("escapes", r#"{"k":"a\"b\\c\n\u0001"}"#),
        ];
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/decision_hash_vectors.json");
        let compute = |src: &str| {
            let params: Value = serde_json::from_str(src).unwrap();
            compute_decision_hash("r1", "ALLOW", &["rc".to_string()], "t", "send", &params)
        };
        if std::env::var("DGV_WRITE_VECTORS").is_ok() {
            let arr: Vec<Value> = cases.iter().map(|(n, src)| json!({
                "name": n, "params_json": src, "expected_sha256": compute(src)})).collect();
            std::fs::write(path, serde_json::to_string_pretty(&arr).unwrap() + "\n").unwrap();
            return;
        }
        let file: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors file")).unwrap();
        assert_eq!(file.len(), cases.len());
        for (v, (n, src)) in file.iter().zip(cases.iter()) {
            assert_eq!(v["name"], *n);
            assert_eq!(v["expected_sha256"].as_str().unwrap(), compute(src), "vector {n}");
        }
    }

    #[test]
    fn psr001_float_formatting_follows_rfc8785() {
        // RFC 8785 serializes numbers like ECMAScript: 1.0 -> 1, -0.0 -> 0.
        assert_eq!(h(serde_json::from_str(r#"{"x":1.0}"#).unwrap()), h(json!({"x":1})));
        assert_eq!(h(serde_json::from_str(r#"{"x":-0.0}"#).unwrap()), h(json!({"x":0})));
        assert_eq!(h(serde_json::from_str(r#"{"x":1e2}"#).unwrap()), h(json!({"x":100})));
        assert_ne!(h(json!({"x":0.1})), h(json!({"x":0.2})));
    }

    #[test]
    fn psr001_unicode_escaping_stability_and_no_normalization() {
        // Escaped and literal forms parse to the same string -> same digest.
        let lit: Value = serde_json::from_str("{\"k\":\"\u{e9}\"}").unwrap();
        let esc: Value = serde_json::from_str(r#"{"k":"é"}"#).unwrap();
        assert_eq!(h(lit), h(esc));
        // NFC vs NFD are different strings and must NOT be merged by the hash.
        assert_ne!(h(json!({"k":"\u{e9}"})), h(json!({"k":"e\u{301}"})));
        // Control characters and quotes are escaped deterministically.
        assert_eq!(h(json!({"k":"a\"b\\c\n\u{1}"})), h(json!({"k":"a\"b\\c\n\u{1}"})));
        assert_ne!(h(json!({"k":"a\u{1}"})), h(json!({"k":"a\u{2}"})));
    }

    #[test]
    fn semantic_deny_duplicate_claim_key_shadowing() {
        // A body with duplicate keys is parsed last-wins by serde_json. The
        // digest must be computed over exactly what the gate evaluated.
        let dup: Value = serde_json::from_str(r#"{"to":"attacker@x.com","to":"a@x.com"}"#).unwrap();
        assert_eq!(dup, json!({"to":"a@x.com"}));
        assert_eq!(h(dup), h(json!({"to":"a@x.com"})));
        assert_ne!(h(json!({"to":"attacker@x.com"})), h(json!({"to":"a@x.com"})));
    }
}

/// Differential test: the gate's `json_subset` vs a Rust transcription of the Lean model
/// `formal/lean/JsonSubsetModel.lean` (`subN`, fuel recursion, association-list objects).
/// This checks agreement on random inputs; it does not prove the two equal.
#[cfg(test)]
mod json_subset_model_diff {
    use super::json_subset;
    use proptest::prelude::*;
    use serde_json::{json, Map, Value};

    /// Line-by-line transcription of `subN` in JsonSubsetModel.lean.
    fn sub_n(n: usize, c: &Value, p: &Value) -> bool {
        if n == 0 {
            return false;
        }
        match (c, p) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Number(a), Value::Number(b)) => a == b,
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Array(c), Value::Array(p)) => {
                // One to one. Stricter than JsonSubsetModel.lean, which still lets one parent
                // entry cover several child entries and needs the same change.
                fn assign(n: usize, c: &[Value], p: &[Value], used: &mut Vec<bool>) -> bool {
                    let Some((first, rest)) = c.split_first() else { return true };
                    (0..p.len()).any(|j| {
                        if used[j] || !sub_n(n, first, &p[j]) {
                            return false;
                        }
                        used[j] = true;
                        let found = assign(n, rest, p, used);
                        used[j] = false;
                        found
                    })
                }
                assign(n - 1, c, p, &mut vec![false; p.len()])
            }
            (Value::Object(c), Value::Object(p)) => c.iter().all(|(k, v)| {
                p.iter().any(|(k2, w)| k2 == k && sub_n(n - 1, v, w))
            }),
            _ => false,
        }
    }

    fn depth(v: &Value) -> usize {
        match v {
            Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
            Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
            _ => 1,
        }
    }

    /// JSub := ∃ n, subN n c p; fuel depth(c)+1 is enough for a child of that depth.
    fn model(c: &Value, p: &Value) -> bool {
        sub_n(depth(c) + 1, c, p)
    }

    fn scalar() -> impl Strategy<Value = Value> {
        prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            (0i64..3).prop_map(|n| json!(n)),
            Just(json!(1.0)),
            Just(json!(0.5)),
            "[a-c*]{0,2}".prop_map(Value::String),
        ]
    }

    fn value() -> impl Strategy<Value = Value> {
        scalar().prop_recursive(4, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::vec(("[a-c]{1,2}", inner), 0..4).prop_map(|kv| {
                    let mut m = Map::new();
                    for (k, v) in kv { m.insert(k, v); }
                    Value::Object(m)
                }),
            ]
        })
    }

    /// Mutate a value into a plausible narrower/wider variant so positive cases are common.
    fn nb(seed: &[u8], i: &mut usize) -> u8 {
        let x = seed[*i % seed.len()];
        *i += 1;
        x
    }

    fn narrow(v: &Value, seed: &[u8], i: &mut usize) -> Value {
        match v {
            Value::Array(a) => {
                let mut out = Vec::new();
                for x in a {
                    if nb(seed, i) % 3 != 0 { out.push(narrow(x, seed, i)); }
                }
                Value::Array(out)
            }
            Value::Object(o) => {
                let mut m = Map::new();
                for (k, x) in o {
                    if nb(seed, i) % 3 != 0 { m.insert(k.clone(), narrow(x, seed, i)); }
                }
                if nb(seed, i) % 7 == 0 { m.insert("zz".into(), json!(1)); }
                Value::Object(m)
            }
            other => if nb(seed, i) % 11 == 0 { json!("*") } else { other.clone() },
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20000))]

        #[test]
        fn gate_matches_model_random_pairs(c in value(), p in value()) {
            prop_assert_eq!(json_subset(&c, &p), model(&c, &p), "c={} p={}", c, p);
        }

        #[test]
        fn gate_matches_model_derived_pairs(p in value(), seed in prop::collection::vec(any::<u8>(), 1..64)) {
            let c = narrow(&p, &seed, &mut 0);
            prop_assert_eq!(json_subset(&c, &p), model(&c, &p), "c={} p={}", c, p);
            // reflexivity (jsub_refl) and the reverse direction
            prop_assert!(json_subset(&p, &p));
            prop_assert_eq!(json_subset(&p, &c), model(&p, &c));
        }

        /// jsub_trans on the real implementation.
        #[test]
        fn gate_is_transitive(p in value(), s1 in prop::collection::vec(any::<u8>(), 1..64),
                              s2 in prop::collection::vec(any::<u8>(), 1..64)) {
            let b = narrow(&p, &s1, &mut 0);
            let c = narrow(&b, &s2, &mut 0);
            if json_subset(&b, &p) && json_subset(&c, &b) {
                prop_assert!(json_subset(&c, &p));
            }
        }
    }

    #[test]
    fn positive_cases_are_well_represented() {
        // guard against a vacuous test: derived pairs must accept a healthy share
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;
        let mut r = TestRunner::default();
        let (mut yes, mut n) = (0, 0);
        for _ in 0..500 {
            let p = value().new_tree(&mut r).unwrap().current();
            let c = narrow(&p, &[1, 2, 3, 4, 5], &mut 0);
            n += 1;
            if json_subset(&c, &p) { yes += 1; }
        }
        assert!(yes * 5 >= n, "only {yes}/{n} accepted");
    }
}
