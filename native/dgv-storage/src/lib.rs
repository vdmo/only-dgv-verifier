//! DGV Storage — trait-based persistence for the enforcement gate.
//!
//! Two backends:
//!   - SqliteStorage  (dev/test, single-file, zero-config)
//!   - PostgresStorage (production, multi-node, connection pooling)
//!
//! Both implement the same async Storage trait so the gate can swap backends
//! without changing business logic.

mod sqlite;
mod postgres;

pub use sqlite::SqliteStorage;
pub use postgres::PostgresStorage;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

// ── Records ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub run_id: String,
    pub request_id: String,
    pub decision_hash: String,
    pub gate_state: String,
    pub reason_codes: String, // JSON array
    pub replay_inputs: String, // JSON object
    pub signature: String,
    pub created_unix_ms: i64,
    /// `decision_hash` of the immediately-preceding stored decision, forming
    /// a hash chain across the whole gate — None only for the very first
    /// decision ever stored. Set by the storage layer itself (inside
    /// `store_decision`, under a lock on the chain tail), never by the
    /// caller, so it can't be forged by passing a stale or chosen value in.
    pub parent_decision_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub token_id: String,
    pub request_id: String,
    pub tool: String,
    pub action: String,
    pub params_hash: String,
    pub expires_unix_ms: i64,
    pub consumed: bool,
    pub consumed_unix_ms: Option<i64>,
    pub decision_hash: String,
    pub signature: String,
    pub created_unix_ms: i64,
    /// Minimum approvals required before this token can be used (0 = no approval needed)
    pub min_approvals: i64,
    /// The agent this token was granted to (the /govern proposer, or the
    /// delegatee for child tokens). Empty for legacy rows predating binding.
    pub granted_to: String,
    /// Delegation lineage: parent token this was derived from (None = root).
    pub parent_token_id: Option<String>,
    /// Delegation depth: 0 = root token issued by /govern; children increment.
    pub delegation_depth: i64,
}

/// Signed delegation record — the receipt-chain evidence that a parent agent
/// minted a strictly-narrower child token for a delegatee.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationRecord {
    pub delegation_id: String,
    pub parent_token_id: String,
    pub child_token_id: String,
    pub delegator_id: String,
    pub delegatee_id: String,
    /// Delegator's Ed25519 signature over the canonical delegation string
    pub signature: String,
    pub created_unix_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub policy_id: String,
    pub tool: String,
    pub action: String,
    pub script: String,
    pub policy_version: String,
    pub created_unix_ms: i64,
    pub active: bool,
    /// Ed25519 signature of the policy script — prevents tampering
    pub signature: Option<String>,
    /// Minimum approvals required before execution (0 = no approval needed)
    pub min_approvals: i64,
    /// Minimum justification length in characters (0 = no minimum)
    pub min_justification_length: i64,
    /// Who may approve. A policy that needs approvals must name at least that many.
    #[serde(default)]
    pub approvers: Vec<String>,
    /// The detail that holds the amount: it must be there and equal the declared amount.
    #[serde(default)]
    pub amount_param: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub actor_id: String,
    pub reason: String,
    pub revoked_unix_ms: i64,
    pub revoked_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitRecord {
    pub key: String,       // e.g., "tenant:agent:tool"
    pub window_start_ms: i64,
    pub count: i64,
    pub max_count: i64,
    pub window_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub token_id: String,
    pub approver_id: String,
    pub approved_unix_ms: i64,
    pub signature: String,
}

/// Registered agent public key.
/// Agents cannot self-register — keys are provisioned by an admin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyRecord {
    pub agent_id: String,
    /// hex-encoded Ed25519 public key (32 bytes)
    pub public_key_hex: String,
    pub registered_unix_ms: i64,
    pub active: bool,
}

/// Registered evidence artifact — a content-addressed record of a governance
/// artifact (transcript, policy bundle, config snapshot) stored externally.
/// The gate keeps the hash + reference, not the blob, matching the
/// presigned-upload pattern: clients store bytes in their own object storage
/// and register the digest here for verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceArtifactRecord {
    pub artifact_id: String,
    /// Declared SHA-256 (hex) of the artifact content
    pub sha256: String,
    pub size_bytes: i64,
    /// Where the bytes live — "s3://…", "file://…", "inline" when content_b64 set
    pub content_ref: Option<String>,
    /// Optional inline payload (base64) for small artifacts
    pub content_b64: Option<String>,
    /// true when the gate verified sha256 against submitted bytes
    pub verified: bool,
    /// Free-form JSON metadata (launch id, run ids, policy revision, …)
    pub metadata: Option<String>,
    pub registered_by: String,
    pub registered_unix_ms: i64,
}

/// One completed call to a verification surface (currently `/verify/:run_id`;
/// intended to also cover a future stateless "verify this receipt" endpoint,
/// hence `run_id` is optional). Recorded regardless of the outcome — a
/// `verified: false` answer is still a completed, billable check, the same
/// way INATE bills a completed tap-sequence validation whether or not it
/// passed. Malformed requests that never reach a verdict are not recorded
/// here at all, so this table only ever holds real, billable events —
/// counting rows is counting usage, with no separate "was this billable"
/// filter needed downstream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationEventRecord {
    pub id: String,
    pub run_id: Option<String>,
    pub verified: bool,
    /// Where the call came from — "gate" for the existing authenticated
    /// /verify/:run_id path today; reserved values for a future public API
    /// ("api") and the offline/WASM tools if they ever choose to report in
    /// ("offline") rather than staying silent and unmetered as they are now.
    pub source: String,
    /// The caller's identity for billing, when known. Empty for the current
    /// /verify/:run_id path, which has no API-key concept yet — see the
    /// gate's own note on this at the call site.
    pub api_key_id: String,
    pub created_unix_ms: i64,
}

/// Aggregate usage over a window — the shape an invoice or a dashboard reads,
/// not a replacement for the row-level record above (which stays the source
/// of truth; this is always re-derivable from it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationUsageSummary {
    pub since_unix_ms: i64,
    pub total: i64,
    pub verified_true: i64,
    pub verified_false: i64,
}

/// R2 (AARM): one action evaluated for an agent, recorded so the gate can
/// accumulate context about what this agent has done earlier in the same
/// session. Keyed by agent_id — the same stable identity already used for
/// revocations and rate limiting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionActionRecord {
    pub agent_id: String,
    pub request_id: String,
    pub tool: String,
    pub action: String,
    pub risk_level: Option<String>,
    pub gate_state: String,
    pub created_unix_ms: i64,
}

/// AARM R4 DEFER: a /govern decision that couldn't be finalized because real
/// quorum confirmation (multiple peers configured, `quorum_size > 1`) didn't
/// complete within the timeout — genuinely "pending more information," not a
/// confirmed revocation. Resolved later via POST /resolve/:pending_token
/// once quorum clears, or expires to a fail-closed DENY.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDecisionRecord {
    pub pending_token: String,
    pub request_id: String,
    pub agent_id: String,
    pub workflow: String,
    pub tool: String,
    pub action: String,
    pub params_json: String,
    pub justification: String,
    pub risk_level: String,
    pub identity_json: String,
    pub tenant_id: Option<String>,
    pub context_hash: Option<String>,
    pub reason: String,
    pub created_unix_ms: i64,
    pub expires_unix_ms: i64,
    pub resolved: bool,
}

// ── Storage trait ────────────────────────────────────────────────────────────

#[async_trait]
pub trait Storage: Send + Sync {
    // Decisions
    async fn store_decision(&self, d: DecisionRecord) -> Result<(), StorageError>;
    async fn get_decision(&self, run_id: &str) -> Result<Option<DecisionRecord>, StorageError>;
    async fn get_decision_by_request_id(&self, request_id: &str) -> Result<Option<DecisionRecord>, StorageError>;
    /// The decision a token was issued for. Request ids are chosen by callers and may repeat; hashes identify content.
    async fn get_decision_by_hash(&self, decision_hash: &str) -> Result<Option<DecisionRecord>, StorageError>;
    /// Decisions in chain order (oldest first), for offline export/verification.
    /// `after_unix_ms` paginates by `created_unix_ms` strictly greater-than.
    async fn list_decisions_chained(&self, after_unix_ms: i64, limit: i64) -> Result<Vec<DecisionRecord>, StorageError>;

    // Tokens
    async fn store_token(&self, t: TokenRecord) -> Result<(), StorageError>;
    async fn get_token(&self, token_id: &str) -> Result<Option<TokenRecord>, StorageError>;
    async fn mark_token_consumed(&self, token_id: &str, consumed_unix_ms: i64) -> Result<(), StorageError>;

    // Delegations
    async fn store_delegation(&self, d: DelegationRecord) -> Result<(), StorageError>;
    async fn get_delegation(&self, child_token_id: &str) -> Result<Option<DelegationRecord>, StorageError>;

    // Policies
    async fn store_policy(&self, p: PolicyRecord) -> Result<(), StorageError>;
    async fn get_active_policy(&self, tool: &str, action: &str) -> Result<Option<PolicyRecord>, StorageError>;
    async fn deactivate_policy(&self, policy_id: &str) -> Result<(), StorageError>;
    /// All versions for a tool+action, newest first (includes inactive).
    async fn list_policy_versions(&self, tool: &str, action: &str) -> Result<Vec<PolicyRecord>, StorageError>;
    /// Reactivate a specific policy version: sets it active and deactivates all
    /// other versions for the same tool+action.
    async fn reactivate_policy(&self, policy_id: &str) -> Result<(), StorageError>;
    /// Every currently-active policy — feeds the governance revision digest.
    async fn list_active_policies(&self) -> Result<Vec<PolicyRecord>, StorageError>;

    // Revocations
    async fn store_revocation(&self, r: RevocationRecord) -> Result<(), StorageError>;
    async fn check_revocation(&self, actor_id: &str) -> Result<Option<RevocationRecord>, StorageError>;
    async fn list_revocations(&self) -> Result<Vec<RevocationRecord>, StorageError>;

    // Rate limiting
    async fn check_and_increment_rate(&self, key: &str, max_count: i64, window_ms: i64) -> Result<bool, StorageError>;

    // Multi-tenant
    async fn store_tenant_policy(&self, tenant_id: &str, p: PolicyRecord) -> Result<(), StorageError>;
    async fn get_tenant_active_policy(&self, tenant_id: &str, tool: &str, action: &str) -> Result<Option<PolicyRecord>, StorageError>;

    // Approvals
    async fn store_approval(&self, a: ApprovalRecord) -> Result<(), StorageError>;
    async fn count_approvals(&self, token_id: &str) -> Result<i64, StorageError>;
    /// Who has approved a token.
    async fn list_approvers(&self, token_id: &str) -> Result<Vec<String>, StorageError>;

    // Agent key registry
    async fn register_agent_key(&self, k: AgentKeyRecord) -> Result<(), StorageError>;
    async fn get_agent_key(&self, agent_id: &str) -> Result<Option<AgentKeyRecord>, StorageError>;
    async fn deactivate_agent_key(&self, agent_id: &str) -> Result<(), StorageError>;

    // Evidence artifacts
    async fn store_evidence_artifact(&self, a: EvidenceArtifactRecord) -> Result<(), StorageError>;
    /// Register a new artifact. An id that is already taken is a `Conflict`; nothing is overwritten.
    async fn insert_evidence_artifact(&self, a: EvidenceArtifactRecord) -> Result<(), StorageError>;
    async fn get_evidence_artifact(&self, artifact_id: &str) -> Result<Option<EvidenceArtifactRecord>, StorageError>;
    async fn list_evidence_artifacts(&self, limit: i64) -> Result<Vec<EvidenceArtifactRecord>, StorageError>;

    // Session context (R2: accumulated context of prior actions in a session)
    async fn record_session_action(&self, s: SessionActionRecord) -> Result<(), StorageError>;
    /// Most recent `limit` actions for this agent, newest first.
    async fn get_session_context(&self, agent_id: &str, limit: i64) -> Result<Vec<SessionActionRecord>, StorageError>;

    // Pending decisions (R4: DEFER)
    async fn store_pending_decision(&self, p: PendingDecisionRecord) -> Result<(), StorageError>;
    async fn get_pending_decision(&self, pending_token: &str) -> Result<Option<PendingDecisionRecord>, StorageError>;
    async fn mark_pending_resolved(&self, pending_token: &str) -> Result<(), StorageError>;

    // Verification usage (billing readiness for the metered verification API)
    async fn record_verification_event(&self, e: VerificationEventRecord) -> Result<(), StorageError>;
    /// Aggregate usage since `since_unix_ms`, optionally scoped to one
    /// `api_key_id` (None = every caller, the shape the admin usage route
    /// wants today before per-customer keys exist).
    async fn verification_usage_summary(
        &self,
        since_unix_ms: i64,
        api_key_id: Option<&str>,
    ) -> Result<VerificationUsageSummary, StorageError>;

    // Tool circuit breakers
    async fn save_tool_circuit(&self, c: ToolCircuitRecord) -> Result<(), StorageError>;
    async fn list_tool_circuits(&self) -> Result<Vec<ToolCircuitRecord>, StorageError>;
    /// The decision with this hash that was made at this moment: the one a token was issued from.
    async fn get_decision_issued_at(&self, decision_hash: &str, created_unix_ms: i64) -> Result<Option<DecisionRecord>, StorageError>;
    /// How many records the log holds and the hash of the newest, read together.
    async fn log_head(&self) -> Result<LogHead, StorageError>;

    // Health
    async fn ping(&self) -> Result<(), StorageError>;
}

/// Where the decision log stands: how many records it holds and the hash of the newest. Both come from one read.
#[derive(Debug, Clone)]
pub struct LogHead {
    pub count: i64,
    pub head_decision_hash: Option<String>,
}

/// A tool's circuit breaker, kept so that a restart does not reopen a closed tool.
#[derive(Debug, Clone)]
pub struct ToolCircuitRecord {
    pub tool: String,
    pub consecutive_failures: i64,
    pub opened_at_ms: Option<i64>,
    pub circuit_open: bool,
}

#[derive(Debug)]
pub enum StorageError {
    Sqlx(sqlx::Error),
    NotFound,
    Conflict,
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::Sqlx(e) => write!(f, "storage error: {}", e),
            StorageError::NotFound => write!(f, "not found"),
            StorageError::Conflict => write!(f, "conflict"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<sqlx::Error> for StorageError {
    fn from(e: sqlx::Error) -> Self {
        match e {
            sqlx::Error::RowNotFound => StorageError::NotFound,
            sqlx::Error::Database(ref d) if d.is_unique_violation() => StorageError::Conflict,
            other => StorageError::Sqlx(other),
        }
    }
}
