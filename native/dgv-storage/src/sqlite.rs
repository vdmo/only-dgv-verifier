//! SQLite storage backend.
//!
//! Uses sqlx with the `sqlite` feature. Single-file, zero-config.
//! Good for development, testing, and single-node deployments.

use async_trait::async_trait;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};
use sqlx::Row;
use std::str::FromStr;

use crate::{
    AgentKeyRecord, ApprovalRecord, DecisionRecord, DelegationRecord,
    EvidenceArtifactRecord, PendingDecisionRecord, PolicyRecord, RevocationRecord,
    SessionActionRecord, Storage, StorageError, TokenRecord, VerificationEventRecord,
    VerificationUsageSummary,
};

pub struct SqliteStorage {
    pool: SqlitePool,
    /// Decisions are written one at a time: each links to the one before it.
    chain: tokio::sync::Mutex<()>,
}

impl SqliteStorage {
    pub async fn new(database_url: &str) -> Result<Self, StorageError> {
        let opts = SqliteConnectOptions::from_str(database_url)?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        // The tables are changed on a pool of their own, which is then closed: a connection that prepared a query
        // before a column was added would otherwise keep reading rows with the old column count and panic.
        // (An in-memory database lives only as long as its pool, so it is changed on the pool it keeps.)
        let pool = if database_url.contains(":memory:") {
            let pool = SqlitePool::connect_with(opts).await?;
            Self::migrate(&pool).await?;
            pool
        } else {
            let setup = SqlitePool::connect_with(opts.clone()).await?;
            Self::migrate(&setup).await?;
            setup.close().await;
            SqlitePool::connect_with(opts).await?
        };
        Ok(Self { pool, chain: tokio::sync::Mutex::new(()) })
    }

    /// In-memory database for tests.
    pub async fn in_memory() -> Result<Self, StorageError> {
        Self::new("sqlite::memory:").await
    }

    async fn migrate(pool: &SqlitePool) -> Result<(), StorageError> {
        // SQLite does support multiple statements, but split for consistency
        // with Postgres and clearer error reporting.
        let statements = [
            r#"CREATE TABLE IF NOT EXISTS decisions (
                run_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                decision_hash TEXT NOT NULL,
                gate_state TEXT NOT NULL,
                reason_codes TEXT NOT NULL,
                replay_inputs TEXT NOT NULL,
                signature TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS tokens (
                token_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL,
                params_hash TEXT NOT NULL,
                expires_unix_ms INTEGER NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                consumed_unix_ms INTEGER,
                decision_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL,
                min_approvals INTEGER NOT NULL DEFAULT 0,
                granted_to TEXT NOT NULL DEFAULT '',
                parent_token_id TEXT,
                delegation_depth INTEGER NOT NULL DEFAULT 0
            )"#,
            r#"CREATE TABLE IF NOT EXISTS delegations (
                delegation_id TEXT PRIMARY KEY,
                parent_token_id TEXT NOT NULL,
                child_token_id TEXT NOT NULL UNIQUE,
                delegator_id TEXT NOT NULL,
                delegatee_id TEXT NOT NULL,
                signature TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS policies (
                policy_id TEXT PRIMARY KEY,
                tool TEXT NOT NULL,
                action TEXT NOT NULL,
                script TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                signature TEXT,
                min_approvals INTEGER NOT NULL DEFAULT 0,
                min_justification_length INTEGER NOT NULL DEFAULT 0
            )"#,
            "CREATE INDEX IF NOT EXISTS idx_policy_lookup ON policies(tool, action, active)",
            r#"CREATE TABLE IF NOT EXISTS tenant_policies (
                tenant_id TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL,
                script TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                signature TEXT,
                min_approvals INTEGER NOT NULL DEFAULT 0,
                min_justification_length INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (tenant_id, policy_id)
            )"#,
            "CREATE INDEX IF NOT EXISTS idx_tenant_policy ON tenant_policies(tenant_id, tool, action, active)",
            r#"CREATE TABLE IF NOT EXISTS revocations (
                actor_id TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                revoked_unix_ms INTEGER NOT NULL,
                revoked_by TEXT NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS rate_limits (
                key TEXT NOT NULL,
                window_start_ms INTEGER NOT NULL,
                count INTEGER NOT NULL,
                max_count INTEGER NOT NULL,
                window_ms INTEGER NOT NULL,
                PRIMARY KEY (key, window_start_ms)
            )"#,
            r#"CREATE TABLE IF NOT EXISTS approvals (
                token_id TEXT NOT NULL,
                approver_id TEXT NOT NULL,
                approved_unix_ms INTEGER NOT NULL,
                signature TEXT NOT NULL,
                PRIMARY KEY (token_id, approver_id)
            )"#,
            r#"CREATE TABLE IF NOT EXISTS agent_keys (
                agent_id TEXT PRIMARY KEY,
                public_key_hex TEXT NOT NULL,
                registered_unix_ms INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            )"#,
            r#"CREATE TABLE IF NOT EXISTS evidence_artifacts (
                artifact_id TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                content_ref TEXT,
                content_b64 TEXT,
                verified INTEGER NOT NULL DEFAULT 0,
                metadata TEXT,
                registered_by TEXT NOT NULL,
                registered_unix_ms INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS session_actions (
                agent_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_level TEXT,
                gate_state TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL
            )"#,
            "CREATE INDEX IF NOT EXISTS idx_session_actions_agent ON session_actions(agent_id, created_unix_ms DESC)",
            r#"CREATE TABLE IF NOT EXISTS decision_chain_tail (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                latest_decision_hash TEXT
            )"#,
            r#"CREATE TABLE IF NOT EXISTS pending_decisions (
                pending_token TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                workflow TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL,
                params_json TEXT NOT NULL,
                justification TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                identity_json TEXT NOT NULL,
                tenant_id TEXT,
                context_hash TEXT,
                reason TEXT NOT NULL,
                created_unix_ms INTEGER NOT NULL,
                expires_unix_ms INTEGER NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0
            )"#,
            r#"CREATE TABLE IF NOT EXISTS tool_circuits (
                tool TEXT PRIMARY KEY,
                consecutive_failures INTEGER NOT NULL,
                opened_at_ms INTEGER,
                circuit_open INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS verification_events (
                id TEXT PRIMARY KEY,
                run_id TEXT,
                verified INTEGER NOT NULL,
                source TEXT NOT NULL,
                api_key_id TEXT NOT NULL DEFAULT '',
                created_unix_ms INTEGER NOT NULL
            )"#,
            "CREATE INDEX IF NOT EXISTS idx_verification_events_created ON verification_events(created_unix_ms)",
            "CREATE INDEX IF NOT EXISTS idx_verification_events_key ON verification_events(api_key_id, created_unix_ms)",
        ];
        for stmt in statements {
            sqlx::query(stmt).execute(pool).await?;
        }
        // Backfill columns added after initial release — SQLite has no
        // ADD COLUMN IF NOT EXISTS, so ignore "duplicate column" failures.
        for alter in [
            "ALTER TABLE tokens ADD COLUMN granted_to TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE tokens ADD COLUMN parent_token_id TEXT",
            "ALTER TABLE tokens ADD COLUMN delegation_depth INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE decisions ADD COLUMN parent_decision_hash TEXT",
            "ALTER TABLE policies ADD COLUMN approvers TEXT",
            "ALTER TABLE policies ADD COLUMN amount_param TEXT",
            "ALTER TABLE tenant_policies ADD COLUMN approvers TEXT",
            "ALTER TABLE tenant_policies ADD COLUMN amount_param TEXT",
        ] {
            let _ = sqlx::query(alter).execute(pool).await;
        }
        // Seed the chain tail row once. Ignored if it already exists.
        let _ = sqlx::query("INSERT OR IGNORE INTO decision_chain_tail (id, latest_decision_hash) VALUES (1, NULL)")
            .execute(pool)
            .await;
        Ok(())
    }
}

#[async_trait]
impl Storage for SqliteStorage {
    async fn store_decision(&self, d: DecisionRecord) -> Result<(), StorageError> {
        // Chained under one transaction: read the current tail, insert this
        // decision pointing at it, advance the tail. The transaction takes
        // SQLite's writer lock before it reads: one that reads first and
        // writes later is rejected when another write lands in between.
        let _turn = self.chain.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let parent_decision_hash: Option<String> =
            sqlx::query("SELECT latest_decision_hash FROM decision_chain_tail WHERE id = 1")
                .fetch_one(&mut *tx)
                .await?
                .get("latest_decision_hash");
        sqlx::query(
            r#"INSERT INTO decisions
               (run_id, request_id, decision_hash, gate_state, reason_codes, replay_inputs, signature, created_unix_ms, parent_decision_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&d.run_id)
        .bind(&d.request_id)
        .bind(&d.decision_hash)
        .bind(&d.gate_state)
        .bind(&d.reason_codes)
        .bind(&d.replay_inputs)
        .bind(&d.signature)
        .bind(d.created_unix_ms)
        .bind(&parent_decision_hash)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE decision_chain_tail SET latest_decision_hash = ? WHERE id = 1")
            .bind(&d.decision_hash)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_decision(&self, run_id: &str) -> Result<Option<DecisionRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM decisions WHERE run_id = ?")
            .bind(run_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(DecisionRecord {
                run_id: r.get("run_id"),
                request_id: r.get("request_id"),
                decision_hash: r.get("decision_hash"),
                gate_state: r.get("gate_state"),
                reason_codes: r.get("reason_codes"),
                replay_inputs: r.get("replay_inputs"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
                parent_decision_hash: r.get("parent_decision_hash"),
            })),
            None => Ok(None),
        }
    }

    async fn get_decision_by_request_id(&self, request_id: &str) -> Result<Option<DecisionRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM decisions WHERE request_id = ? ORDER BY created_unix_ms DESC LIMIT 1")
            .bind(request_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(DecisionRecord {
                run_id: r.get("run_id"),
                request_id: r.get("request_id"),
                decision_hash: r.get("decision_hash"),
                gate_state: r.get("gate_state"),
                reason_codes: r.get("reason_codes"),
                replay_inputs: r.get("replay_inputs"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
                parent_decision_hash: r.get("parent_decision_hash"),
            })),
            None => Ok(None),
        }
    }

    async fn get_decision_by_hash(&self, decision_hash: &str) -> Result<Option<DecisionRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM decisions WHERE decision_hash = ? ORDER BY created_unix_ms DESC LIMIT 1")
            .bind(decision_hash)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(DecisionRecord {
                run_id: r.get("run_id"),
                request_id: r.get("request_id"),
                decision_hash: r.get("decision_hash"),
                gate_state: r.get("gate_state"),
                reason_codes: r.get("reason_codes"),
                replay_inputs: r.get("replay_inputs"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
                parent_decision_hash: r.get("parent_decision_hash"),
            })),
            None => Ok(None),
        }
    }

    async fn get_decision_issued_at(&self, decision_hash: &str, created_unix_ms: i64) -> Result<Option<DecisionRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM decisions WHERE decision_hash = ? AND created_unix_ms = ? LIMIT 1")
            .bind(decision_hash)
            .bind(created_unix_ms)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(DecisionRecord {
                run_id: r.get("run_id"),
                request_id: r.get("request_id"),
                decision_hash: r.get("decision_hash"),
                gate_state: r.get("gate_state"),
                reason_codes: r.get("reason_codes"),
                replay_inputs: r.get("replay_inputs"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
                parent_decision_hash: r.get("parent_decision_hash"),
            })),
            None => Ok(None),
        }
    }

    async fn log_head(&self) -> Result<crate::LogHead, StorageError> {
        // one statement, so the count and the newest hash come from the same moment
        let row = sqlx::query(
            "SELECT latest_decision_hash, (SELECT COUNT(*) FROM decisions) AS n FROM decision_chain_tail WHERE id = 1",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(crate::LogHead { count: row.get::<i64, _>("n"), head_decision_hash: row.get("latest_decision_hash") })
    }

    async fn save_tool_circuit(&self, c: crate::ToolCircuitRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT INTO tool_circuits (tool, consecutive_failures, opened_at_ms, circuit_open)
               VALUES (?, ?, ?, ?)
               ON CONFLICT (tool) DO UPDATE SET consecutive_failures = excluded.consecutive_failures,
                 opened_at_ms = excluded.opened_at_ms, circuit_open = excluded.circuit_open"#,
        )
        .bind(&c.tool)
        .bind(c.consecutive_failures)
        .bind(c.opened_at_ms)
        .bind(c.circuit_open)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_tool_circuits(&self) -> Result<Vec<crate::ToolCircuitRecord>, StorageError> {
        let rows = sqlx::query("SELECT * FROM tool_circuits").fetch_all(&self.pool).await?;
        Ok(rows
            .into_iter()
            .map(|r| crate::ToolCircuitRecord {
                tool: r.get("tool"),
                consecutive_failures: r.get("consecutive_failures"),
                opened_at_ms: r.get("opened_at_ms"),
                circuit_open: r.get::<i64, _>("circuit_open") != 0,
            })
            .collect())
    }

    async fn list_decisions_chained(&self, after_unix_ms: i64, limit: i64) -> Result<Vec<DecisionRecord>, StorageError> {
        let rows = sqlx::query(
            "SELECT * FROM decisions WHERE created_unix_ms > ? ORDER BY created_unix_ms ASC, rowid ASC LIMIT ?",
        )
        .bind(after_unix_ms)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| DecisionRecord {
                run_id: r.get("run_id"),
                request_id: r.get("request_id"),
                decision_hash: r.get("decision_hash"),
                gate_state: r.get("gate_state"),
                reason_codes: r.get("reason_codes"),
                replay_inputs: r.get("replay_inputs"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
                parent_decision_hash: r.get("parent_decision_hash"),
            })
            .collect())
    }

    async fn store_token(&self, t: TokenRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT INTO tokens
               (token_id, request_id, tool, action, params_hash, expires_unix_ms, consumed, consumed_unix_ms, decision_hash, signature, created_unix_ms, min_approvals, granted_to, parent_token_id, delegation_depth)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&t.token_id)
        .bind(&t.request_id)
        .bind(&t.tool)
        .bind(&t.action)
        .bind(&t.params_hash)
        .bind(t.expires_unix_ms)
        .bind(t.consumed)
        .bind(t.consumed_unix_ms)
        .bind(&t.decision_hash)
        .bind(&t.signature)
        .bind(t.created_unix_ms)
        .bind(t.min_approvals)
        .bind(&t.granted_to)
        .bind(&t.parent_token_id)
        .bind(t.delegation_depth)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_token(&self, token_id: &str) -> Result<Option<TokenRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM tokens WHERE token_id = ?")
            .bind(token_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(TokenRecord {
                token_id: r.get("token_id"),
                request_id: r.get("request_id"),
                tool: r.get("tool"),
                action: r.get("action"),
                params_hash: r.get("params_hash"),
                expires_unix_ms: r.get("expires_unix_ms"),
                consumed: r.get::<i64, _>("consumed") != 0,
                consumed_unix_ms: r.get("consumed_unix_ms"),
                decision_hash: r.get("decision_hash"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
                min_approvals: r.get("min_approvals"),
                granted_to: r.get("granted_to"),
                parent_token_id: r.get("parent_token_id"),
                delegation_depth: r.get("delegation_depth"),
            })),
            None => Ok(None),
        }
    }

    async fn store_delegation(&self, d: DelegationRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT INTO delegations
               (delegation_id, parent_token_id, child_token_id, delegator_id, delegatee_id, signature, created_unix_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&d.delegation_id)
        .bind(&d.parent_token_id)
        .bind(&d.child_token_id)
        .bind(&d.delegator_id)
        .bind(&d.delegatee_id)
        .bind(&d.signature)
        .bind(d.created_unix_ms)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_delegation(&self, child_token_id: &str) -> Result<Option<DelegationRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM delegations WHERE child_token_id = ?")
            .bind(child_token_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(DelegationRecord {
                delegation_id: r.get("delegation_id"),
                parent_token_id: r.get("parent_token_id"),
                child_token_id: r.get("child_token_id"),
                delegator_id: r.get("delegator_id"),
                delegatee_id: r.get("delegatee_id"),
                signature: r.get("signature"),
                created_unix_ms: r.get("created_unix_ms"),
            })),
            None => Ok(None),
        }
    }

    async fn mark_token_consumed(&self, token_id: &str, consumed_unix_ms: i64) -> Result<(), StorageError> {
        let result = sqlx::query(
            r#"UPDATE tokens SET consumed = 1, consumed_unix_ms = ? WHERE token_id = ? AND consumed = 0"#,
        )
        .bind(consumed_unix_ms)
        .bind(token_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StorageError::Conflict); // already consumed
        }
        Ok(())
    }

    async fn store_policy(&self, p: PolicyRecord) -> Result<(), StorageError> {
        // Deactivate existing active policies for this tool+action
        sqlx::query("UPDATE policies SET active = 0 WHERE tool = ? AND action = ? AND active = 1")
            .bind(&p.tool)
            .bind(&p.action)
            .execute(&self.pool)
            .await?;
        // Insert new active policy
        sqlx::query(
            r#"INSERT INTO policies
               (policy_id, tool, action, script, policy_version, created_unix_ms, active, signature, min_approvals, min_justification_length, approvers, amount_param)
               VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)"#,
        )
        .bind(&p.policy_id)
        .bind(&p.tool)
        .bind(&p.action)
        .bind(&p.script)
        .bind(&p.policy_version)
        .bind(p.created_unix_ms)
        .bind(&p.signature)
        .bind(p.min_approvals)
        .bind(p.min_justification_length)
        .bind(serde_json::to_string(&p.approvers).unwrap_or_default())
        .bind(&p.amount_param)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_active_policy(&self, tool: &str, action: &str) -> Result<Option<PolicyRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM policies WHERE tool = ? AND action = ? AND active = 1 ORDER BY created_unix_ms DESC LIMIT 1")
            .bind(tool)
            .bind(action)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(PolicyRecord {
                policy_id: r.get("policy_id"),
                tool: r.get("tool"),
                action: r.get("action"),
                script: r.get("script"),
                policy_version: r.get("policy_version"),
                created_unix_ms: r.get("created_unix_ms"),
                active: r.get::<i64, _>("active") != 0,
                signature: r.get("signature"),
                min_approvals: r.get("min_approvals"),
                min_justification_length: r.get("min_justification_length"),
                // unreadable counts as nobody listed, which approves nothing
                approvers: r.get::<Option<String>, _>("approvers")
                    .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
                amount_param: r.get("amount_param"),
            })),
            None => Ok(None),
        }
    }

    async fn deactivate_policy(&self, policy_id: &str) -> Result<(), StorageError> {
        sqlx::query("UPDATE policies SET active = 0 WHERE policy_id = ?")
            .bind(policy_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_policy_versions(&self, tool: &str, action: &str) -> Result<Vec<PolicyRecord>, StorageError> {
        let rows = sqlx::query("SELECT * FROM policies WHERE tool = ? AND action = ? ORDER BY created_unix_ms DESC")
            .bind(tool)
            .bind(action)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| PolicyRecord {
                policy_id: r.get("policy_id"),
                tool: r.get("tool"),
                action: r.get("action"),
                script: r.get("script"),
                policy_version: r.get("policy_version"),
                created_unix_ms: r.get("created_unix_ms"),
                active: r.get::<i64, _>("active") != 0,
                signature: r.get("signature"),
                min_approvals: r.get("min_approvals"),
                min_justification_length: r.get("min_justification_length"),
                // unreadable counts as nobody listed, which approves nothing
                approvers: r.get::<Option<String>, _>("approvers")
                    .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
                amount_param: r.get("amount_param"),
            })
            .collect())
    }

    async fn reactivate_policy(&self, policy_id: &str) -> Result<(), StorageError> {
        // Look up the policy to find its tool+action scope
        let row = sqlx::query("SELECT tool, action FROM policies WHERE policy_id = ?")
            .bind(policy_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StorageError::NotFound)?;
        let tool: String = row.get("tool");
        let action: String = row.get("action");

        // Deactivate all versions for this tool+action, then activate the target
        sqlx::query("UPDATE policies SET active = 0 WHERE tool = ? AND action = ?")
            .bind(&tool)
            .bind(&action)
            .execute(&self.pool)
            .await?;
        sqlx::query("UPDATE policies SET active = 1 WHERE policy_id = ?")
            .bind(policy_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_active_policies(&self) -> Result<Vec<PolicyRecord>, StorageError> {
        let rows = sqlx::query("SELECT * FROM policies WHERE active = 1 ORDER BY tool, action")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| PolicyRecord {
                policy_id: r.get("policy_id"),
                tool: r.get("tool"),
                action: r.get("action"),
                script: r.get("script"),
                policy_version: r.get("policy_version"),
                created_unix_ms: r.get("created_unix_ms"),
                active: r.get::<i64, _>("active") != 0,
                signature: r.get("signature"),
                min_approvals: r.get("min_approvals"),
                min_justification_length: r.get("min_justification_length"),
                // unreadable counts as nobody listed, which approves nothing
                approvers: r.get::<Option<String>, _>("approvers")
                    .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
                amount_param: r.get("amount_param"),
            })
            .collect())
    }

    async fn store_revocation(&self, r: RevocationRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT OR REPLACE INTO revocations (actor_id, reason, revoked_unix_ms, revoked_by)
               VALUES (?, ?, ?, ?)"#,
        )
        .bind(&r.actor_id)
        .bind(&r.reason)
        .bind(r.revoked_unix_ms)
        .bind(&r.revoked_by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn check_revocation(&self, actor_id: &str) -> Result<Option<RevocationRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM revocations WHERE actor_id = ?")
            .bind(actor_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(RevocationRecord {
                actor_id: r.get("actor_id"),
                reason: r.get("reason"),
                revoked_unix_ms: r.get("revoked_unix_ms"),
                revoked_by: r.get("revoked_by"),
            })),
            None => Ok(None),
        }
    }

    async fn list_revocations(&self) -> Result<Vec<RevocationRecord>, StorageError> {
        let rows = sqlx::query("SELECT * FROM revocations ORDER BY revoked_unix_ms DESC")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| RevocationRecord {
                actor_id: r.get("actor_id"),
                reason: r.get("reason"),
                revoked_unix_ms: r.get("revoked_unix_ms"),
                revoked_by: r.get("revoked_by"),
            })
            .collect())
    }

    async fn check_and_increment_rate(&self, key: &str, max_count: i64, window_ms: i64) -> Result<bool, StorageError> {
        let now = chrono::Utc::now().timestamp_millis();
        let window_start = now - (now % window_ms);

        // Counted in one statement: requests arriving together cannot each start the count again.
        if max_count < 1 {
            return Ok(false);
        }
        let result = sqlx::query(
            r#"INSERT INTO rate_limits (key, window_start_ms, count, max_count, window_ms)
               VALUES (?, ?, 1, ?, ?)
               ON CONFLICT (key, window_start_ms) DO UPDATE
               SET count = rate_limits.count + 1, max_count = excluded.max_count
               WHERE rate_limits.count < excluded.max_count"#,
        )
        .bind(key)
        .bind(window_start)
        .bind(max_count)
        .bind(window_ms)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn store_tenant_policy(&self, tenant_id: &str, p: PolicyRecord) -> Result<(), StorageError> {
        // Deactivate existing active tenant policies
        sqlx::query("UPDATE tenant_policies SET active = 0 WHERE tenant_id = ? AND tool = ? AND action = ? AND active = 1")
            .bind(tenant_id)
            .bind(&p.tool)
            .bind(&p.action)
            .execute(&self.pool)
            .await?;
        sqlx::query(
            r#"INSERT INTO tenant_policies
               (tenant_id, policy_id, tool, action, script, policy_version, created_unix_ms, active, signature, min_approvals, min_justification_length, approvers, amount_param)
               VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)"#,
        )
        .bind(tenant_id)
        .bind(&p.policy_id)
        .bind(&p.tool)
        .bind(&p.action)
        .bind(&p.script)
        .bind(&p.policy_version)
        .bind(p.created_unix_ms)
        .bind(&p.signature)
        .bind(p.min_approvals)
        .bind(p.min_justification_length)
        .bind(serde_json::to_string(&p.approvers).unwrap_or_default())
        .bind(&p.amount_param)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_tenant_active_policy(&self, tenant_id: &str, tool: &str, action: &str) -> Result<Option<PolicyRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM tenant_policies WHERE tenant_id = ? AND tool = ? AND action = ? AND active = 1 ORDER BY created_unix_ms DESC LIMIT 1")
            .bind(tenant_id)
            .bind(tool)
            .bind(action)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(PolicyRecord {
                policy_id: r.get("policy_id"),
                tool: r.get("tool"),
                action: r.get("action"),
                script: r.get("script"),
                policy_version: r.get("policy_version"),
                created_unix_ms: r.get("created_unix_ms"),
                active: r.get::<i64, _>("active") != 0,
                signature: r.get("signature"),
                min_approvals: r.get("min_approvals"),
                min_justification_length: r.get("min_justification_length"),
                // unreadable counts as nobody listed, which approves nothing
                approvers: r.get::<Option<String>, _>("approvers")
                    .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default(),
                amount_param: r.get("amount_param"),
            })),
            None => Ok(None),
        }
    }

    async fn store_approval(&self, a: ApprovalRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT OR REPLACE INTO approvals
               (token_id, approver_id, approved_unix_ms, signature)
               VALUES (?, ?, ?, ?)"#,
        )
        .bind(&a.token_id)
        .bind(&a.approver_id)
        .bind(a.approved_unix_ms)
        .bind(&a.signature)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn count_approvals(&self, token_id: &str) -> Result<i64, StorageError> {
        let row = sqlx::query("SELECT COUNT(*) as cnt FROM approvals WHERE token_id = ?")
            .bind(token_id)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("cnt"))
    }

    async fn list_approvers(&self, token_id: &str) -> Result<Vec<String>, StorageError> {
        let rows = sqlx::query("SELECT approver_id FROM approvals WHERE token_id = ? ORDER BY approver_id")
            .bind(token_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get::<String, _>("approver_id")).collect())
    }

    async fn register_agent_key(&self, k: AgentKeyRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT OR REPLACE INTO agent_keys
               (agent_id, public_key_hex, registered_unix_ms, active)
               VALUES (?, ?, ?, ?)"#,
        )
        .bind(&k.agent_id)
        .bind(&k.public_key_hex)
        .bind(k.registered_unix_ms)
        .bind(k.active)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_agent_key(&self, agent_id: &str) -> Result<Option<AgentKeyRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM agent_keys WHERE agent_id = ?")
            .bind(agent_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(AgentKeyRecord {
                agent_id: r.get("agent_id"),
                public_key_hex: r.get("public_key_hex"),
                registered_unix_ms: r.get("registered_unix_ms"),
                active: r.get::<i64, _>("active") != 0,
            })),
            None => Ok(None),
        }
    }

    async fn deactivate_agent_key(&self, agent_id: &str) -> Result<(), StorageError> {
        sqlx::query("UPDATE agent_keys SET active = 0 WHERE agent_id = ?")
            .bind(agent_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn store_evidence_artifact(&self, a: EvidenceArtifactRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT OR REPLACE INTO evidence_artifacts
               (artifact_id, sha256, size_bytes, content_ref, content_b64, verified, metadata, registered_by, registered_unix_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&a.artifact_id)
        .bind(&a.sha256)
        .bind(a.size_bytes)
        .bind(&a.content_ref)
        .bind(&a.content_b64)
        .bind(a.verified as i64)
        .bind(&a.metadata)
        .bind(&a.registered_by)
        .bind(a.registered_unix_ms)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn insert_evidence_artifact(&self, a: EvidenceArtifactRecord) -> Result<(), StorageError> {
        let result = sqlx::query(
            r#"INSERT OR IGNORE INTO evidence_artifacts
               (artifact_id, sha256, size_bytes, content_ref, content_b64, verified, metadata, registered_by, registered_unix_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&a.artifact_id)
        .bind(&a.sha256)
        .bind(a.size_bytes)
        .bind(&a.content_ref)
        .bind(&a.content_b64)
        .bind(a.verified as i64)
        .bind(&a.metadata)
        .bind(&a.registered_by)
        .bind(a.registered_unix_ms)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StorageError::Conflict); // already registered
        }
        Ok(())
    }

    async fn get_evidence_artifact(&self, artifact_id: &str) -> Result<Option<EvidenceArtifactRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM evidence_artifacts WHERE artifact_id = ?")
            .bind(artifact_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| EvidenceArtifactRecord {
            artifact_id: r.get("artifact_id"),
            sha256: r.get("sha256"),
            size_bytes: r.get("size_bytes"),
            content_ref: r.get("content_ref"),
            content_b64: r.get("content_b64"),
            verified: r.get::<i64, _>("verified") != 0,
            metadata: r.get("metadata"),
            registered_by: r.get("registered_by"),
            registered_unix_ms: r.get("registered_unix_ms"),
        }))
    }

    async fn list_evidence_artifacts(&self, limit: i64) -> Result<Vec<EvidenceArtifactRecord>, StorageError> {
        let rows = sqlx::query("SELECT * FROM evidence_artifacts ORDER BY registered_unix_ms DESC LIMIT ?")
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| EvidenceArtifactRecord {
                artifact_id: r.get("artifact_id"),
                sha256: r.get("sha256"),
                size_bytes: r.get("size_bytes"),
                content_ref: r.get("content_ref"),
                content_b64: r.get("content_b64"),
                verified: r.get::<i64, _>("verified") != 0,
                metadata: r.get("metadata"),
                registered_by: r.get("registered_by"),
                registered_unix_ms: r.get("registered_unix_ms"),
            })
            .collect())
    }

    async fn record_session_action(&self, s: SessionActionRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT INTO session_actions
               (agent_id, request_id, tool, action, risk_level, gate_state, created_unix_ms)
               VALUES (?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&s.agent_id)
        .bind(&s.request_id)
        .bind(&s.tool)
        .bind(&s.action)
        .bind(&s.risk_level)
        .bind(&s.gate_state)
        .bind(s.created_unix_ms)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_session_context(&self, agent_id: &str, limit: i64) -> Result<Vec<SessionActionRecord>, StorageError> {
        let rows = sqlx::query(
            "SELECT * FROM session_actions WHERE agent_id = ? ORDER BY created_unix_ms DESC LIMIT ?",
        )
        .bind(agent_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| SessionActionRecord {
                agent_id: r.get("agent_id"),
                request_id: r.get("request_id"),
                tool: r.get("tool"),
                action: r.get("action"),
                risk_level: r.get("risk_level"),
                gate_state: r.get("gate_state"),
                created_unix_ms: r.get("created_unix_ms"),
            })
            .collect())
    }

    async fn store_pending_decision(&self, p: PendingDecisionRecord) -> Result<(), StorageError> {
        sqlx::query(
            r#"INSERT INTO pending_decisions
               (pending_token, request_id, agent_id, workflow, tool, action, params_json,
                justification, risk_level, identity_json, tenant_id, context_hash, reason,
                created_unix_ms, expires_unix_ms, resolved)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(&p.pending_token)
        .bind(&p.request_id)
        .bind(&p.agent_id)
        .bind(&p.workflow)
        .bind(&p.tool)
        .bind(&p.action)
        .bind(&p.params_json)
        .bind(&p.justification)
        .bind(&p.risk_level)
        .bind(&p.identity_json)
        .bind(&p.tenant_id)
        .bind(&p.context_hash)
        .bind(&p.reason)
        .bind(p.created_unix_ms)
        .bind(p.expires_unix_ms)
        .bind(p.resolved)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_pending_decision(&self, pending_token: &str) -> Result<Option<PendingDecisionRecord>, StorageError> {
        let row = sqlx::query("SELECT * FROM pending_decisions WHERE pending_token = ?")
            .bind(pending_token)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| PendingDecisionRecord {
            pending_token: r.get("pending_token"),
            request_id: r.get("request_id"),
            agent_id: r.get("agent_id"),
            workflow: r.get("workflow"),
            tool: r.get("tool"),
            action: r.get("action"),
            params_json: r.get("params_json"),
            justification: r.get("justification"),
            risk_level: r.get("risk_level"),
            identity_json: r.get("identity_json"),
            tenant_id: r.get("tenant_id"),
            context_hash: r.get("context_hash"),
            reason: r.get("reason"),
            created_unix_ms: r.get("created_unix_ms"),
            expires_unix_ms: r.get("expires_unix_ms"),
            resolved: r.get::<i64, _>("resolved") != 0,
        }))
    }

    async fn mark_pending_resolved(&self, pending_token: &str) -> Result<(), StorageError> {
        let result = sqlx::query("UPDATE pending_decisions SET resolved = 1 WHERE pending_token = ? AND resolved = 0")
            .bind(pending_token)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StorageError::Conflict); // already resolved
        }
        Ok(())
    }

    async fn record_verification_event(&self, e: VerificationEventRecord) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO verification_events (id, run_id, verified, source, api_key_id, created_unix_ms)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&e.id)
        .bind(&e.run_id)
        .bind(e.verified)
        .bind(&e.source)
        .bind(&e.api_key_id)
        .bind(e.created_unix_ms)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn verification_usage_summary(
        &self,
        since_unix_ms: i64,
        api_key_id: Option<&str>,
    ) -> Result<VerificationUsageSummary, StorageError> {
        let row = if let Some(key) = api_key_id {
            sqlx::query(
                "SELECT COUNT(*) AS total,
                        SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END) AS verified_true,
                        SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END) AS verified_false
                 FROM verification_events WHERE created_unix_ms >= ? AND api_key_id = ?",
            )
            .bind(since_unix_ms)
            .bind(key)
            .fetch_one(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT COUNT(*) AS total,
                        SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END) AS verified_true,
                        SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END) AS verified_false
                 FROM verification_events WHERE created_unix_ms >= ?",
            )
            .bind(since_unix_ms)
            .fetch_one(&self.pool)
            .await?
        };
        Ok(VerificationUsageSummary {
            since_unix_ms,
            total: row.try_get::<i64, _>("total").unwrap_or(0),
            verified_true: row.try_get::<Option<i64>, _>("verified_true").unwrap_or(None).unwrap_or(0),
            verified_false: row.try_get::<Option<i64>, _>("verified_false").unwrap_or(None).unwrap_or(0),
        })
    }

    async fn ping(&self) -> Result<(), StorageError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

#[cfg(test)]
mod fresh_database_tests {
    use super::*;

    /// A new database gains columns while it is being opened. Every connection the gate then uses must see them: a
    /// stale one panicked on the first policy read, and the request was refused as if no policy existed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_first_policy_read_on_a_new_database_finds_the_policy() {
        let dir = std::env::temp_dir().join(format!("dgv-fresh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut failures = Vec::new();
        for round in 0..300 {
            let path = dir.join(format!("{}.db", round));
            let storage = SqliteStorage::new(&format!("sqlite://{}", path.display())).await.unwrap();
            let policy = PolicyRecord {
                policy_id: "p".into(),
                tool: "t".into(),
                action: "a".into(),
                script: "residual()".into(),
                policy_version: "1".into(),
                created_unix_ms: 1,
                active: true,
                signature: None,
                min_approvals: 0,
                min_justification_length: 0,
                approvers: Vec::new(),
                amount_param: None,
            };
            storage.store_policy(policy).await.unwrap();
            let reads = (0..8).map(|_| storage.get_active_policy("t", "a"));
            for read in futures_join(reads).await {
                if !matches!(read, Ok(Some(_))) {
                    failures.push(round);
                }
            }
            storage.pool.close().await;
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(failures.is_empty(), "the policy was not found in rounds {:?}", failures);
    }

    async fn futures_join<F: std::future::Future>(all: impl Iterator<Item = F>) -> Vec<F::Output> {
        let mut pinned: Vec<_> = all.map(Box::pin).collect();
        let mut done: Vec<Option<F::Output>> = pinned.iter().map(|_| None).collect();
        std::future::poll_fn(|cx| {
            for (future, slot) in pinned.iter_mut().zip(done.iter_mut()) {
                if slot.is_none() {
                    if let std::task::Poll::Ready(value) = future.as_mut().poll(cx) {
                        *slot = Some(value);
                    }
                }
            }
            if done.iter().all(Option::is_some) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        })
        .await;
        done.into_iter().flatten().collect()
    }
}
