"""Test gate v0.4.0 features: RS256/JWKS, approver identity, semantic verifier
webhook, circuit breakers."""
import json
import os
import subprocess
import sys
import tempfile
import time
import hashlib
import hmac
import base64
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gate_testlib  # noqa: E402

GATE_BINARY = gate_testlib.gate_bin()
TEST_DB = tempfile.mktemp(suffix=".db", prefix="dgv_v4_test_")
TEST_PORT = "7892"
BASE_URL = f"http://127.0.0.1:{TEST_PORT}"
ADMIN_KEY = "test-admin-key-789"
JWT_SECRET = "test-jwt-secret-hs256-v4"

passed = 0
failed = 0

def test(name, fn):
    global passed, failed
    try:
        fn()
        print(f"  [PASS] {name}")
        passed += 1
    except Exception as e:
        print(f"  [FAIL] {name}: {e}")
        failed += 1


# ── Helpers ──────────────────────────────────────────────────────────────────

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_hs256_jwt(sub, secret=JWT_SECRET, iss=None, aud=None, exp_offset=3600):
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = {"sub": sub, "iat": int(time.time()), "exp": int(time.time()) + exp_offset}
    if iss:
        payload["iss"] = iss
    if aud:
        payload["aud"] = aud
    payload_b64 = b64url(json.dumps(payload).encode())
    sig = hmac.new(secret.encode(), f"{header}.{payload_b64}".encode(), hashlib.sha256).digest()
    return f"{header}.{payload_b64}.{b64url(sig)}"


# RSA key pair for RS256/JWKS tests
from cryptography.hazmat.primitives.asymmetric import rsa, padding as rsa_padding, ed25519
from cryptography.hazmat.primitives import hashes, serialization

RSA_KEY_1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_KEY_2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def rsa_jwk(priv_key, kid):
    nums = priv_key.public_key().public_numbers()
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": b64url(n_bytes), "e": b64url(e_bytes)}


def make_rs256_jwt(sub, priv_key, kid, iss=None, aud=None, exp_offset=3600):
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    payload = {"sub": sub, "iat": int(time.time()), "exp": int(time.time()) + exp_offset}
    if iss:
        payload["iss"] = iss
    if aud:
        payload["aud"] = aud
    payload_b64 = b64url(json.dumps(payload).encode())
    signing_input = f"{header}.{payload_b64}".encode()
    sig = priv_key.sign(signing_input, rsa_padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload_b64}.{b64url(sig)}"


def post(path, body, headers=None, admin_key=None):
    import urllib.request
    url = f"{BASE_URL}{path}"
    data = json.dumps(body).encode()
    hdrs = {"Content-Type": "application/json"}
    if admin_key:
        hdrs["X-Admin-Key"] = admin_key
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def post_auth(path, body, jwt_token=None, admin_key=None):
    headers = {}
    if jwt_token:
        headers["Authorization"] = f"Bearer {jwt_token}"
    return post(path, body, headers=headers, admin_key=admin_key)


def get(path, headers=None, admin_key=None):
    import urllib.request
    url = f"{BASE_URL}{path}"
    hdrs = {}
    if admin_key:
        hdrs["X-Admin-Key"] = admin_key
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def delete(path, admin_key=None):
    import urllib.request
    url = f"{BASE_URL}{path}"
    hdrs = {}
    if admin_key:
        hdrs["X-Admin-Key"] = admin_key
    req = urllib.request.Request(url, headers=hdrs, method="DELETE")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def govern_req(request_id, agent_id, tool, action, justification="test justification", params=None):
    return {
        "request_id": request_id,
        "agent_id": agent_id,
        "workflow": "test",
        "tool": tool,
        "action": action,
        "params": params or {},
        "justification": justification,
        "risk_level": "500",
        "identity": {},
    }


# ── Test servers (JWKS + semantic verifier) ──────────────────────────────────

JWKS_STATE = {"keys": []}
SEMANTIC_STATE = {"verdict": {"allowed": True}, "requests": []}


class TestHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/jwks.json":
            JWKS_STATE["fetches"] = JWKS_STATE.get("fetches", 0) + 1
            body = json.dumps({"keys": JWKS_STATE["keys"]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/semantic":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            SEMANTIC_STATE["requests"].append(json.loads(body))
            resp = json.dumps(SEMANTIC_STATE["verdict"]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(resp)
        else:
            self.send_response(404)
            self.end_headers()


TEST_SERVER_PORT = 7893


def start_test_server():
    server = HTTPServer(("127.0.0.1", TEST_SERVER_PORT), TestHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


def start_gate(extra_env=None):
    env = os.environ.copy()
    env.update(gate_testlib.db_env(TEST_DB))
    env["DGV_LISTEN_ADDR"] = f"127.0.0.1:{TEST_PORT}"
    env["DGV_ADMIN_KEY"] = ADMIN_KEY
    env["DGV_RATE_LIMIT_DISABLED"] = "1"
    env["DGV_SIGNING_KEY"] = os.path.join(tempfile.gettempdir(), "dgv_v4_test.key")
    env.pop("DGV_JWT_SECRET", None)
    env.pop("DGV_JWT_PUBLIC_KEY", None)
    env.pop("DGV_JWT_JWKS_URL", None)
    env.pop("DGV_SEMANTIC_VERIFIER_URL", None)
    env.pop("DGV_SEMANTIC_FAIL_CLOSED", None)
    env.pop("DGV_CIRCUIT_BREAKER_THRESHOLD", None)
    env.pop("DGV_CIRCUIT_BREAKER_COOLDOWN_MS", None)
    if extra_env:
        env.update(extra_env)

    proc = subprocess.Popen(
        [GATE_BINARY],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    for _ in range(40):
        try:
            import urllib.request
            req = urllib.request.Request(f"{BASE_URL}/health")
            with urllib.request.urlopen(req, timeout=1) as resp:
                if json.loads(resp.read())["status"] == "ok":
                    return proc
        except Exception:
            pass
        time.sleep(0.25)

    proc.kill()
    raise RuntimeError("Gate did not start")


def clean_db():
    for suffix in ("", "-shm", "-wal"):
        p = TEST_DB + suffix
        if os.path.exists(p):
            os.unlink(p)


def main():
    server = start_test_server()

    # ═══════════════════════════════════════════════════════════════════════
    # Suite 1: Circuit breakers (no JWT)
    # ═══════════════════════════════════════════════════════════════════════
    clean_db()
    proc = start_gate({"DGV_CIRCUIT_BREAKER_THRESHOLD": "3",
                       "DGV_CIRCUIT_BREAKER_COOLDOWN_MS": "1500"})
    try:
        print("\n=== Circuit Breaker Tests ===")

        def t_breaker_closed_allows():
            code, resp = post("/govern", govern_req("cb-1", "agent-a", "flaky_tool", "run"))
            assert resp["decision"]["gate_state"] == "ALLOW", resp
        test("breaker closed: govern allowed", t_breaker_closed_allows)

        def t_breaker_opens_after_threshold():
            for i in range(3):
                code, resp = post("/tool-health/report",
                                  {"tool": "flaky_tool", "success": False})
                assert code == 200
            code, resp = get("/tool-health")
            assert resp["tools"]["flaky_tool"]["circuit_open"] is True
            # Now govern should deny
            code, resp = post("/govern", govern_req("cb-2", "agent-a", "flaky_tool", "run"))
            assert resp["decision"]["gate_state"] == "DENY"
            assert "circuit_breaker_open" in resp["decision"]["reason_codes"][0]
        test("breaker opens after threshold, denies govern", t_breaker_opens_after_threshold)

        def t_breaker_other_tools_unaffected():
            code, resp = post("/govern", govern_req("cb-3", "agent-a", "other_tool", "run"))
            assert resp["decision"]["gate_state"] == "ALLOW"
        test("breaker is per-tool (other tools unaffected)", t_breaker_other_tools_unaffected)

        def t_breaker_half_open_recovery():
            # Wait for cooldown → next request is a probe (half-open)
            time.sleep(1.7)
            code, resp = post("/govern", govern_req("cb-4", "agent-a", "flaky_tool", "run"))
            assert resp["decision"]["gate_state"] == "ALLOW", resp["decision"]
            # Report success → circuit closes
            post("/tool-health/report", {"tool": "flaky_tool", "success": True})
            code, resp = get("/tool-health")
            assert resp["tools"]["flaky_tool"]["circuit_open"] is False
            assert resp["tools"]["flaky_tool"]["consecutive_failures"] == 0
        test("breaker half-open + recovery", t_breaker_half_open_recovery)

        def t_breaker_manual_reset():
            for i in range(3):
                post("/tool-health/report", {"tool": "reset_tool", "success": False})
            code, resp = get("/tool-health")
            assert resp["tools"]["reset_tool"]["circuit_open"] is True
            code, resp = post("/tool-health/reset/reset_tool", {}, admin_key=ADMIN_KEY)
            assert code == 200
            code, resp = post("/govern", govern_req("cb-5", "agent-a", "reset_tool", "run"))
            assert resp["decision"]["gate_state"] == "ALLOW"
        test("breaker manual reset (admin)", t_breaker_manual_reset)

    finally:
        proc.terminate()
        proc.wait()

    # ═══════════════════════════════════════════════════════════════════════
    # Suite 2: Semantic verifier webhook (no JWT)
    # ═══════════════════════════════════════════════════════════════════════
    clean_db()
    proc = start_gate({
        "DGV_SEMANTIC_VERIFIER_URL": f"http://127.0.0.1:{TEST_SERVER_PORT}/semantic",
    })
    try:
        print("\n=== Semantic Verifier Tests ===")

        def t_semantic_allow():
            SEMANTIC_STATE["verdict"] = {"allowed": True}
            code, resp = post("/govern", govern_req(
                "sem-1", "agent-a", "semantic_tool", "act",
                justification="legitimate business reason for this action"))
            assert resp["decision"]["gate_state"] == "ALLOW", resp["decision"]
            # Verify the webhook received the context
            assert len(SEMANTIC_STATE["requests"]) > 0
            assert SEMANTIC_STATE["requests"][-1]["tool"] == "semantic_tool"
        test("semantic verifier allows", t_semantic_allow)

        def t_semantic_deny():
            SEMANTIC_STATE["verdict"] = {"allowed": False, "reason": "justification does not match action intent"}
            code, resp = post("/govern", govern_req(
                "sem-2", "agent-a", "semantic_tool", "act",
                justification="unrelated text"))
            assert resp["decision"]["gate_state"] == "DENY"
            assert "semantic_verification_failed" in resp["decision"]["reason_codes"][0]
        test("semantic verifier denies", t_semantic_deny)

    finally:
        proc.terminate()
        proc.wait()

    # Fail-closed mode: verifier unreachable → deny
    clean_db()
    proc = start_gate({
        "DGV_SEMANTIC_VERIFIER_URL": "http://127.0.0.1:9/unreachable",
        "DGV_SEMANTIC_FAIL_CLOSED": "1",
    })
    try:
        def t_semantic_fail_closed():
            code, resp = post("/govern", govern_req(
                "sem-3", "agent-a", "semantic_tool", "act",
                justification="some justification"))
            assert resp["decision"]["gate_state"] == "DENY"
            assert "semantic_verifier_unreachable" in resp["decision"]["reason_codes"][0]
        test("fail-closed: unreachable verifier → deny", t_semantic_fail_closed)
    finally:
        proc.terminate()
        proc.wait()

    # ═══════════════════════════════════════════════════════════════════════
    # Suite 3: RS256 / JWKS identity
    # ═══════════════════════════════════════════════════════════════════════
    clean_db()
    JWKS_STATE["keys"] = [rsa_jwk(RSA_KEY_1, "key-1"), rsa_jwk(RSA_KEY_2, "key-2")]
    proc = start_gate({
        "DGV_JWT_JWKS_URL": f"http://127.0.0.1:{TEST_SERVER_PORT}/jwks.json",
    })
    try:
        print("\n=== RS256/JWKS Identity Tests ===")

        def t_rs256_valid():
            token = make_rs256_jwt("rs-agent", RSA_KEY_1, "key-1")
            code, resp = post_auth("/govern", govern_req(
                "jwks-1", "spoofed", "jwks_tool", "act"), jwt_token=token)
            assert code == 200, resp
            assert resp["decision"]["gate_state"] == "ALLOW"
        test("RS256 via JWKS (key-1)", t_rs256_valid)

        def t_rs256_rotation():
            # Key rotation: second key also works via kid selection
            token = make_rs256_jwt("rs-agent-2", RSA_KEY_2, "key-2")
            code, resp = post_auth("/govern", govern_req(
                "jwks-2", "spoofed", "jwks_tool", "act"), jwt_token=token)
            assert code == 200
            assert resp["decision"]["gate_state"] == "ALLOW"
        test("RS256 via JWKS (key-2, rotation)", t_rs256_rotation)

        def t_rs256_unknown_kid():
            token = make_rs256_jwt("rs-agent", RSA_KEY_1, "key-unknown")
            code, resp = post_auth("/govern", govern_req(
                "jwks-3", "x", "jwks_tool", "act"), jwt_token=token)
            assert code == 401
        test("unknown kid → deny", t_rs256_unknown_kid)

        def t_rs256_wrong_key_signature():
            # Signed by key-2 but claims kid=key-1 → signature verification fails
            token = make_rs256_jwt("rs-agent", RSA_KEY_2, "key-1")
            code, resp = post_auth("/govern", govern_req(
                "jwks-4", "x", "jwks_tool", "act"), jwt_token=token)
            assert code == 401
        test("wrong key for kid → deny", t_rs256_wrong_key_signature)

        def t_rs256_expired():
            token = make_rs256_jwt("rs-agent", RSA_KEY_1, "key-1", exp_offset=-3600)
            code, resp = post_auth("/govern", govern_req(
                "jwks-5", "x", "jwks_tool", "act"), jwt_token=token)
            assert code == 401
        test("expired RS256 → deny", t_rs256_expired)

        def t_hs256_rejected_in_jwks_mode():
            # Algorithm confusion: HS256 token against JWKS-mode gate → deny
            token = make_hs256_jwt("hs-agent")
            code, resp = post_auth("/govern", govern_req(
                "jwks-6", "x", "jwks_tool", "act"), jwt_token=token)
            assert code == 401
        test("HS256 token rejected in JWKS mode (alg confusion)", t_hs256_rejected_in_jwks_mode)

        def t_jwks_cached():
            # Two governs with same kid → only one JWKS fetch (cache hit)
            JWKS_STATE["fetches"] = 0
            token = make_rs256_jwt("cache-agent", RSA_KEY_1, "key-1")
            for i in range(2):
                code, resp = post_auth("/govern", govern_req(
                    f"jwks-cache-{i}", "cache-agent", "jwks_tool", "act"),
                    jwt_token=token)
                assert code == 200
            assert JWKS_STATE["fetches"] == 0, \
                f"expected 0 fetches (cache warm), got {JWKS_STATE['fetches']}"
        test("JWKS cache hit (no refetch within TTL)", t_jwks_cached)

        def t_jwks_rotation_refetch():
            # Unknown kid triggers exactly one forced refetch
            JWKS_STATE["fetches"] = 0
            token = make_rs256_jwt("new-agent", RSA_KEY_1, "key-rotated")
            code, resp = post_auth("/govern", govern_req(
                "jwks-rot", "new-agent", "jwks_tool", "act"), jwt_token=token)
            assert code == 401  # key not in JWKS even after refetch
            assert JWKS_STATE["fetches"] == 1, \
                f"expected 1 forced refetch, got {JWKS_STATE['fetches']}"
        test("unknown kid → one forced refetch", t_jwks_rotation_refetch)

    finally:
        proc.terminate()
        proc.wait()

    # ═══════════════════════════════════════════════════════════════════════
    # Suite 4: Approver identity via JWT (HS256 mode)
    # ═══════════════════════════════════════════════════════════════════════
    clean_db()
    proc = start_gate({"DGV_JWT_SECRET": JWT_SECRET})
    try:
        print("\n=== Approver Identity Tests ===")

        # Set up a policy requiring 1 approval
        post("/policies", {
            "tool": "sensitive_tool", "action": "write",
            "script": 'harmony(1e-12)\nbind_authority("a", "agent", "sensitive_tool")\nresidual()',
            "min_approvals": 1,
            "approvers": ["verified-approver", "different-approver"],
        }, admin_key=ADMIN_KEY)

        def get_token():
            token = make_hs256_jwt("agent-a")
            code, resp = post_auth("/govern", govern_req(
                f"appr-{time.time()}", "agent-a", "sensitive_tool", "write"),
                jwt_token=token)
            assert resp["decision"]["gate_state"] == "ALLOW"
            return resp["decision"]["auth_token"]["token_id"]

        def t_approve_no_jwt():
            tid = get_token()
            code, resp = post(f"/approve/{tid}", {"approver_id": "anyone"})
            assert code == 401
            assert "approver_identity_verification_failed" in resp["error"]
        test("approve without JWT → 401", t_approve_no_jwt)

        def t_approve_verified_subject():
            tid = get_token()
            # approver_id field is spoofed, but JWT sub is the real identity
            approver_jwt = make_hs256_jwt("verified-approver")
            code, resp = post_auth(f"/approve/{tid}", {"approver_id": "spoofed-name"},
                                   jwt_token=approver_jwt)
            assert code == 200, resp
            assert resp["approval_count"] == 1
            # Now execute should succeed with the agent's token
            agent_jwt = make_hs256_jwt("agent-a")
            code, resp = post_auth("/execute", {
                "token_id": tid, "executor_id": "agent-a",
                "tool": "sensitive_tool", "action": "write", "params": {},
            }, jwt_token=agent_jwt)
            assert code == 200 and resp["allowed"] is True
        test("verified approver subject persisted, execute succeeds", t_approve_verified_subject)

        def t_approve_wrong_jwt_sub():
            tid = get_token()
            # JWT for a different agent entirely — still counts as that identity
            approver_jwt = make_hs256_jwt("different-approver")
            code, resp = post_auth(f"/approve/{tid}", {"approver_id": "anyone"},
                                   jwt_token=approver_jwt)
            assert code == 200
            # The stored approver is the JWT sub — approve again as the SAME
            # claimed name but different JWT still counts separately only if
            # sub differs; duplicate (token_id, approver_id) is upserted.
            assert resp["approval_count"] == 1
        test("approver identity comes from JWT sub, not body", t_approve_wrong_jwt_sub)

    finally:
        proc.terminate()
        proc.wait()

    # Cleanup
    server.shutdown()
    clean_db()
    key_file = os.path.join(tempfile.gettempdir(), "dgv_v4_test.key")
    if os.path.exists(key_file):
        os.unlink(key_file)

    print(f"\n{'='*50}")
    print(f"Results: {passed} passed, {failed} failed")
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
