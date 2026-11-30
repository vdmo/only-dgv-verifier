# Testing the gate

```
cd native && cargo build --release -p dgv-gate && cargo test --release --locked -p dgv-gate -p dgv-storage -p only-lang -p only-quorum-core -p only-delegation-core --lib --bins --tests && cd ..
pip install "cryptography>=50"
python run_tests.py
```

`run_tests.py` runs the CI set on temporary SQLite files and prints one table. GitHub runs the same on every pull request (`.github/workflows/gate-tests.yml`).

## Postgres

```
python run_tests.py --postgres postgres://USER@127.0.0.1:5432/postgres --psql psql
```

Use a **throwaway** server: the runner creates a new database for every test file and does not delete them. Needs Postgres 9.6 or newer (CI and local checks use 16).

## Settings

| Variable | Effect |
|---|---|
| `DGV_GATE_BIN` | gate binary to test (default: `native/target/release`, then `debug`) |
| `DGV_TEST_DATABASE_URL` | set by the runner for Postgres; honoured by `test_gate_policy.py`, `test_gate_access.py`, `test_gate_v4.py` and `test_concurrent_multi_instance.py` |

## What CI does not cover

- OIDC discovery.
- The LangChain part of `test_sdk_langchain.py` and the real-package parts of other adapters, unless those packages are installed.
- `test_gate_v5.py` is skipped on Windows.
- Passing tests are not a security review.
