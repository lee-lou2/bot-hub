# Contributing to bot-hub

Contributions are welcome! Please keep changes focused, minimal, and backed by tests.

## Getting Started

1. Fork the repository and create a branch from `main`.
2. Install Rust (stable, MSRV 1.85) with `rustfmt` and `clippy`.
3. Run checks before opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Guidelines

- **Keep secrets out of Git**: never commit `.env`, `.local-test/`, `*.key`, `*.token`, or `*.db` files.
- **Keep behavior tested**: add an integration test in `tests/integration.rs` for any new endpoint, authorization rule, or bug fix.
- **Preserve at-rest encryption invariants**: message plaintext must never be written to `inbox_events`, `audit_logs`, or server logs.
- **Update docs**: reflect API, environment variable, or security-model changes in `README.md` and `README.ko.md`.
