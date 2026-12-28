# STACK.md

Project-specific rules for passgate. Read with [`AGENTS.md`](./AGENTS.md); where they
conflict, this file wins.

## What passgate is

An authentication library with the same features in two languages:

- **Rust crate** (`src/`, `tests/`, `examples/`; edition 2024, Rust 1.89 or newer): framework-agnostic core (`PassGate`), an
  optional Axum layer (feature `axum`, default) and an optional SQLite store (feature `sqlite`).
- **Go module** (`go/`, `go/sqlite/`, `go/examples/`): the same core (`Service`), `net/http`
  handlers that mount on any router, and a SQLite store (`modernc.org/sqlite`).

Users belong to the application (`UserStore`, a trait in Rust and an interface in Go); passgate keeps
credentials, sessions and short-lived state (`CredentialStore`, `SessionStore`,
`EphemeralStore`).

## Parity

- **Every feature lands in both languages**, with the same names where each language allows
  (`snake_case` in Rust, `CamelCase` in Go), the same HTTP routes and JSON shapes, and the same
  SQLite migrations (same numbers, same tables, `PFX_` prefix).
- A change is not done until both sides and their tests are.
- The README documents both; keep its endpoint table and examples in step.

## Verification commands

Run all of them before calling a task done (CI, `.github/workflows/build.yml`, runs all but `cargo doc`):

```sh
# Rust
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps

# Go (from the repository root)
test -z "$(gofmt -l go)"
go vet ./...
go test -race ./...
```

## Dependencies

- Ranges, not pins, where a host may share the dependency (`rusqlite = ">=0.37, <0.42"`), so
  Cargo resolves one `libsqlite3-sys` with the application. CI tests the oldest and newest in
  range.
- No new dependency without asking.

## Security invariants

- Only hashes of secrets are stored: session tokens, API keys, recovery codes (SHA-256), codes
  sent by email (hashed with their flow), passwords (Argon2id). TOTP secrets are encrypted with
  the service secret.
- Comparisons of secrets are constant-time.
- Attempts are counted **before** the secret is checked and given back when it is right, so
  requests at once do not pass a limit.
- Limits on a second factor count by user, not by IP.
- What anyone can start without signing in keeps a bounded amount in the store, or nothing.
- A password nobody proved the email for never outlives the owner's first sign-in with a code.
- A client's IP comes from `X-Forwarded-For` only as far as `trusted_proxies` says.
- Codes, step-up tokens, DBSC challenges, passkey ceremonies and MFA nonces are single-use.
- Limits fail closed: if the `EphemeralStore` fails, the attempt is refused.
- The `secret` cannot change through `reconfigure`.
- Each attack fixed has a test, in both languages (`tests/security.rs`,
  `go/security_test.go`).

## Releases

- Never bump `VERSION` or `Cargo.toml` by hand. The owner runs `.github/workflows/release.yml`
  (`bump`: patch, minor or major). It bumps both, builds, tags, creates the GitHub Release and
  publishes the crate (crates.io) and the Go module (proxy.golang.org).
- Breaking changes go in a minor release while the version is `0.x`, listed in the PR.

## Git workflow

- Work on a feature branch; open a PR to `main` only when the owner asks.
- Commit messages and all repository text in English (see `AGENTS.md`).
