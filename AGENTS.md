# AGENTS.md

ServerHub is a **macOS**-targeted home-server management panel with a pure
**Rust** backend (`rust/`, `serverhub-rs`), a **Vue 3** SPA (`web/` → `static/`),
and a native **SwiftUI / AppKit** workbench (`macos/` → `ServerHub.app`).
CI (`.github/workflows/ci.yml`) is the source of truth for the toolchain
(Rust stable, Node 22).

### Services

Single web service: `serverhub-rs` (Axum + Tokio + bundled SQLite WAL in
`data/serverhub.db`), serving the SPA from the repo-root `static/` directory.

### Non-obvious caveats

- **`command not found` WARNINGs during Rust tests on Linux CI are expected.**
  Host features invoke macOS-only tools (`launchctl`, `diskutil`, `smartctl`,
  `brew`, `container`, `utmctl`, `pmset`, `wg`, `pfctl`). The backend tolerates
  their absence cleanly; only the final test pass/fail result matters.
- **Build the frontend before relying on the SPA.** `serverhub-rs` serves
  `static/`; commit updated `static/` artifacts after editing `web/` by running
  `npm --prefix web run build`.
- **First-paint JS budget.** `npm --prefix web run build` hard-fails if the
  entry chunk exceeds 150 KiB. Split a route/dependency rather than raising it.
- **macOS CLT `swiftc` constraints.** `macos/build_app.sh` compiles with
  `-target arm64-apple-macosx13.0 -parse-as-library -warnings-as-errors -O`.
  Avoid `@State` macros or macOS 14-only APIs unless gated with `@available`.

### Run / test / build

Run these from the repo root (or `rust/` for Cargo):

- Run (dev): `cargo run --manifest-path rust/Cargo.toml` (binds `127.0.0.1:8086`;
  set `SERVERHUB_HOST=0.0.0.0` for LAN access).
- Rust lint + tests: `cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings && cargo test --manifest-path rust/Cargo.toml`
- Frontend tests: `npm --prefix web test`
- Frontend build: `npm --prefix web run build`
- Dead-code check: `npm --prefix web run check:dead-code`
- macOS Workbench build: `./macos/build_app.sh /Applications/ServerHub.app`
- Quality gates wrapper: `scripts/gates.sh`

### First-run auth & state

Sign-in is mandatory. On first launch `serverhub-rs` initializes
`data/.setup-token`, `data/.local-client-token`, and `data/serverhub.db`
(SQLite WAL for metrics, alerts, audit logs, and per-service runtime state).
Static configuration lives in `services.yaml`.
