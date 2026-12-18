# Contributing to Rust Suite

Thank you for contributing to Rust Suite.

## Repository Layout

- `core/`: Standalone Rust networking and proxy library crate (`rustsuite_core`).
- `desktop/src-tauri/`: Tauri v2 Rust backend (HTTP/WS bridge, Non-HTTP TCP proxy, protocol dissectors, auto-decrypt codec engine, MCP server, `.rsuite` project persistence).
- `desktop/web/`: React 19 + TypeScript + Tailwind v4 + shadcn/ui desktop frontend.
- `.github/workflows/`: CI (`ci.yml`) and cross-platform release (`release.yml`) pipelines.

See the [desktop project and settings architecture guide (Korean)](docs/desktop-architecture.ko.md) for module boundaries and compatibility checks.

## Local Setup

Prerequisites:
- **Rust** `1.80+` (`rustup`, `cargo`)
- **Node.js** `22+` (`npm`)
- **Tauri CLI v2**: `cargo install tauri-cli --version "^2"`
- **macOS**: Xcode Command Line Tools
- **Windows**: Visual Studio C++ Build Tools (MSVC) and WebView2 Runtime

Run the desktop workbench in development mode:

```sh
cd desktop/web && npm ci
cd ../src-tauri && cargo tauri dev
```

## Verification Checklist

Run these checks before opening a pull request:

```sh
# 1. Frontend type-check and production build
cd desktop/web && npx tsc --noEmit && npm run build

# 2. Desktop backend tests and release-feature compile check (0 warnings)
cargo test --manifest-path desktop/src-tauri/Cargo.toml
cargo check --manifest-path desktop/src-tauri/Cargo.toml --features custom-protocol

# 3. Core crate tests (required when modifying core/)
cargo test --manifest-path core/Cargo.toml
```

## Guidelines

- Keep pull requests focused on one change or fix.
- Add unit tests for new protocol parsers, codec stages, MCP tools, or persistence changes.
- Add user-facing UI strings to both `desktop/web/src/lib/i18n/en.ts` and `desktop/web/src/lib/i18n/ko.ts`.
- Never commit secrets, real target captures, or local CA private keys.
- Security issues must be reported privately via [SECURITY.md](SECURITY.md), never in public issues or pull requests.

## License

All contributions are licensed under **GNU AGPL-3.0-or-later** (see [LICENSE](LICENSE)).
