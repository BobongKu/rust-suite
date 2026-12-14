# Changelog

All notable changes to Rust Suite are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-14

### Added
- **Zero-Traffic Built-In Browser Start Page (`rustsuite:start`)**: Self-contained local HTML start page rendered inside the proxied Chromium browser with a 60fps WebGL 4x4 ordered Bayer dither topographic shader (2D Bayer fallback + `prefers-reduced-motion` support), Swiss grid frame, strict `default-src 'none'` CSP (0 startup HTTP requests), one-click proxy address copy (`[COPY PROXY]` / `Alt+C`), offline `rust-suite-ca.pem` download, and `TARGET://` quick URL launcher (`/` hotkey).
- **Hardened Pentest Browser Controls**:
  - **`ungoogled-chromium` Auto-Detection & Selector**: Automatically prioritizes `Ungoogled Chromium` / `Chromium` over stock Google Chrome on macOS, Windows, and Linux, with a dedicated Settings > Tools > Browser engine switcher and custom binary path override (`browser.binaryPath`).
  - **Stealth Launch Flags (`browser.stealthMode`, on by default)**: Removes classic automation fingerprint tells (`--deny-permission-prompts`, `--disable-extensions`, blanket `--ignore-certificate-errors`) while pinning only the Rust Suite CA SPKI.
  - **Guest Mode (`browser.guestMode`, `--guest`)**: Launches Chromium in official Guest Mode with zero Google sign-in/sync UI and automatic cookie/storage wipe on close.
  - **Sign-In, FedCM, and Crash-Restore Suppression**: Disables `AccountConsistency`, `FedCm`, `UnoDesktop`, `SignInProfileCreation`, and `PasswordLeakDetection`, adds `--hide-crash-restore-bubble`, resets `Default/Preferences` crash state, and filters Chrome account-sync background endpoints without affecting target OAuth logins.

### Fixed
- **Windows Font Discovery & Inheritance**: Added pure-Rust OpenType/TrueType `name` and `post.isFixedPitch` font scanning across Windows system and per-user font directories, added Windows UI/monospace fallback stacks (`Segoe UI Variable Text`, `Segoe UI`, `Malgun Gothic`, `Cascadia Mono`, `Consolas`), and unified root `rem` UI font scaling across modals, Target Mind Map, TCP views, and MCP panels.

## [0.1.0] - 2026-12-14

### Added
- **HTTP / WebSocket MITM Proxy**: Native Rust + Tauri v2 desktop workbench (~31 MB, no JVM) with HTTP/1.1, HTTP/2, WebSocket interception, per-host dynamic TLS CA (`~/.rustsuite/`), TLS pass-through, Match & Replace, Pretty/Raw/Hex/Render viewers, Inspector editing, and Chrome/Chromium/Edge/Brave launcher with built-in Browser Noise Filter.
- **Non-HTTP TCP / TLS / SOCKS5 Proxy**: Raw TCP Forward, TLS MITM, and SOCKS5 listeners with Stream History, Intercept (hold/edit/forward/drop), TCP Repeater, and built-in MQTT (v3.1.1/v5.0) and schema-less gRPC/Protobuf wire-format dissectors + live re-encoders.
- **Per-Listener TCP Auto-Decrypt & Re-Encrypt Codec**: Ordered multi-stage pipelines (`AES-GCM/CBC/ECB/CTR/CFB`, `XOR`, `RC4`, `Zlib/Gzip/Deflate/Brotli`, `Base64/Hex`), unified or split `C->S` / `S->C` configs, live Packet Byte Map offset visualizer with round-trip verification, automatic `u16`/`u32` length + `CRC32` + `HMAC-SHA256` recalculation, stateful streams, dynamic handshake key extraction, per-connection key overrides, JSON-field and MQTT-payload scoping, retroactive history decryption, saved profiles, and custom Rhai script hooks.
- **Native MCP Server (29 Tools)**: Pure-Rust local loopback Streamable HTTP (`/mcp`) and legacy SSE (`/sse`) server (`127.0.0.1:9877`, disabled by default) with optional Bearer token auth, Read-Only safety toggle, per-tool switches, and real-time Activity History audit view.
- **Workbench & `.rsuite` Projects**: Target Site Map + interactive Mind Map (Horizontal/Radial + SVG export), Repeater, Intruder, Multi-Step Decoder (62 operations + Smart Decode + Shannon entropy), Comparer, Sequencer, Collaborator, Logger, Organizer, persistent `.rsuite` disk projects (including TCP sessions), 8 light/dark editor themes, and live English/Korean UI switching.
- **Cross-Platform Packaging**: GitHub Actions release pipeline building macOS Apple Silicon (`arm64` `.dmg`/`.app`) and Windows (`x64` NSIS `.exe`/`.msi`) installers.
