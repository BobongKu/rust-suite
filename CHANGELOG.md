# Changelog

All notable changes to Rust Suite are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - 2026-12-15

### Added
- **Resizable & Horizontally Reorderable History/Packet DataGrids**: Added pointer-event column width resizing (with double-click width reset), horizontal drag-and-drop column reordering (compatible with macOS WKWebView and Windows WebView2 without conflicting with sort clicks), smooth horizontal overflow scrolling without squishing neighboring columns, per-table `localStorage` persistence, and right-click header reset menus across all 10 traffic/history tables (Proxy HTTP History, Intercept Queue, WebSockets History, TCP Stream History, Logger, Target Site Map Contents, Intruder Attack Results, Organizer, MCP Activity History, and Collaborator Interactions).
- **Large-Payload Zero-Lag Virtualization (25MB+ JS / Bundles)**: Added a 256 KB UTF-8-safe backend preview cap on `HttpEntryDto` (preserving 100% of raw bytes in Rust `LogEntry`), zero-clone `decode_entry_bytes` chunked loading, a typed-array (`Int32Array`) + `@tanstack/react-virtual` large-text engine in `MessageViewer` (rendering 25.3 MB single-line minified JS and 330k-line bundles in ~26 ms even on "Show all"), progressive `+512 KB` / `Show all` / `Save full` banner controls, Render tab size guards, and O(1) header-only parsing in `InspectorPanel` and `HttpFilterDialog`.

### Fixed
- **Live Message Editor Settings Sync in Repeater & Editable Editors**: Enabled editable Pretty mode in `MessageViewer` via a pixel-aligned syntax-highlighted overlay editor so all `Settings > User interface > Message editor` preferences (Pretty-by-default, request/response syntax highlighting, font family/size/line-height, line numbers, global and per-view word wrap, zero-width `\r\n` non-printable markers, JSON/XML auto-beautify, tab width, search defaults, hover-decode toggle, hidden request/response headers with transparent restoration on edit, and global character set defaults) apply live across both Repeater Request and Response panes as well as `HexEditor`.
- **Restored Missing Theme Syntax Highlight CSS Classes**: Defined `.syn-m`, `.syn-h`, `.syn-k`, `.syn-s`, `.syn-n`, and `.syn-d` bound to all 8 light/dark theme variables so HTTP/JSON syntax highlighting renders across every tool and settings preview.
- **Sleek Cross-Platform Scrollbars (Windows WebView2 + macOS)**: Replaced clunky default Win32 classic scrollbars and bright corner squares on Windows with subtle theme-tinted 9px inset pill scrollbars (`::-webkit-scrollbar`, hidden arrows, transparent tracks/corners, `color-scheme: light/dark`) plus 4px slim horizontal scrollbars for single-row tab strips.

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
