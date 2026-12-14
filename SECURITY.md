# Security Policy

Rust Suite is an intercepting security proxy workbench. Because it generates a
local root Certificate Authority for TLS MITM inspection, records HTTP/WebSocket
and TCP traffic, and optionally exposes a local MCP server on loopback, we treat
security reports with high priority.

## Reporting a Vulnerability

Please report vulnerabilities privately through GitHub's **Security -> Report a
vulnerability** advisory channel on this repository rather than opening a public
issue.

Include:
- Version or commit hash tested
- Operating system (macOS / Windows)
- Minimal reproduction steps or proof of concept
- Affected surface (HTTP/TLS proxy, CA storage, TCP/codec engine, `.rsuite`
  project loader, MCP server, or desktop frontend)

## Local CA & MCP Security Notes

- **Local MITM Root CA**: Generated locally on first launch and stored in your
  user profile (`~/.rustsuite/` or migrated from `~/.opensuite/`). It is never
  transmitted externally. Treat your private CA key as a sensitive credential.
- **MCP Server**: Disabled until explicitly started (`auto_start: false`),
  binds to loopback (`127.0.0.1:9877`) by default, supports optional Bearer
  token authentication, a Read-Only safety mode toggle, per-tool enable/disable
  controls, and logs every tool call in the in-app MCP Activity History.

## Authorized Use Only

Rust Suite is intended strictly for authorized security testing, penetration
testing with explicit written permission, software debugging, and security
research on systems you own or are legally authorized to assess.

Unauthorized interception, probing, or modification of third-party networks or
systems may violate applicable laws (including the Korean Information and
Communications Network Act / 정보통신망법, the U.S. Computer Fraud and Abuse
Act, and equivalent statutes worldwide). Users are solely responsible for
complying with all applicable laws and engagement rules.
