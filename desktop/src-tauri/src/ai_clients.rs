use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::platform_proxy::dotfiles::write_file_atomic;
use crate::{mcp, user_home, AppState};

const RUST_SUITE_SERVER_KEY: &str = "rust-suite";
const MCP_BLOCK_START: &str = "# >>> rust-suite-mcp >>>";
const MCP_BLOCK_END: &str = "# <<< rust-suite-mcp <<<";

const BUNDLED_SKILLS: &[(&str, &str)] = &[
    (
        "rust-suite-triage",
        include_str!("../../../plugin/skills/rust-suite-triage/SKILL.md"),
    ),
    (
        "rust-suite-tcp-codec",
        include_str!("../../../plugin/skills/rust-suite-tcp-codec/SKILL.md"),
    ),
    (
        "rust-suite-browser-verify",
        include_str!("../../../plugin/skills/rust-suite-browser-verify/SKILL.md"),
    ),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiClientDto {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub connected: bool,
    pub config_path: String,
    pub configured_url: Option<String>,
    pub in_sync: bool,
    pub skills_installed: usize,
    pub skills_total: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiClientToggleResultDto {
    pub clients: Vec<AiClientDto>,
    pub mcp_status: mcp::McpStatusDto,
}

struct ClientSpec {
    id: &'static str,
    name: &'static str,
}

const CLIENT_SPECS: &[ClientSpec] = &[
    ClientSpec {
        id: "antigravity",
        name: "Antigravity",
    },
    ClientSpec {
        id: "opencode",
        name: "OpenCode",
    },
    ClientSpec {
        id: "dsh",
        name: "DSH (DeepSeek)",
    },
    ClientSpec {
        id: "claude-code",
        name: "Claude Code",
    },
    ClientSpec {
        id: "gemini",
        name: "Gemini CLI",
    },
    ClientSpec {
        id: "cursor",
        name: "Cursor",
    },
    ClientSpec {
        id: "codex",
        name: "Codex CLI",
    },
    ClientSpec {
        id: "windsurf",
        name: "Windsurf",
    },
];

fn paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        a.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .eq_ignore_ascii_case(b.to_string_lossy().trim_end_matches(['\\', '/']))
    }
    #[cfg(not(target_os = "windows"))]
    {
        a == b
    }
}

fn is_live_home(home: &Path) -> bool {
    paths_equal(home, &user_home())
}

#[cfg(target_os = "windows")]
fn live_env_dir(home: &Path, var: &str) -> Option<PathBuf> {
    if !is_live_home(home) {
        return None;
    }
    std::env::var(var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn opencode_config_dir(home: &Path) -> PathBuf {
    let canonical = home.join(".config").join("opencode");
    #[cfg(target_os = "windows")]
    {
        if !canonical.join("opencode.json").exists() && !canonical.exists() {
            if let Some(appdata) = live_env_dir(home, "APPDATA") {
                let legacy = appdata.join("opencode");
                if legacy.join("opencode.json").exists() {
                    return legacy;
                }
            }
        }
    }
    canonical
}

fn windsurf_config_dir(home: &Path) -> PathBuf {
    let canonical = home.join(".codeium").join("windsurf");
    #[cfg(target_os = "windows")]
    {
        if !canonical.join("mcp_config.json").exists() && !canonical.exists() {
            if let Some(appdata) = live_env_dir(home, "APPDATA") {
                let legacy = appdata.join("codeium").join("windsurf");
                if legacy.join("mcp_config.json").exists() {
                    return legacy;
                }
            }
        }
    }
    canonical
}

fn dsh_home_dir(home: &Path) -> PathBuf {
    if let Ok(custom) = std::env::var("DSH_HOME") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() && is_live_home(home) {
            return PathBuf::from(trimmed);
        }
    }
    home.join(".dsh")
}

fn client_paths(id: &str, home: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    match id {
        "antigravity" => {
            let mut probes = vec![
                home.join(".gemini").join("antigravity"),
                home.join(".gemini").join("config"),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/Antigravity.app"),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/Antigravity IDE.app"),
            ];
            #[cfg(target_os = "windows")]
            if let Some(local) = live_env_dir(home, "LOCALAPPDATA") {
                probes.push(local.join("Programs").join("Antigravity"));
            }
            Some((
                home.join(".gemini").join("config").join("mcp_config.json"),
                probes,
            ))
        }
        "opencode" => {
            let cfg_dir = opencode_config_dir(home);
            let mut probes = vec![
                cfg_dir.clone(),
                home.join(".opencode"),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/OpenCode.app"),
                #[cfg(target_os = "macos")]
                PathBuf::from("/opt/homebrew/bin/opencode"),
            ];
            #[cfg(target_os = "windows")]
            {
                if let Some(appdata) = live_env_dir(home, "APPDATA") {
                    probes.push(appdata.join("opencode"));
                    probes.push(appdata.join("npm").join("opencode.cmd"));
                }
                if let Some(local) = live_env_dir(home, "LOCALAPPDATA") {
                    probes.push(local.join("OpenCode"));
                }
            }
            Some((cfg_dir.join("opencode.json"), probes))
        }
        "claude-code" => {
            let mut probes = vec![home.join(".claude"), home.join(".claude.json")];
            #[cfg(target_os = "windows")]
            {
                if let Some(appdata) = live_env_dir(home, "APPDATA") {
                    probes.push(appdata.join("npm").join("claude.cmd"));
                }
                if let Some(local) = live_env_dir(home, "LOCALAPPDATA") {
                    probes.push(local.join("Programs").join("claude-code"));
                }
            }
            Some((home.join(".claude.json"), probes))
        }
        "dsh" => {
            let dsh = dsh_home_dir(home);
            let mut probes = vec![
                dsh.clone(),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/DeepSeek Harness.app"),
            ];
            #[cfg(target_os = "windows")]
            if let Some(local) = live_env_dir(home, "LOCALAPPDATA") {
                probes.push(local.join("Programs").join("DeepSeek Harness"));
            }
            Some((dsh.join("cordis.patch.yml"), probes))
        }
        "cursor" => {
            let mut probes = vec![
                home.join(".cursor"),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/Cursor.app"),
            ];
            #[cfg(target_os = "windows")]
            {
                if let Some(local) = live_env_dir(home, "LOCALAPPDATA") {
                    probes.push(local.join("Programs").join("cursor"));
                }
                if let Some(appdata) = live_env_dir(home, "APPDATA") {
                    probes.push(appdata.join("Cursor"));
                }
            }
            Some((home.join(".cursor").join("mcp.json"), probes))
        }
        "gemini" => {
            let mut probes = vec![home.join(".gemini").join("settings.json")];
            #[cfg(target_os = "windows")]
            if let Some(appdata) = live_env_dir(home, "APPDATA") {
                probes.push(appdata.join("npm").join("gemini.cmd"));
            }
            Some((home.join(".gemini").join("settings.json"), probes))
        }
        "codex" => {
            let mut probes = vec![home.join(".codex")];
            #[cfg(target_os = "windows")]
            if let Some(appdata) = live_env_dir(home, "APPDATA") {
                probes.push(appdata.join("npm").join("codex.cmd"));
            }
            Some((home.join(".codex").join("config.toml"), probes))
        }
        "windsurf" => {
            let base = windsurf_config_dir(home);
            let mut probes = vec![
                base.clone(),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/Windsurf.app"),
            ];
            #[cfg(target_os = "windows")]
            if let Some(local) = live_env_dir(home, "LOCALAPPDATA") {
                probes.push(local.join("Programs").join("Windsurf"));
            }
            Some((base.join("mcp_config.json"), probes))
        }
        _ => None,
    }
}

fn client_skills_dir(id: &str, home: &Path) -> Option<PathBuf> {
    match id {
        "antigravity" => Some(home.join(".agents").join("skills")),
        "opencode" => Some(opencode_config_dir(home).join("skills")),
        "claude-code" => Some(home.join(".claude").join("skills")),
        "dsh" => Some(dsh_home_dir(home).join("skills")),
        "cursor" => Some(home.join(".cursor").join("skills")),
        "gemini" => Some(home.join(".gemini").join("skills")),
        "codex" => Some(home.join(".codex").join("skills")),
        "windsurf" => Some(windsurf_config_dir(home).join("skills")),
        _ => None,
    }
}

fn count_installed_skills(id: &str, home: &Path) -> (usize, bool) {
    let Some(dir) = client_skills_dir(id, home) else {
        return (0, true);
    };
    let mut present = 0usize;
    let mut all_match = true;
    for (name, expected) in BUNDLED_SKILLS {
        let p = dir.join(name).join("SKILL.md");
        match fs::read_to_string(&p) {
            Ok(actual) => {
                present += 1;
                if actual != *expected {
                    all_match = false;
                }
            }
            Err(_) => {
                all_match = false;
            }
        }
    }
    (present, all_match && present == BUNDLED_SKILLS.len())
}

fn sync_client_skills(id: &str, home: &Path, install: bool) -> Result<(), String> {
    let Some(dir) = client_skills_dir(id, home) else {
        return Ok(());
    };
    if install {
        for (name, content) in BUNDLED_SKILLS {
            let p = dir.join(name).join("SKILL.md");
            write_file_atomic(&p, content.as_bytes(), false)
                .map_err(|e| format!("Failed installing skill {}: {}", p.display(), e))?;
        }
    } else {
        for (name, _) in BUNDLED_SKILLS {
            let skill_dir = dir.join(name);
            if skill_dir.exists() {
                let _ = fs::remove_dir_all(&skill_dir);
            }
        }
    }
    Ok(())
}

fn read_optional_config(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Failed reading {}: {}", path.display(), e)),
    }
}

fn escape_toml_yaml_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7F}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn parse_toml_table_header(trimmed: &str) -> Option<&str> {
    if !trimmed.starts_with('[') {
        return None;
    }
    let rest = if let Some(inner) = trimmed.strip_prefix("[[") {
        let end = inner.find("]]")?;
        let after = inner[end + 2..].trim();
        if !after.is_empty() && !after.starts_with('#') {
            return None;
        }
        &inner[..end]
    } else {
        let inner = trimmed.strip_prefix('[')?;
        let end = inner.find(']')?;
        let after = inner[end + 1..].trim();
        if !after.is_empty() && !after.starts_with('#') {
            return None;
        }
        &inner[..end]
    };
    Some(rest.trim())
}

fn is_codex_rust_suite_table(table_header: &str) -> bool {
    let mut parts = table_header
        .split('.')
        .map(|seg| seg.trim().trim_matches('"').trim_matches('\''));
    matches!(
        (parts.next(), parts.next()),
        (Some("mcp_servers"), Some(RUST_SUITE_SERVER_KEY))
    )
}

fn strip_codex_rust_suite_tables(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut in_rust_suite_table = false;
    for line in existing.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some(hdr) = parse_toml_table_header(trimmed) {
            if is_codex_rust_suite_table(hdr) {
                in_rust_suite_table = true;
                continue;
            }
            in_rust_suite_table = false;
        }
        if in_rust_suite_table {
            continue;
        }
        out.push_str(line);
    }
    out
}

fn strip_mcp_managed_block(existing: &str) -> Result<String, String> {
    let mut out = String::with_capacity(existing.len());
    let mut skipping = false;
    for line in existing.split_inclusive('\n') {
        let trimmed = line.trim();
        if !skipping && trimmed == MCP_BLOCK_START {
            skipping = true;
            continue;
        }
        if skipping {
            if trimmed == MCP_BLOCK_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
    }
    if skipping {
        return Err(format!(
            "Malformed Rust Suite config block: found '{}' without matching '{}'.",
            MCP_BLOCK_START, MCP_BLOCK_END
        ));
    }
    Ok(out)
}

fn format_with_managed_block(mut cleaned: String, body: &str) -> String {
    while cleaned.ends_with("\n\n") {
        cleaned.pop();
    }
    if !cleaned.is_empty() && !cleaned.ends_with('\n') {
        cleaned.push('\n');
    }
    if !cleaned.is_empty() {
        cleaned.push('\n');
    }
    cleaned.push_str(MCP_BLOCK_START);
    cleaned.push('\n');
    cleaned.push_str(body.trim_end_matches('\n'));
    cleaned.push('\n');
    cleaned.push_str(MCP_BLOCK_END);
    cleaned.push('\n');
    cleaned
}

fn upsert_mcp_managed_block(path: &Path, body: &str) -> Result<(), String> {
    let existing = read_optional_config(path)?.unwrap_or_default();
    let cleaned = strip_mcp_managed_block(&existing)?;
    let out = format_with_managed_block(cleaned, body);
    write_file_atomic(path, out.as_bytes(), true)
        .map_err(|e| format!("Failed to update {}: {}", path.display(), e))
}

fn remove_mcp_managed_block(path: &Path) -> Result<(), String> {
    let Some(existing) = read_optional_config(path)? else {
        return Ok(());
    };
    if !existing.contains(MCP_BLOCK_START) {
        return Ok(());
    }
    let cleaned = strip_mcp_managed_block(&existing)?;
    let out = if cleaned.trim().is_empty() {
        String::new()
    } else {
        format!("{}\n", cleaned.trim_end())
    };
    write_file_atomic(path, out.as_bytes(), true)
        .map_err(|e| format!("Failed to update {}: {}", path.display(), e))
}

fn upsert_codex_mcp_config(path: &Path, body: &str) -> Result<(), String> {
    let existing = read_optional_config(path)?.unwrap_or_default();
    let without_managed = strip_mcp_managed_block(&existing)?;
    let cleaned = strip_codex_rust_suite_tables(&without_managed);
    let out = format_with_managed_block(cleaned, body);
    write_file_atomic(path, out.as_bytes(), true)
        .map_err(|e| format!("Failed to update {}: {}", path.display(), e))
}

fn remove_codex_mcp_config(path: &Path) -> Result<(), String> {
    let Some(existing) = read_optional_config(path)? else {
        return Ok(());
    };
    let has_table = existing.lines().any(|line| {
        parse_toml_table_header(line.trim()).is_some_and(is_codex_rust_suite_table)
    });
    if !existing.contains(MCP_BLOCK_START) && !has_table {
        return Ok(());
    }
    let without_managed = strip_mcp_managed_block(&existing)?;
    let cleaned = strip_codex_rust_suite_tables(&without_managed);
    let out = if cleaned.trim().is_empty() {
        String::new()
    } else {
        format!("{}\n", cleaned.trim_end())
    };
    write_file_atomic(path, out.as_bytes(), true)
        .map_err(|e| format!("Failed to update {}: {}", path.display(), e))
}

fn extract_managed_block(existing: &str) -> Option<String> {
    let mut in_block = false;
    let mut out = String::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == MCP_BLOCK_START {
            in_block = true;
            continue;
        }
        if in_block {
            if trimmed == MCP_BLOCK_END {
                return Some(out);
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    None
}

fn unquote_value(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(',').trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('b') => out.push('\u{08}'),
                    Some('f') => out.push('\u{0C}'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_string();
    }
    trimmed.to_string()
}

fn inspect_json_client(path: &Path, url_key: &str) -> (bool, Option<String>, Option<String>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, None, None);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (false, None, None);
    };
    let Some(entry) = val
        .get("mcpServers")
        .and_then(|s| s.as_object())
        .and_then(|map| map.get(RUST_SUITE_SERVER_KEY))
    else {
        return (false, None, None);
    };
    let url = entry
        .get(url_key)
        .or_else(|| entry.get("url"))
        .or_else(|| entry.get("httpUrl"))
        .or_else(|| entry.get("serverUrl"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let auth = entry
        .get("headers")
        .and_then(|h| h.get("Authorization"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    (true, url, auth)
}

fn inspect_opencode_client(path: &Path) -> (bool, Option<String>, Option<String>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, None, None);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (false, None, None);
    };
    let entry = val
        .get("mcp")
        .and_then(|m| m.get("servers"))
        .and_then(|s| s.get(RUST_SUITE_SERVER_KEY))
        .or_else(|| val.get("mcp").and_then(|m| m.get(RUST_SUITE_SERVER_KEY)));
    let Some(entry) = entry else {
        return (false, None, None);
    };
    let url = entry.get("url").and_then(|v| v.as_str()).map(|s| s.to_string());
    let auth = entry
        .get("headers")
        .and_then(|h| h.get("Authorization"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    (true, url, auth)
}

fn inspect_dsh_client(path: &Path) -> (bool, Option<String>, Option<String>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, None, None);
    };
    let connected = raw.contains(MCP_BLOCK_START)
        || raw.contains("id: rust-suite-mcp")
        || raw.contains("\"id\":\"rust-suite-mcp\"");
    if !connected {
        return (false, None, None);
    }
    let scope = extract_managed_block(&raw).unwrap_or(raw);
    // DSH requires `insert` to be a YAML list (`- id: rust-suite-mcp`); treat legacy object
    // syntax (`insert:\n    id: rust-suite-mcp`) as out-of-sync so auto-sync upgrades it.
    let valid_array_syntax = scope.lines().any(|l| l.trim() == "- id: rust-suite-mcp")
        || scope.contains("\"insert\":[");
    if !valid_array_syntax {
        return (true, None, None);
    }
    let mut url = None;
    let mut auth = None;
    for line in scope.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("url:") {
            url = Some(unquote_value(rest));
        } else if let Some(rest) = trimmed.strip_prefix("Authorization:") {
            auth = Some(unquote_value(rest));
        }
    }
    (true, url, auth)
}

fn extract_codex_url_and_auth(
    src: &str,
    filter_to_table: bool,
    url: &mut Option<String>,
    auth: &mut Option<String>,
) {
    let mut in_table = !filter_to_table;
    let mut in_headers_subtable = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(hdr) = parse_toml_table_header(trimmed) {
            if is_codex_rust_suite_table(hdr) {
                in_table = true;
                in_headers_subtable = hdr
                    .split('.')
                    .nth(2)
                    .map(|s| s.trim().trim_matches('"').trim_matches('\''))
                    == Some("http_headers");
            } else if filter_to_table {
                in_table = false;
                in_headers_subtable = false;
            }
            continue;
        }
        if !in_table {
            continue;
        }
        if in_headers_subtable {
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().trim_matches('"').trim_matches('\'');
                if key.eq_ignore_ascii_case("Authorization") {
                    *auth = Some(unquote_value(v));
                }
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if key == "url" {
                *url = Some(unquote_value(v));
            } else if key == "http_headers" {
                if let Some(idx) = v.find("Authorization") {
                    let after = &v[idx + "Authorization".len()..];
                    if let Some((_, val)) = after.split_once('=') {
                        let clean = val.trim().trim_end_matches('}').trim();
                        *auth = Some(unquote_value(clean));
                    }
                }
            }
        }
    }
}

fn inspect_codex_client(path: &Path) -> (bool, Option<String>, Option<String>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, None, None);
    };
    let managed = extract_managed_block(&raw);
    let has_table = raw.lines().any(|line| {
        parse_toml_table_header(line.trim()).is_some_and(is_codex_rust_suite_table)
    });
    if managed.is_none() && !has_table {
        return (false, None, None);
    }
    let mut url = None;
    let mut auth = None;
    if let Some(block) = managed {
        extract_codex_url_and_auth(&block, false, &mut url, &mut auth);
    } else {
        extract_codex_url_and_auth(&raw, true, &mut url, &mut auth);
    }
    (true, url, auth)
}

fn inspect_client_config(id: &str, config_path: &Path) -> (bool, Option<String>, Option<String>) {
    match id {
        "antigravity" | "claude-code" | "cursor" => inspect_json_client(config_path, "url"),
        "opencode" => inspect_opencode_client(config_path),
        "gemini" => inspect_json_client(config_path, "httpUrl"),
        "windsurf" => inspect_json_client(config_path, "serverUrl"),
        "dsh" => inspect_dsh_client(config_path),
        "codex" => inspect_codex_client(config_path),
        _ => (false, None, None),
    }
}

fn format_expected_mcp_target(endpoint_url: &str, cfg: &mcp::McpConfigDto) -> (String, Option<String>) {
    let profile = cfg.default_profile.trim();
    let profile = if profile.is_empty() { "core" } else { profile };
    let profiled_url = format!("{}?profile={}", endpoint_url, profile);
    let auth_tok = if cfg.require_auth && !cfg.auth_token.is_empty() {
        Some(cfg.auth_token.clone())
    } else {
        None
    };
    (profiled_url, auth_tok)
}

pub(crate) fn expected_mcp_target(state: &AppState) -> (String, Option<String>) {
    let status = mcp::current_status_dto(state);
    format_expected_mcp_target(&status.endpoint_url, &status.config)
}

fn merge_json_mcp_server(
    path: &Path,
    connect: bool,
    server_entry: serde_json::Value,
) -> Result<(), String> {
    let mut root = match read_optional_config(path)? {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("Existing config {} is not valid JSON: {}", path.display(), e))?,
        _ => serde_json::json!({}),
    };
    let Some(obj) = root.as_object_mut() else {
        return Err(format!("Config {} root must be a JSON object.", path.display()));
    };
    if connect {
        let servers = obj
            .entry("mcpServers".to_string())
            .or_insert_with(|| serde_json::json!({}));
        let Some(map) = servers.as_object_mut() else {
            return Err(format!("'mcpServers' in {} is not a JSON object.", path.display()));
        };
        map.insert(RUST_SUITE_SERVER_KEY.to_string(), server_entry);
    } else if let Some(map) = obj.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
        map.remove(RUST_SUITE_SERVER_KEY);
    }
    let formatted = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("Serialize JSON failed: {}", e))?;
    write_file_atomic(path, format!("{}\n", formatted).as_bytes(), true)
        .map_err(|e| format!("Failed writing {}: {}", path.display(), e))
}

fn merge_opencode_mcp_server(
    path: &Path,
    connect: bool,
    server_entry: serde_json::Value,
) -> Result<(), String> {
    let mut root = match read_optional_config(path)? {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("Existing config {} is not valid JSON: {}", path.display(), e))?,
        _ => serde_json::json!({}),
    };
    let Some(obj) = root.as_object_mut() else {
        return Err(format!("Config {} root must be a JSON object.", path.display()));
    };
    if connect {
        let mcp = obj
            .entry("mcp".to_string())
            .or_insert_with(|| serde_json::json!({}));
        let Some(mcp_obj) = mcp.as_object_mut() else {
            return Err(format!("'mcp' in {} is not a JSON object.", path.display()));
        };
        mcp_obj.remove(RUST_SUITE_SERVER_KEY);
        let servers = mcp_obj
            .entry("servers".to_string())
            .or_insert_with(|| serde_json::json!({}));
        let Some(servers_obj) = servers.as_object_mut() else {
            return Err(format!("'mcp.servers' in {} is not a JSON object.", path.display()));
        };
        servers_obj.insert(RUST_SUITE_SERVER_KEY.to_string(), server_entry);
    } else if let Some(mcp_obj) = obj.get_mut("mcp").and_then(|v| v.as_object_mut()) {
        if let Some(servers_obj) = mcp_obj.get_mut("servers").and_then(|v| v.as_object_mut()) {
            servers_obj.remove(RUST_SUITE_SERVER_KEY);
        }
        mcp_obj.remove(RUST_SUITE_SERVER_KEY);
    }
    let formatted = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("Serialize JSON failed: {}", e))?;
    write_file_atomic(path, format!("{}\n", formatted).as_bytes(), true)
        .map_err(|e| format!("Failed writing {}: {}", path.display(), e))
}

pub fn any_client_connected_in_live_home(state: &AppState) -> bool {
    let Some(home) = crate::platform_proxy::live_home_for_dotfiles(state) else {
        return false;
    };
    list_clients_in_home(&home, None, None)
        .into_iter()
        .any(|c| c.connected)
}

fn ensure_mcp_running_for_plugins(state: &Arc<AppState>) -> Result<(), String> {
    let mut cfg = state.mcp.config.read().unwrap().clone();
    if !cfg.auto_start {
        cfg.auto_start = true;
        *state.mcp.config.write().unwrap() = cfg.clone();
        mcp::persist_mcp_config(state, &cfg);
    }
    let is_running = mcp::current_status_dto(state).running;
    if !is_running {
        let _ = mcp::start_server(state)?;
    }
    Ok(())
}

pub fn list_clients_in_home(
    home: &Path,
    expected_url: Option<&str>,
    expected_auth_token: Option<&str>,
) -> Vec<AiClientDto> {
    let expected_auth_hdr = expected_auth_token.map(|t| format!("Bearer {}", t));
    let mut out = Vec::with_capacity(CLIENT_SPECS.len());
    for spec in CLIENT_SPECS {
        if let Some((cfg_path, probes)) = client_paths(spec.id, home) {
            let (connected, configured_url, configured_auth) =
                inspect_client_config(spec.id, &cfg_path);
            let detected = connected || probes.iter().any(|p| p.exists());
            let (skills_installed, skills_match) = count_installed_skills(spec.id, home);
            let in_sync = if !connected {
                true
            } else if let Some(exp_url) = expected_url {
                configured_url.as_deref() == Some(exp_url)
                    && configured_auth == expected_auth_hdr
                    && skills_match
            } else {
                skills_match
            };
            out.push(AiClientDto {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                detected,
                connected,
                config_path: cfg_path.to_string_lossy().to_string(),
                configured_url,
                in_sync,
                skills_installed,
                skills_total: BUNDLED_SKILLS.len(),
            });
        }
    }
    // Sort: connected first, then detected, then remaining in default order
    out.sort_by_key(|c| (!c.connected, !c.detected));
    out
}

pub fn sync_connected_clients_in_home(
    home: &Path,
    profiled_url: &str,
    auth_token: Option<&str>,
) -> Vec<String> {
    let current = list_clients_in_home(home, Some(profiled_url), auth_token);
    let mut updated = Vec::new();
    for c in current {
        if c.connected && !c.in_sync {
            if toggle_client_in_home(home, &c.id, true, profiled_url, auth_token).is_ok() {
                updated.push(c.name);
            }
        }
    }
    updated
}

/// Immediately updates every installed AI plugin config file whenever the MCP server's
/// host, port, profile, or bearer token changes, and pushes `"ai-clients-changed"` to the UI.
pub fn sync_connected_clients(state: &AppState) -> Vec<String> {
    let Some(home) = crate::platform_proxy::live_home_for_dotfiles(state) else {
        return Vec::new();
    };
    let (profiled_url, auth_tok) = expected_mcp_target(state);
    let updated = sync_connected_clients_in_home(&home, &profiled_url, auth_tok.as_deref());
    let clients = list_clients_in_home(&home, Some(&profiled_url), auth_tok.as_deref());
    state.mcp.emit_event("ai-clients-changed", clients);
    updated
}

pub fn list_clients_for_state(state: &AppState) -> Vec<AiClientDto> {
    let (profiled_url, auth_tok) = expected_mcp_target(state);
    list_clients_in_home(&user_home(), Some(&profiled_url), auth_tok.as_deref())
}

pub fn toggle_client_in_home(
    home: &Path,
    id: &str,
    connect: bool,
    profiled_url: &str,
    auth_token: Option<&str>,
) -> Result<Vec<AiClientDto>, String> {
    let Some((cfg_path, _)) = client_paths(id, home) else {
        return Err(format!("Unknown AI client '{}'.", id));
    };

    match id {
        "antigravity" => {
            let mut entry = serde_json::json!({
                "url": profiled_url,
            });
            if let Some(tok) = auth_token {
                entry["headers"] = serde_json::json!({
                    "Authorization": format!("Bearer {}", tok),
                });
            }
            merge_json_mcp_server(&cfg_path, connect, entry)?;
        }
        "opencode" => {
            let mut entry = serde_json::json!({
                "type": "remote",
                "url": profiled_url,
            });
            if let Some(tok) = auth_token {
                entry["headers"] = serde_json::json!({
                    "Authorization": format!("Bearer {}", tok),
                });
            }
            merge_opencode_mcp_server(&cfg_path, connect, entry)?;
        }
        "claude-code" => {
            let mut entry = serde_json::json!({
                "type": "http",
                "url": profiled_url,
            });
            if let Some(tok) = auth_token {
                entry["headers"] = serde_json::json!({
                    "Authorization": format!("Bearer {}", tok),
                });
            }
            merge_json_mcp_server(&cfg_path, connect, entry)?;
        }
        "cursor" => {
            let mut entry = serde_json::json!({
                "url": profiled_url,
            });
            if let Some(tok) = auth_token {
                entry["headers"] = serde_json::json!({
                    "Authorization": format!("Bearer {}", tok),
                });
            }
            merge_json_mcp_server(&cfg_path, connect, entry)?;
        }
        "gemini" => {
            let mut entry = serde_json::json!({
                "httpUrl": profiled_url,
            });
            if let Some(tok) = auth_token {
                entry["headers"] = serde_json::json!({
                    "Authorization": format!("Bearer {}", tok),
                });
            }
            merge_json_mcp_server(&cfg_path, connect, entry)?;
        }
        "windsurf" => {
            let mut entry = serde_json::json!({
                "serverUrl": profiled_url,
            });
            if let Some(tok) = auth_token {
                entry["headers"] = serde_json::json!({
                    "Authorization": format!("Bearer {}", tok),
                });
            }
            merge_json_mcp_server(&cfg_path, connect, entry)?;
        }
        "dsh" => {
            if connect {
                let auth_block = match auth_token {
                    Some(tok) => format!(
                        "        headers:\n          Authorization: \"Bearer {}\"\n",
                        escape_toml_yaml_double_quoted(tok)
                    ),
                    None => String::new(),
                };
                // DSH cordis.patch.yml requires `insert` to be an array of plugin entries.
                let yaml = format!(
                    "- insert:\n    - id: rust-suite-mcp\n      name: \"@deepseek-ai/dsh-mcp-client\"\n      config:\n        serverName: rustsuite\n        transport: streamable-http\n        url: \"{}\"\n        toolLoading: on-demand\n{}",
                    escape_toml_yaml_double_quoted(profiled_url),
                    auth_block,
                );
                upsert_mcp_managed_block(&cfg_path, &yaml)?;
            } else {
                remove_mcp_managed_block(&cfg_path)?;
            }
        }
        "codex" => {
            if connect {
                let auth_line = match auth_token {
                    Some(tok) => format!(
                        "http_headers = {{ Authorization = \"Bearer {}\" }}\n",
                        escape_toml_yaml_double_quoted(tok)
                    ),
                    None => String::new(),
                };
                let toml = format!(
                    "[mcp_servers.rust-suite]\nurl = \"{}\"\n{}",
                    escape_toml_yaml_double_quoted(profiled_url),
                    auth_line,
                );
                upsert_codex_mcp_config(&cfg_path, &toml)?;
            } else {
                remove_codex_mcp_config(&cfg_path)?;
            }
        }
        _ => return Err(format!("Unsupported AI client '{}'.", id)),
    }

    sync_client_skills(id, home, connect)?;

    Ok(list_clients_in_home(home, Some(profiled_url), auth_token))
}

#[tauri::command]
pub fn ai_clients_list(state: State<'_, Arc<AppState>>) -> Vec<AiClientDto> {
    list_clients_for_state(&state)
}

#[tauri::command]
pub fn ai_clients_sync_all(state: State<'_, Arc<AppState>>) -> Result<Vec<AiClientDto>, String> {
    let home = user_home();
    if list_clients_in_home(&home, None, None).iter().any(|c| c.connected) {
        ensure_mcp_running_for_plugins(&state)?;
    }
    let (profiled_url, auth_tok) = expected_mcp_target(&state);
    let _ = sync_connected_clients_in_home(&home, &profiled_url, auth_tok.as_deref());
    let clients = list_clients_in_home(&home, Some(&profiled_url), auth_tok.as_deref());
    state.mcp.emit_event("ai-clients-changed", clients.clone());
    Ok(clients)
}

#[tauri::command]
pub fn ai_client_toggle(
    state: State<'_, Arc<AppState>>,
    id: String,
    connect: bool,
) -> Result<AiClientToggleResultDto, String> {
    // Zero-config UX: connecting any AI client automatically ensures the local AI server
    // is running and enabled on startup so the user never has to toggle a server switch first.
    if connect {
        ensure_mcp_running_for_plugins(&state)?;
    }

    let (profiled_url, auth_tok) = expected_mcp_target(&state);
    let clients = toggle_client_in_home(&user_home(), &id, connect, &profiled_url, auth_tok.as_deref())?;
    state.mcp.emit_event("ai-clients-changed", clients.clone());
    let next_status = mcp::current_status_dto(&state);
    Ok(AiClientToggleResultDto {
        clients,
        mcp_status: next_status,
    })
}

#[cfg(test)]
mod ai_clients_tests {
    use super::*;

    #[test]
    fn one_click_connect_and_disconnect_preserves_existing_configs_across_json_yaml_and_toml() {
        let home = std::env::temp_dir().join(format!(
            "rustsuite-ai-clients-test-{}-{}",
            std::process::id(),
            crate::project::now_epoch_ms()
        ));
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".dsh")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
        fs::create_dir_all(home.join(".config").join("opencode")).unwrap();

        // Seed existing user configs
        fs::write(
            home.join(".claude.json"),
            r#"{"theme":"dark","mcpServers":{"existing":{"type":"stdio","command":"echo"}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".gemini").join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"browse":{"command":"/usr/local/bin/browse","args":["mcp"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".config").join("opencode").join("opencode.json"),
            r#"{"mcp":{"servers":{"browse":{"type":"local","command":["browse","mcp"]}}},"shell":"zsh"}"#,
        )
        .unwrap();
        fs::write(
            home.join(".dsh").join("cordis.patch.yml"),
            "- {\"id\":\"existing-plugin\",\"config\":{}}\n",
        )
        .unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "model = \"o3\"\n",
        )
        .unwrap();

        let initial = list_clients_in_home(&home, None, None);
        assert!(initial.iter().find(|c| c.id == "antigravity").unwrap().detected);
        assert!(initial.iter().find(|c| c.id == "opencode").unwrap().detected);
        assert!(initial.iter().find(|c| c.id == "claude-code").unwrap().detected);
        assert!(!initial.iter().find(|c| c.id == "claude-code").unwrap().connected);

        let url = "http://127.0.0.1:9877/mcp?profile=core";

        // Connect Antigravity, OpenCode, Claude Code, DSH, Codex, Cursor
        let test_ids = ["antigravity", "opencode", "claude-code", "dsh", "codex", "cursor"];
        for cid in test_ids {
            let list = toggle_client_in_home(&home, cid, true, url, None).unwrap();
            let entry = list.iter().find(|c| c.id == cid).unwrap();
            assert!(entry.connected, "{} must be connected", cid);
            assert!(entry.in_sync, "{} must be in sync immediately after install", cid);
            assert_eq!(entry.skills_installed, 3, "{} must install 3 bundled skills", cid);
            assert_eq!(entry.skills_total, 3);
            assert_eq!(entry.configured_url.as_deref(), Some(url));
        }
        assert!(home.join(".agents/skills/rust-suite-triage/SKILL.md").exists());
        assert!(home.join(".config/opencode/skills/rust-suite-triage/SKILL.md").exists());
        assert!(home.join(".claude/skills/rust-suite-triage/SKILL.md").exists());
        assert!(home.join(".dsh/skills/rust-suite-tcp-codec/SKILL.md").exists());
        assert!(home.join(".codex/skills/rust-suite-browser-verify/SKILL.md").exists());

        // Verify existing keys preserved and exact schemas match
        let agy_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(home.join(".gemini/config/mcp_config.json")).unwrap(),
        )
        .unwrap();
        assert!(agy_json["mcpServers"]["browse"].is_object());
        assert_eq!(agy_json["mcpServers"]["rust-suite"]["url"], url);

        let oc_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(home.join(".config/opencode/opencode.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(oc_json["shell"], "zsh");
        assert!(oc_json["mcp"]["servers"]["browse"].is_object());
        assert_eq!(oc_json["mcp"]["servers"]["rust-suite"]["type"], "remote");
        assert_eq!(oc_json["mcp"]["servers"]["rust-suite"]["url"], url);

        let claude_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(claude_json["theme"], "dark");
        assert!(claude_json["mcpServers"]["existing"].is_object());
        assert_eq!(claude_json["mcpServers"]["rust-suite"]["url"], url);

        let dsh_yml = fs::read_to_string(home.join(".dsh").join("cordis.patch.yml")).unwrap();
        assert!(dsh_yml.contains("existing-plugin"));
        assert!(dsh_yml.contains("- id: rust-suite-mcp"), "DSH insert MUST be a YAML array: {}", dsh_yml);

        let codex_toml = fs::read_to_string(home.join(".codex").join("config.toml")).unwrap();
        assert!(codex_toml.contains("model = \"o3\""));
        assert!(codex_toml.contains("[mcp_servers.rust-suite]"));

        // Port & auth token change must be detected as out-of-sync and auto-synced cleanly
        let new_url = "http://127.0.0.1:9911/mcp?profile=core";
        let drifted = list_clients_in_home(&home, Some(new_url), Some("secret-tok-123"));
        for cid in test_ids {
            let entry = drifted.iter().find(|c| c.id == cid).unwrap();
            assert!(entry.connected);
            assert!(!entry.in_sync, "{} must report drift after port/token change", cid);
            assert_eq!(entry.configured_url.as_deref(), Some(url));
        }

        let updated = sync_connected_clients_in_home(&home, new_url, Some("secret-tok-123"));
        assert_eq!(updated.len(), 6);

        let synced = list_clients_in_home(&home, Some(new_url), Some("secret-tok-123"));
        for cid in test_ids {
            let entry = synced.iter().find(|c| c.id == cid).unwrap();
            assert!(entry.connected);
            assert!(entry.in_sync, "{} must be in sync after auto-sync", cid);
            assert_eq!(entry.configured_url.as_deref(), Some(new_url));
        }
        let claude_synced: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(claude_synced["theme"], "dark");
        assert_eq!(claude_synced["mcpServers"]["rust-suite"]["url"], new_url);
        assert_eq!(
            claude_synced["mcpServers"]["rust-suite"]["headers"]["Authorization"],
            "Bearer secret-tok-123"
        );
        let dsh_synced = fs::read_to_string(home.join(".dsh").join("cordis.patch.yml")).unwrap();
        assert!(dsh_synced.contains("existing-plugin"));
        assert!(dsh_synced.contains("- id: rust-suite-mcp"));
        assert!(dsh_synced.contains(new_url));
        assert!(dsh_synced.contains("Bearer secret-tok-123"));
        let codex_synced = fs::read_to_string(home.join(".codex").join("config.toml")).unwrap();
        assert!(codex_synced.contains("model = \"o3\""));
        assert!(codex_synced.contains(new_url));
        assert!(codex_synced.contains("Bearer secret-tok-123"));

        // Disconnect all 6 and verify clean restoration (including bundled skills removal)
        for cid in test_ids {
            let list = toggle_client_in_home(&home, cid, false, new_url, Some("secret-tok-123")).unwrap();
            let entry = list.iter().find(|c| c.id == cid).unwrap();
            assert!(!entry.connected, "{} must be disconnected", cid);
            assert_eq!(entry.skills_installed, 0, "{} skills must be cleaned up on remove", cid);
        }
        assert!(!home.join(".agents/skills/rust-suite-triage").exists());
        assert!(!home.join(".config/opencode/skills/rust-suite-triage").exists());
        assert!(!home.join(".claude/skills/rust-suite-triage").exists());
        assert!(!home.join(".dsh/skills/rust-suite-tcp-codec").exists());
        let claude_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert!(claude_after["mcpServers"]["existing"].is_object());
        assert!(claude_after["mcpServers"].get("rust-suite").is_none());

        let oc_after: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(home.join(".config/opencode/opencode.json")).unwrap(),
        )
        .unwrap();
        assert!(oc_after["mcp"]["servers"]["browse"].is_object());
        assert!(oc_after["mcp"]["servers"].get("rust-suite").is_none());

        let dsh_after = fs::read_to_string(home.join(".dsh").join("cordis.patch.yml")).unwrap();
        assert!(dsh_after.contains("existing-plugin"));
        assert!(!dsh_after.contains("rust-suite-mcp"));

        let codex_after = fs::read_to_string(home.join(".codex").join("config.toml")).unwrap();
        assert_eq!(codex_after.trim(), "model = \"o3\"");

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn ai_client_hardening_owner_only_unclosed_block_unmanaged_codex_and_profile_fidelity() {
        let home = std::env::temp_dir().join(format!(
            "rustsuite-ai-clients-hardening-{}-{}",
            std::process::id(),
            crate::project::now_epoch_ms()
        ));
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".dsh")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();

        // 1. P1-35: Missing MCP_BLOCK_END refuses to truncate user lines to EOF
        let dsh_path = home.join(".dsh").join("cordis.patch.yml");
        let corrupted = format!("{}\n- insert:\n    - id: rust-suite-mcp\n# user important config\n", MCP_BLOCK_START);
        fs::write(&dsh_path, &corrupted).unwrap();
        assert!(remove_mcp_managed_block(&dsh_path).is_err());
        assert_eq!(fs::read_to_string(&dsh_path).unwrap(), corrupted);

        // 2. P1-35: Non-NotFound read error propagates instead of wiping
        let dir_as_file = home.join(".claude").join("dir_config");
        fs::create_dir_all(&dir_as_file).unwrap();
        assert!(merge_json_mcp_server(&dir_as_file, true, serde_json::json!({})).is_err());

        // 3. P1-35: Unmanaged Codex [mcp_servers.rust-suite] table is upgraded cleanly without duplication and removed on disconnect
        let codex_path = home.join(".codex").join("config.toml");
        fs::write(
            &codex_path,
            "model = \"o3\"\n\n[mcp_servers.rust-suite]\nurl = \"http://127.0.0.1:9877/mcp\"\n\n[mcp_servers.other]\nurl = \"http://127.0.0.1:9999/mcp\"\n",
        )
        .unwrap();
        let url = "http://127.0.0.1:9877/mcp?profile=full";
        let tok_with_ctrl = "tok\nline2\t\"quoted\"";
        let list = toggle_client_in_home(&home, "codex", true, url, Some(tok_with_ctrl)).unwrap();
        let codex_entry = list.iter().find(|c| c.id == "codex").unwrap();
        assert!(codex_entry.connected);
        assert!(codex_entry.in_sync);
        let written_codex = fs::read_to_string(&codex_path).unwrap();
        assert_eq!(written_codex.matches("[mcp_servers.rust-suite]").count(), 1);
        assert!(written_codex.contains("[mcp_servers.other]"));
        assert!(written_codex.contains("\\nline2\\t\\\"quoted\\\""));

        // P1-34: owner-only 0600 permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&codex_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Codex config with Bearer token must be 0600");
        }

        let after_disc = toggle_client_in_home(&home, "codex", false, url, Some(tok_with_ctrl)).unwrap();
        assert!(!after_disc.iter().find(|c| c.id == "codex").unwrap().connected);
        let cleaned_codex = fs::read_to_string(&codex_path).unwrap();
        assert!(!cleaned_codex.contains("[mcp_servers.rust-suite]"));
        assert!(cleaned_codex.contains("[mcp_servers.other]"));

        // 4. P2-12: expected_mcp_target honors "full" directly without rewriting to "core"
        let mut cfg = mcp::McpConfigDto::default();
        cfg.default_profile = "full".to_string();
        cfg.require_auth = true;
        cfg.auth_token = "abc123".to_string();
        let (target_url, target_tok) = format_expected_mcp_target("http://127.0.0.1:9877/mcp", &cfg);
        assert_eq!(target_url, "http://127.0.0.1:9877/mcp?profile=full");
        assert_eq!(target_tok.as_deref(), Some("abc123"));

        let _ = fs::remove_dir_all(&home);
    }
}
