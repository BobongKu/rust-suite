use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::platform_proxy::dotfiles::{shell_escape_double_quoted, write_file_atomic};
use crate::{mcp, user_home, AppState};

const RUST_SUITE_SERVER_KEY: &str = "rust-suite";
const MCP_BLOCK_START: &str = "# >>> rust-suite-mcp >>>";
const MCP_BLOCK_END: &str = "# <<< rust-suite-mcp <<<";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiClientDto {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub connected: bool,
    pub config_path: String,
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
        id: "claude-code",
        name: "Claude Code",
    },
    ClientSpec {
        id: "dsh",
        name: "DSH (DeepSeek)",
    },
    ClientSpec {
        id: "cursor",
        name: "Cursor",
    },
    ClientSpec {
        id: "gemini",
        name: "Gemini / Antigravity",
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

fn app_data_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata);
            }
        }
        return home.join("AppData").join("Roaming");
    }
    #[cfg(not(target_os = "windows"))]
    {
        home.to_path_buf()
    }
}

fn dsh_home_dir(home: &Path) -> PathBuf {
    if let Ok(custom) = std::env::var("DSH_HOME") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() && home == user_home() {
            return PathBuf::from(trimmed);
        }
    }
    home.join(".dsh")
}

fn client_paths(id: &str, home: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    match id {
        "claude-code" => Some((
            home.join(".claude.json"),
            vec![home.join(".claude"), home.join(".claude.json")],
        )),
        "dsh" => {
            let dsh = dsh_home_dir(home);
            Some((dsh.join("cordis.patch.yml"), vec![dsh]))
        }
        "cursor" => Some((
            home.join(".cursor").join("mcp.json"),
            vec![
                home.join(".cursor"),
                #[cfg(target_os = "macos")]
                PathBuf::from("/Applications/Cursor.app"),
            ],
        )),
        "gemini" => Some((
            home.join(".gemini").join("settings.json"),
            vec![home.join(".gemini"), home.join(".gemini").join("antigravity")],
        )),
        "codex" => Some((
            home.join(".codex").join("config.toml"),
            vec![home.join(".codex")],
        )),
        "windsurf" => {
            let base = if cfg!(target_os = "windows") {
                app_data_dir(home).join("codeium").join("windsurf")
            } else {
                home.join(".codeium").join("windsurf")
            };
            Some((
                base.join("mcp_config.json"),
                vec![
                    base,
                    #[cfg(target_os = "macos")]
                    PathBuf::from("/Applications/Windsurf.app"),
                ],
            ))
        }
        _ => None,
    }
}

fn strip_mcp_managed_block(existing: &str) -> String {
    let mut out = String::with_capacity(existing.len());
    let mut skipping = false;
    for line in existing.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == MCP_BLOCK_START {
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
    out
}

fn upsert_mcp_managed_block(path: &Path, body: &str) -> Result<(), String> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let mut cleaned = strip_mcp_managed_block(&existing);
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
    write_file_atomic(path, cleaned.as_bytes(), false)
        .map_err(|e| format!("Failed to update {}: {}", path.display(), e))
}

fn remove_mcp_managed_block(path: &Path) -> Result<(), String> {
    let Ok(existing) = fs::read_to_string(path) else {
        return Ok(());
    };
    if !existing.contains(MCP_BLOCK_START) {
        return Ok(());
    }
    let cleaned = strip_mcp_managed_block(&existing);
    let out = if cleaned.trim().is_empty() {
        String::new()
    } else {
        format!("{}\n", cleaned.trim_end())
    };
    write_file_atomic(path, out.as_bytes(), false)
        .map_err(|e| format!("Failed to update {}: {}", path.display(), e))
}

fn is_json_client_connected(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    val.get("mcpServers")
        .and_then(|s| s.as_object())
        .map(|map| map.contains_key(RUST_SUITE_SERVER_KEY))
        .unwrap_or(false)
}

fn is_client_connected(id: &str, config_path: &Path) -> bool {
    match id {
        "claude-code" | "cursor" | "gemini" | "windsurf" => is_json_client_connected(config_path),
        "dsh" => fs::read_to_string(config_path)
            .map(|s| s.contains(MCP_BLOCK_START) || s.contains("id: rust-suite-mcp") || s.contains("\"id\":\"rust-suite-mcp\""))
            .unwrap_or(false),
        "codex" => fs::read_to_string(config_path)
            .map(|s| s.contains(MCP_BLOCK_START) || s.contains("[mcp_servers.rust-suite]"))
            .unwrap_or(false),
        _ => false,
    }
}

fn merge_json_mcp_server(
    path: &Path,
    connect: bool,
    server_entry: serde_json::Value,
) -> Result<(), String> {
    let mut root = match fs::read_to_string(path) {
        Ok(raw) if !raw.trim().is_empty() => serde_json::from_str::<serde_json::Value>(&raw)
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
    write_file_atomic(path, format!("{}\n", formatted).as_bytes(), false)
        .map_err(|e| format!("Failed writing {}: {}", path.display(), e))
}

pub fn list_clients_in_home(home: &Path) -> Vec<AiClientDto> {
    let mut out = Vec::with_capacity(CLIENT_SPECS.len());
    for spec in CLIENT_SPECS {
        if let Some((cfg_path, probes)) = client_paths(spec.id, home) {
            let connected = is_client_connected(spec.id, &cfg_path);
            let detected = connected || probes.iter().any(|p| p.exists());
            out.push(AiClientDto {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                detected,
                connected,
                config_path: cfg_path.to_string_lossy().to_string(),
            });
        }
    }
    // Sort: connected first, then detected, then remaining in default order
    out.sort_by_key(|c| (!c.connected, !c.detected));
    out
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
                        "      headers:\n        Authorization: \"Bearer {}\"\n",
                        shell_escape_double_quoted(tok)
                    ),
                    None => String::new(),
                };
                let yaml = format!(
                    "- insert:\n    id: rust-suite-mcp\n    name: \"@deepseek-ai/dsh-mcp-client\"\n    config:\n      serverName: rustsuite\n      transport: streamable-http\n      url: \"{}\"\n      toolLoading: on-demand\n{}",
                    shell_escape_double_quoted(profiled_url),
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
                        shell_escape_double_quoted(tok)
                    ),
                    None => String::new(),
                };
                let toml = format!(
                    "[mcp_servers.rust-suite]\nurl = \"{}\"\n{}",
                    shell_escape_double_quoted(profiled_url),
                    auth_line,
                );
                upsert_mcp_managed_block(&cfg_path, &toml)?;
            } else {
                remove_mcp_managed_block(&cfg_path)?;
            }
        }
        _ => return Err(format!("Unsupported AI client '{}'.", id)),
    }

    Ok(list_clients_in_home(home))
}

#[tauri::command]
pub fn ai_clients_list() -> Vec<AiClientDto> {
    list_clients_in_home(&user_home())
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
        let mut cfg = state.mcp.config.read().unwrap().clone();
        if !cfg.auto_start {
            cfg.auto_start = true;
            *state.mcp.config.write().unwrap() = cfg.clone();
            mcp::persist_mcp_config(&state, &cfg);
        }
        let is_running = mcp::current_status_dto(&state).running;
        if !is_running {
            let _ = mcp::start_server(&state)?;
        }
    }

    let status = mcp::current_status_dto(&state);
    let profile = if status.config.default_profile == "full" {
        "core"
    } else {
        status.config.default_profile.as_str()
    };
    let profiled_url = format!("{}?profile={}", status.endpoint_url, profile);
    let auth_tok = if status.config.require_auth && !status.config.auth_token.is_empty() {
        Some(status.config.auth_token.as_str())
    } else {
        None
    };

    let clients = toggle_client_in_home(&user_home(), &id, connect, &profiled_url, auth_tok)?;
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

        // Seed existing user configs
        fs::write(
            home.join(".claude.json"),
            r#"{"theme":"dark","mcpServers":{"existing":{"type":"stdio","command":"echo"}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".dsh").join("cordis.patch.yml"),
            "- id: existing-plugin\n  config: {}\n",
        )
        .unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "model = \"o3\"\n",
        )
        .unwrap();

        let initial = list_clients_in_home(&home);
        assert!(initial.iter().find(|c| c.id == "claude-code").unwrap().detected);
        assert!(!initial.iter().find(|c| c.id == "claude-code").unwrap().connected);

        let url = "http://127.0.0.1:9877/mcp?profile=core";

        // Connect Claude Code, DSH, Codex, Cursor
        for cid in ["claude-code", "dsh", "codex", "cursor"] {
            let list = toggle_client_in_home(&home, cid, true, url, None).unwrap();
            assert!(
                list.iter().find(|c| c.id == cid).unwrap().connected,
                "{} must be connected",
                cid
            );
        }

        // Verify existing keys preserved
        let claude_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(claude_json["theme"], "dark");
        assert!(claude_json["mcpServers"]["existing"].is_object());
        assert_eq!(claude_json["mcpServers"]["rust-suite"]["url"], url);

        let dsh_yml = fs::read_to_string(home.join(".dsh").join("cordis.patch.yml")).unwrap();
        assert!(dsh_yml.contains("existing-plugin"));
        assert!(dsh_yml.contains("rust-suite-mcp"));

        let codex_toml = fs::read_to_string(home.join(".codex").join("config.toml")).unwrap();
        assert!(codex_toml.contains("model = \"o3\""));
        assert!(codex_toml.contains("[mcp_servers.rust-suite]"));

        // Disconnect all 4 and verify clean restoration
        for cid in ["claude-code", "dsh", "codex", "cursor"] {
            let list = toggle_client_in_home(&home, cid, false, url, None).unwrap();
            assert!(
                !list.iter().find(|c| c.id == cid).unwrap().connected,
                "{} must be disconnected",
                cid
            );
        }
        let claude_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert!(claude_after["mcpServers"]["existing"].is_object());
        assert!(claude_after["mcpServers"].get("rust-suite").is_none());

        let dsh_after = fs::read_to_string(home.join(".dsh").join("cordis.patch.yml")).unwrap();
        assert!(dsh_after.contains("existing-plugin"));
        assert!(!dsh_after.contains("rust-suite-mcp"));

        let codex_after = fs::read_to_string(home.join(".codex").join("config.toml")).unwrap();
        assert_eq!(codex_after.trim(), "model = \"o3\"");

        let _ = fs::remove_dir_all(&home);
    }
}
