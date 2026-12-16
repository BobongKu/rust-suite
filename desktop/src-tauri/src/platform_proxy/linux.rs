use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

use super::dotfiles::{shell_escape_double_quoted, write_file_atomic};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GnomeProxyBackup {
    pub mode: String,
    pub http_host: String,
    pub http_port: String,
    pub https_host: String,
    pub https_port: String,
    #[serde(default)]
    pub socks_host: String,
    #[serde(default)]
    pub socks_port: String,
    pub ignore_hosts: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdeProxyBackup {
    pub tool: String,
    pub proxy_type: String,
    pub http_proxy: String,
    pub https_proxy: String,
    #[serde(default)]
    pub socks_proxy: String,
    pub no_proxy: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "camelCase")]
pub enum LinuxProxyBackup {
    Gnome(GnomeProxyBackup),
    Kde(KdeProxyBackup),
}

fn has_gnome_proxy_schema() -> bool {
    Command::new("gsettings")
        .args(["get", "org.gnome.system.proxy", "mode"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn detect_kde_write_tool() -> Option<&'static str> {
    for bin in ["kwriteconfig6", "kwriteconfig5"] {
        if Command::new(bin).arg("--help").output().is_ok() {
            return Some(bin);
        }
    }
    None
}

fn kde_read_tool(write_tool: &str) -> &'static str {
    if write_tool.ends_with('6') {
        "kreadconfig6"
    } else {
        "kreadconfig5"
    }
}

pub fn system_proxy_supported() -> bool {
    has_gnome_proxy_schema() || detect_kde_write_tool().is_some()
}

fn gsettings_get(schema: &str, key: &str) -> String {
    Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

pub fn capture_current_backup(our_ports: &[i32]) -> Result<LinuxProxyBackup, String> {
    if has_gnome_proxy_schema() {
        let mode = gsettings_get("org.gnome.system.proxy", "mode");
        let http_host = gsettings_get("org.gnome.system.proxy.http", "host");
        let http_port = gsettings_get("org.gnome.system.proxy.http", "port");
        let https_host = gsettings_get("org.gnome.system.proxy.https", "host");
        let https_port = gsettings_get("org.gnome.system.proxy.https", "port");
        let socks_host = gsettings_get("org.gnome.system.proxy.socks", "host");
        let socks_port = gsettings_get("org.gnome.system.proxy.socks", "port");
        let ignore_hosts = gsettings_get("org.gnome.system.proxy", "ignore-hosts");
        let is_ours = mode.contains("manual")
            && http_host.contains("127.0.0.1")
            && our_ports
                .iter()
                .any(|p| http_port.trim() == p.to_string());
        return Ok(LinuxProxyBackup::Gnome(GnomeProxyBackup {
            mode: if is_ours { "'none'".to_string() } else { mode },
            http_host: if is_ours { "''".to_string() } else { http_host },
            http_port: if is_ours { "0".to_string() } else { http_port },
            https_host: if is_ours { "''".to_string() } else { https_host },
            https_port: if is_ours { "0".to_string() } else { https_port },
            socks_host: if is_ours { "''".to_string() } else { socks_host },
            socks_port: if is_ours { "0".to_string() } else { socks_port },
            ignore_hosts: if is_ours {
                "['localhost', '127.0.0.0/8', '::1']".to_string()
            } else {
                ignore_hosts
            },
        }));
    }
    if let Some(tool) = detect_kde_write_tool() {
        let reader = kde_read_tool(tool);
        let read_k = |key: &str| -> String {
            Command::new(reader)
                .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default()
        };
        let proxy_type = read_k("ProxyType");
        let http_proxy = read_k("httpProxy");
        let https_proxy = read_k("httpsProxy");
        let socks_proxy = read_k("socksProxy");
        let no_proxy = read_k("NoProxyFor");
        let is_ours = proxy_type == "1"
            && our_ports
                .iter()
                .any(|p| http_proxy.contains(&format!("127.0.0.1 {}", p)) || http_proxy.contains(&format!("127.0.0.1:{}", p)));
        return Ok(LinuxProxyBackup::Kde(KdeProxyBackup {
            tool: tool.to_string(),
            proxy_type: if is_ours { "0".to_string() } else { proxy_type },
            http_proxy: if is_ours { String::new() } else { http_proxy },
            https_proxy: if is_ours { String::new() } else { https_proxy },
            socks_proxy: if is_ours { String::new() } else { socks_proxy },
            no_proxy: if is_ours { String::new() } else { no_proxy },
        }));
    }
    Err("No GNOME (gsettings) or KDE desktop proxy backend detected. Use CLI & AI Agents mode or Proxy Terminal.".to_string())
}

pub fn apply_system_proxy(
    backup: &LinuxProxyBackup,
    proxy_port: i32,
    socks_port: Option<u16>,
    bypass_llm_apis: bool,
) -> Result<(), String> {
    let mut ignore_items: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.0/8".to_string(),
        "::1".to_string(),
    ];
    if bypass_llm_apis {
        for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            ignore_items.push((*h).to_string());
        }
    }
    let port_s = proxy_port.to_string();
    match backup {
        LinuxProxyBackup::Gnome(g) => {
            let gvariant_list = format!(
                "[{}]",
                ignore_items
                    .iter()
                    .map(|s| format!("'{}'", s.replace('\'', "")))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let socks_host_val = if socks_port.is_some() {
                "'127.0.0.1'".to_string()
            } else if !g.socks_host.is_empty() {
                g.socks_host.clone()
            } else {
                "''".to_string()
            };
            let socks_port_val = match socks_port {
                Some(sp) => sp.to_string(),
                None if !g.socks_port.is_empty() => g.socks_port.clone(),
                None => "0".to_string(),
            };
            let calls: &[&[&str]] = &[
                &["set", "org.gnome.system.proxy.http", "host", "'127.0.0.1'"],
                &["set", "org.gnome.system.proxy.http", "port", &port_s],
                &["set", "org.gnome.system.proxy.https", "host", "'127.0.0.1'"],
                &["set", "org.gnome.system.proxy.https", "port", &port_s],
                &["set", "org.gnome.system.proxy.socks", "host", &socks_host_val],
                &["set", "org.gnome.system.proxy.socks", "port", &socks_port_val],
                &["set", "org.gnome.system.proxy", "ignore-hosts", &gvariant_list],
                &["set", "org.gnome.system.proxy", "mode", "'manual'"],
            ];
            for args in calls {
                let st = Command::new("gsettings")
                    .args(*args)
                    .status()
                    .map_err(|e| format!("gsettings failed: {}", e))?;
                if !st.success() {
                    restore_system_proxy(backup);
                    return Err("Failed to update GNOME system proxy via gsettings.".to_string());
                }
            }
            Ok(())
        }
        LinuxProxyBackup::Kde(k) => {
            let proxy_val = format!("http://127.0.0.1 {}", port_s);
            let socks_val = match socks_port {
                Some(sp) => format!("socks://127.0.0.1 {}", sp),
                None => k.socks_proxy.clone(),
            };
            let no_proxy = ignore_items.join(",");
            let pairs = [
                ("ProxyType", "1"),
                ("httpProxy", proxy_val.as_str()),
                ("httpsProxy", proxy_val.as_str()),
                ("socksProxy", socks_val.as_str()),
                ("NoProxyFor", no_proxy.as_str()),
            ];
            for (key, val) in pairs {
                let st = Command::new(&k.tool)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        key,
                        val,
                    ])
                    .status()
                    .map_err(|e| format!("{} failed: {}", k.tool, e))?;
                if !st.success() {
                    restore_system_proxy(backup);
                    return Err("Failed to update KDE system proxy via kwriteconfig.".to_string());
                }
            }
            let _ = Command::new("dbus-send")
                .args([
                    "--type=signal",
                    "/KIO/Scheduler",
                    "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                    "string:",
                ])
                .status();
            Ok(())
        }
    }
}

pub fn restore_system_proxy(backup: &LinuxProxyBackup) {
    match backup {
        LinuxProxyBackup::Gnome(g) => {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", &g.mode])
                .status();
            if !g.http_host.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.http", "host", &g.http_host])
                    .status();
            }
            if !g.http_port.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.http", "port", &g.http_port])
                    .status();
            }
            if !g.https_host.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.https", "host", &g.https_host])
                    .status();
            }
            if !g.https_port.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.https", "port", &g.https_port])
                    .status();
            }
            if !g.socks_host.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.socks", "host", &g.socks_host])
                    .status();
            }
            if !g.socks_port.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy.socks", "port", &g.socks_port])
                    .status();
            }
            if !g.ignore_hosts.is_empty() {
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy", "ignore-hosts", &g.ignore_hosts])
                    .status();
            }
        }
        LinuxProxyBackup::Kde(k) => {
            let ptype = if k.proxy_type.is_empty() { "0" } else { k.proxy_type.as_str() };
            for (key, val) in [
                ("ProxyType", ptype),
                ("httpProxy", k.http_proxy.as_str()),
                ("httpsProxy", k.https_proxy.as_str()),
                ("socksProxy", k.socks_proxy.as_str()),
                ("NoProxyFor", k.no_proxy.as_str()),
            ] {
                let _ = Command::new(&k.tool)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        key,
                        val,
                    ])
                    .status();
            }
        }
    }
}

pub fn recover_orphaned_system_proxy(our_ports: &[i32]) -> bool {
    if has_gnome_proxy_schema() {
        let mode = gsettings_get("org.gnome.system.proxy", "mode");
        let host = gsettings_get("org.gnome.system.proxy.http", "host");
        let port = gsettings_get("org.gnome.system.proxy.http", "port");
        if mode.contains("manual")
            && host.contains("127.0.0.1")
            && our_ports.iter().any(|p| port.trim() == p.to_string())
        {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "'none'"])
                .status();
            return true;
        }
    }
    false
}

pub fn detect_os_ca_trusted(ca_pem_path: &Path, _ca_der: &[u8]) -> bool {
    let Ok(pem) = fs::read_to_string(ca_pem_path) else {
        return false;
    };
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return false;
    }
    for sys_bundle in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ] {
        if let Ok(content) = fs::read_to_string(sys_bundle) {
            if content.contains(trimmed) {
                return true;
            }
        }
    }
    false
}

pub fn launch_proxy_terminal(
    runtime_dir: &Path,
    proxy_url: &str,
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> Result<String, String> {
    let script_path = runtime_dir.join("proxy-terminal.sh");
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    script.push_str(&format!("export HTTP_PROXY=\"{}\"\n", shell_escape_double_quoted(proxy_url)));
    script.push_str(&format!("export http_proxy=\"{}\"\n", shell_escape_double_quoted(proxy_url)));
    script.push_str(&format!("export HTTPS_PROXY=\"{}\"\n", shell_escape_double_quoted(proxy_url)));
    script.push_str(&format!("export https_proxy=\"{}\"\n", shell_escape_double_quoted(proxy_url)));
    script.push_str(&format!("export NO_PROXY=\"{}\"\n", shell_escape_double_quoted(no_proxy)));
    script.push_str(&format!("export no_proxy=\"{}\"\n", shell_escape_double_quoted(no_proxy)));
    script.push_str(&format!("export SSL_CERT_FILE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
    script.push_str(&format!("export REQUESTS_CA_BUNDLE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
    script.push_str(&format!("export CURL_CA_BUNDLE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
    script.push_str(&format!("export GIT_SSL_CAINFO=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
    script.push_str(&format!("export AWS_CA_BUNDLE=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
    script.push_str(&format!("export PIP_CERT=\"{}\"\n", shell_escape_double_quoted(&ca_bundle_s)));
    script.push_str(&format!("export DENO_CERT=\"{}\"\n", shell_escape_double_quoted(&ca_pem_s)));
    script.push_str(&format!("export NODE_EXTRA_CA_CERTS=\"{}\"\n", shell_escape_double_quoted(&ca_pem_s)));
    script.push_str("export NODE_USE_ENV_PROXY=\"1\"\n");
    let bin_dir = runtime_dir.join("bin");
    script.push_str(&format!(
        "case \":$PATH:\" in *\":{}:\"*) ;; *) export PATH=\"{}:$PATH\" ;; esac\n",
        shell_escape_double_quoted(&bin_dir.to_string_lossy()),
        shell_escape_double_quoted(&bin_dir.to_string_lossy())
    ));
    script.push_str("echo \"============================================================\"\n");
    script.push_str(&format!("echo \" Rust Suite Proxy Terminal  |  HTTP {}\"\n", proxy_url));
    if let Some(s) = socks5_url {
        script.push_str(&format!("echo \" TCP / SOCKS5 Capture       |  {}\"\n", s));
        script.push_str("echo \" Raw TCP helper: rustsuite-tcp <command>\"\n");
    }
    script.push_str("echo \" curl, python, node, go, and AI agents route automatically.\"\n");
    script.push_str("echo \"============================================================\"\n");
    script.push_str("exec \"${SHELL:-/bin/bash}\" -i\n");

    write_file_atomic(&script_path, script.as_bytes(), true)
        .map_err(|e| format!("Failed to write proxy-terminal.sh: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700));
    }

    let script_s = script_path.to_string_lossy().to_string();
    let candidates: &[(&str, Vec<&str>)] = &[
        ("gnome-terminal", vec!["--", &script_s]),
        ("konsole", vec!["-e", &script_s]),
        ("xfce4-terminal", vec!["-e", &script_s]),
        ("x-terminal-emulator", vec!["-e", &script_s]),
        ("xterm", vec!["-e", &script_s]),
    ];
    for (bin, args) in candidates {
        if Command::new(bin).args(args).spawn().is_ok() {
            return Ok((*bin).to_string());
        }
    }
    Err(format!(
        "No Linux terminal emulator found. Run '{}' directly in your terminal.",
        script_s
    ))
}
