use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

use super::ca_sha1_uppercase_hex;
use super::dotfiles::{shell_escape_posix_single, write_file_atomic};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacProxyBackup {
    pub service: String,
    pub web_enabled: bool,
    pub web_server: String,
    pub web_port: String,
    pub secure_enabled: bool,
    pub secure_server: String,
    pub secure_port: String,
    #[serde(default)]
    pub socks_enabled: bool,
    #[serde(default)]
    pub socks_server: String,
    #[serde(default)]
    pub socks_port: String,
    pub bypass_domains: Vec<String>,
}

fn parse_networksetup_kv(output: &str, key: &str) -> String {
    for line in output.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(key) {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

pub fn list_active_services() -> Result<Vec<String>, String> {
    let out = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .map_err(|e| format!("Failed to invoke networksetup: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut services = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let s = raw.trim();
        if s.is_empty() || s.starts_with('*') {
            continue;
        }
        if let Ok(info) = Command::new("networksetup").args(["-getinfo", s]).output() {
            let info_s = String::from_utf8_lossy(&info.stdout);
            let ip = parse_networksetup_kv(&info_s, "IP address");
            if !ip.is_empty() && !ip.eq_ignore_ascii_case("none") {
                services.push(s.to_string());
            }
        }
    }
    if services.is_empty() {
        for raw in text.lines().skip(1) {
            let s = raw.trim();
            if !s.is_empty() && !s.starts_with('*') {
                services.push(s.to_string());
            }
        }
    }
    Ok(services)
}

fn is_loopback_proxy_to_ports(enabled: bool, server: &str, port: &str, our_ports: &[i32]) -> bool {
    if !enabled {
        return false;
    }
    let s = server.trim();
    if s != "127.0.0.1" && !s.eq_ignore_ascii_case("localhost") {
        return false;
    }
    port.trim()
        .parse::<i32>()
        .map(|p| our_ports.contains(&p))
        .unwrap_or(false)
}

pub fn capture_current_backups(
    our_ports: &[i32],
    our_socks_ports: &[i32],
) -> Result<Vec<MacProxyBackup>, String> {
    let services = list_active_services()?;
    if services.is_empty() {
        return Err("No active macOS network services found.".to_string());
    }
    let mut backups = Vec::new();
    for svc in &services {
        let web_s = Command::new("networksetup")
            .args(["-getwebproxy", svc])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let sec_s = Command::new("networksetup")
            .args(["-getsecurewebproxy", svc])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let socks_s = Command::new("networksetup")
            .args(["-getsocksfirewallproxy", svc])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let byp_list: Vec<String> = Command::new("networksetup")
            .args(["-getproxybypassdomains", svc])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with("There aren't any"))
                    .collect()
            })
            .unwrap_or_default();

        let raw_web_en = parse_networksetup_kv(&web_s, "Enabled").eq_ignore_ascii_case("yes");
        let raw_web_srv = parse_networksetup_kv(&web_s, "Server");
        let raw_web_port = parse_networksetup_kv(&web_s, "Port");
        let raw_sec_en = parse_networksetup_kv(&sec_s, "Enabled").eq_ignore_ascii_case("yes");
        let raw_sec_srv = parse_networksetup_kv(&sec_s, "Server");
        let raw_sec_port = parse_networksetup_kv(&sec_s, "Port");
        let raw_socks_en = parse_networksetup_kv(&socks_s, "Enabled").eq_ignore_ascii_case("yes");
        let raw_socks_srv = parse_networksetup_kv(&socks_s, "Server");
        let raw_socks_port = parse_networksetup_kv(&socks_s, "Port");

        // Never back up our own loopback proxy as the user's pre-existing proxy
        let web_is_ours = is_loopback_proxy_to_ports(raw_web_en, &raw_web_srv, &raw_web_port, our_ports);
        let sec_is_ours = is_loopback_proxy_to_ports(raw_sec_en, &raw_sec_srv, &raw_sec_port, our_ports);
        let socks_is_ours = is_loopback_proxy_to_ports(
            raw_socks_en,
            &raw_socks_srv,
            &raw_socks_port,
            our_socks_ports,
        );
        let bypass_is_ours = byp_list
            .iter()
            .any(|d| d == "api.deepseek.com" || d == "api.openai.com");

        backups.push(MacProxyBackup {
            service: svc.clone(),
            web_enabled: if web_is_ours { false } else { raw_web_en },
            web_server: if web_is_ours { String::new() } else { raw_web_srv },
            web_port: if web_is_ours { String::new() } else { raw_web_port },
            secure_enabled: if sec_is_ours { false } else { raw_sec_en },
            secure_server: if sec_is_ours { String::new() } else { raw_sec_srv },
            secure_port: if sec_is_ours { String::new() } else { raw_sec_port },
            socks_enabled: if socks_is_ours { false } else { raw_socks_en },
            socks_server: if socks_is_ours { String::new() } else { raw_socks_srv },
            socks_port: if socks_is_ours { String::new() } else { raw_socks_port },
            bypass_domains: if web_is_ours && bypass_is_ours {
                Vec::new()
            } else {
                byp_list
            },
        });
    }
    Ok(backups)
}

pub fn apply_system_proxy(
    backups: &[MacProxyBackup],
    proxy_port: i32,
    socks_port: Option<u16>,
    bypass_llm_apis: bool,
) -> Result<(), String> {
    let mut bypass_domains: Vec<String> = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "*.local".to_string(),
    ];
    if bypass_llm_apis {
        for h in TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS {
            bypass_domains.push((*h).to_string());
        }
    }
    let port_s = proxy_port.to_string();
    for b in backups {
        let st1 = Command::new("networksetup")
            .args(["-setwebproxy", &b.service, "127.0.0.1", &port_s])
            .status()
            .map_err(|e| format!("networksetup -setwebproxy failed: {}", e))?;
        if !st1.success() {
            restore_system_proxy(backups);
            return Err(format!("Failed to enable HTTP system proxy on '{}'.", b.service));
        }
        let st2 = Command::new("networksetup")
            .args(["-setsecurewebproxy", &b.service, "127.0.0.1", &port_s])
            .status()
            .map_err(|e| format!("networksetup -setsecurewebproxy failed: {}", e))?;
        if !st2.success() {
            restore_system_proxy(backups);
            return Err(format!("Failed to enable HTTPS system proxy on '{}'.", b.service));
        }
        if let Some(sp) = socks_port {
            let sp_s = sp.to_string();
            let st3 = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", &b.service, "127.0.0.1", &sp_s])
                .status()
                .map_err(|e| format!("networksetup -setsocksfirewallproxy failed: {}", e))?;
            if !st3.success() {
                restore_system_proxy(backups);
                return Err(format!(
                    "Failed to enable SOCKS5 system proxy on '{}'.",
                    b.service
                ));
            }
        } else if b.socks_enabled && !b.socks_server.is_empty() && !b.socks_port.is_empty() {
            let _ = Command::new("networksetup")
                .args([
                    "-setsocksfirewallproxy",
                    &b.service,
                    &b.socks_server,
                    &b.socks_port,
                ])
                .status();
        } else {
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", &b.service, "off"])
                .status();
        }
        let mut byp_args: Vec<&str> = vec!["-setproxybypassdomains", &b.service];
        for d in &bypass_domains {
            byp_args.push(d.as_str());
        }
        let _ = Command::new("networksetup").args(&byp_args).status();
    }
    Ok(())
}

pub fn restore_system_proxy(backups: &[MacProxyBackup]) {
    for b in backups {
        if b.web_enabled && !b.web_server.is_empty() && !b.web_port.is_empty() {
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", &b.service, &b.web_server, &b.web_port])
                .status();
        } else {
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", &b.service, "off"])
                .status();
        }
        if b.secure_enabled && !b.secure_server.is_empty() && !b.secure_port.is_empty() {
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", &b.service, &b.secure_server, &b.secure_port])
                .status();
        } else {
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", &b.service, "off"])
                .status();
        }
        if b.socks_enabled && !b.socks_server.is_empty() && !b.socks_port.is_empty() {
            let _ = Command::new("networksetup")
                .args([
                    "-setsocksfirewallproxy",
                    &b.service,
                    &b.socks_server,
                    &b.socks_port,
                ])
                .status();
        } else {
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", &b.service, "off"])
                .status();
        }
        if b.bypass_domains.is_empty() {
            let _ = Command::new("networksetup")
                .args(["-setproxybypassdomains", &b.service, "Empty"])
                .status();
        } else {
            let mut args: Vec<&str> = vec!["-setproxybypassdomains", &b.service];
            for d in &b.bypass_domains {
                args.push(d.as_str());
            }
            let _ = Command::new("networksetup").args(&args).status();
        }
    }
}

pub fn recover_orphaned_system_proxy(our_ports: &[i32], our_socks_ports: &[i32]) -> bool {
    let mut recovered = false;
    if let Ok(services) = list_active_services() {
        for svc in services {
            let web_s = Command::new("networksetup")
                .args(["-getwebproxy", &svc])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let sec_s = Command::new("networksetup")
                .args(["-getsecurewebproxy", &svc])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let socks_s = Command::new("networksetup")
                .args(["-getsocksfirewallproxy", &svc])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let web_ours = is_loopback_proxy_to_ports(
                parse_networksetup_kv(&web_s, "Enabled").eq_ignore_ascii_case("yes"),
                &parse_networksetup_kv(&web_s, "Server"),
                &parse_networksetup_kv(&web_s, "Port"),
                our_ports,
            );
            let sec_ours = is_loopback_proxy_to_ports(
                parse_networksetup_kv(&sec_s, "Enabled").eq_ignore_ascii_case("yes"),
                &parse_networksetup_kv(&sec_s, "Server"),
                &parse_networksetup_kv(&sec_s, "Port"),
                our_ports,
            );
            let socks_ours = is_loopback_proxy_to_ports(
                parse_networksetup_kv(&socks_s, "Enabled").eq_ignore_ascii_case("yes"),
                &parse_networksetup_kv(&socks_s, "Server"),
                &parse_networksetup_kv(&socks_s, "Port"),
                our_socks_ports,
            );
            if web_ours {
                let _ = Command::new("networksetup")
                    .args(["-setwebproxystate", &svc, "off"])
                    .status();
                recovered = true;
            }
            if sec_ours {
                let _ = Command::new("networksetup")
                    .args(["-setsecurewebproxystate", &svc, "off"])
                    .status();
                recovered = true;
            }
            if socks_ours {
                let _ = Command::new("networksetup")
                    .args(["-setsocksfirewallproxystate", &svc, "off"])
                    .status();
                recovered = true;
            }
            if web_ours || sec_ours || socks_ours {
                let byp_s = Command::new("networksetup")
                    .args(["-getproxybypassdomains", &svc])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                if byp_s.contains("api.deepseek.com") || byp_s.contains("api.openai.com") {
                    let _ = Command::new("networksetup")
                        .args(["-setproxybypassdomains", &svc, "Empty"])
                        .status();
                }
            }
        }
    }
    recovered
}

fn login_keychain_path(home: &Path) -> PathBuf {
    let db = home.join("Library/Keychains/login.keychain-db");
    if db.exists() {
        db
    } else {
        home.join("Library/Keychains/login.keychain")
    }
}

pub fn detect_os_ca_trusted(ca_pem_path: &Path, _ca_der: &[u8]) -> bool {
    if !ca_pem_path.exists() {
        return false;
    }
    Command::new("security")
        .args(["verify-cert", "-c"])
        .arg(ca_pem_path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn set_os_ca_trust(
    home: &Path,
    ca_pem_path: &Path,
    ca_der: &[u8],
    trusted: bool,
) -> Result<(), String> {
    let kc = login_keychain_path(home);
    if trusted {
        if !ca_pem_path.exists() {
            return Err(format!("Public CA PEM not found at {}", ca_pem_path.display()));
        }
        let out = Command::new("security")
            .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
            .arg(&kc)
            .arg(ca_pem_path)
            .output()
            .map_err(|e| format!("Failed to invoke macOS security tool: {}", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(if detail.is_empty() {
                "macOS Keychain trust was cancelled or denied.".to_string()
            } else {
                format!("macOS Keychain trust failed: {}", detail)
            });
        }
        Ok(())
    } else {
        let _ = Command::new("security")
            .arg("remove-trusted-cert")
            .arg(ca_pem_path)
            .output();
        let sha1 = ca_sha1_uppercase_hex(ca_der);
        let out = Command::new("security")
            .args(["delete-certificate", "-Z", &sha1])
            .arg(&kc)
            .output()
            .map_err(|e| format!("Failed to invoke macOS security tool: {}", e))?;
        if !out.status.success() && detect_os_ca_trusted(ca_pem_path, ca_der) {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "Failed to remove Rust Suite CA from macOS login keychain.".to_string()
            } else {
                format!("Failed to remove Rust Suite CA: {}", stderr)
            });
        }
        Ok(())
    }
}

pub fn launch_proxy_terminal(
    runtime_dir: &Path,
    proxy_url: &str,
    socks5_url: Option<&str>,
    no_proxy: &str,
    ca_pem_path: &Path,
    ca_bundle_path: &Path,
) -> Result<String, String> {
    let script_path = runtime_dir.join("proxy-terminal.command");
    let ca_pem_s = ca_pem_path.to_string_lossy();
    let ca_bundle_s = ca_bundle_path.to_string_lossy();
    let proxy_q = shell_escape_posix_single(proxy_url);
    let no_proxy_q = shell_escape_posix_single(no_proxy);
    let ca_bundle_q = shell_escape_posix_single(&ca_bundle_s);
    let ca_pem_q = shell_escape_posix_single(&ca_pem_s);
    let bin_dir = runtime_dir.join("bin");
    let bin_dir_q = shell_escape_posix_single(&bin_dir.to_string_lossy());
    let mut script = String::new();
    script.push_str("#!/bin/sh\n");
    script.push_str(&format!("export HTTP_PROXY={}\n", proxy_q));
    script.push_str(&format!("export http_proxy={}\n", proxy_q));
    script.push_str(&format!("export HTTPS_PROXY={}\n", proxy_q));
    script.push_str(&format!("export https_proxy={}\n", proxy_q));
    // Do NOT export global ALL_PROXY=socks5h:// (breaks Python httpx/uv without socksio)
    script.push_str(&format!("export NO_PROXY={}\n", no_proxy_q));
    script.push_str(&format!("export no_proxy={}\n", no_proxy_q));
    script.push_str(&format!("export SSL_CERT_FILE={}\n", ca_bundle_q));
    script.push_str(&format!("export REQUESTS_CA_BUNDLE={}\n", ca_bundle_q));
    script.push_str(&format!("export CURL_CA_BUNDLE={}\n", ca_bundle_q));
    script.push_str(&format!("export GIT_SSL_CAINFO={}\n", ca_bundle_q));
    script.push_str(&format!("export AWS_CA_BUNDLE={}\n", ca_bundle_q));
    script.push_str(&format!("export PIP_CERT={}\n", ca_bundle_q));
    script.push_str(&format!("export DENO_CERT={}\n", ca_pem_q));
    script.push_str(&format!("export NODE_EXTRA_CA_CERTS={}\n", ca_pem_q));
    script.push_str("export NODE_USE_ENV_PROXY='1'\n");
    script.push_str(&format!("_RS_BIN={}\n", bin_dir_q));
    script.push_str("case \":$PATH:\" in *\":$_RS_BIN:\"*) ;; *) export PATH=\"$_RS_BIN:$PATH\" ;; esac\n");
    script.push_str("unset _RS_BIN\n");
    script.push_str("clear\n");
    script.push_str("printf '%s\\n' '============================================================'\n");
    let header_line = format!(" Rust Suite Proxy Terminal  |  Unified {}", proxy_url);
    script.push_str(&format!(
        "printf '%s\\n' {}\n",
        shell_escape_posix_single(&header_line)
    ));
    if let Some(s) = socks5_url {
        let socks_line = format!(" Raw TCP / SOCKS5 (same port) |  {}", s);
        script.push_str(&format!(
            "printf '%s\\n' {}\n",
            shell_escape_posix_single(&socks_line)
        ));
        script.push_str("printf '%s\\n' ' Raw TCP helper: rustsuite-tcp <command>'\n");
    }
    script.push_str("printf '%s\\n' ' Claude, OpenCode, DSH, Codex, curl, python, node, git'\n");
    script.push_str("printf '%s\\n' ' inherit proxy & CA cleanly. Close window when done.'\n");
    script.push_str("printf '%s\\n' '============================================================'\n");
    script.push_str("exec \"${SHELL:-/bin/zsh}\" -i\n");

    write_file_atomic(&script_path, script.as_bytes(), true)
        .map_err(|e| format!("Failed to write proxy terminal launcher: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700));
    }

    let app_name = if Path::new("/Applications/iTerm.app").exists() {
        "iTerm"
    } else {
        "Terminal"
    };
    let st = Command::new("open")
        .args(["-a", app_name])
        .arg(&script_path)
        .status()
        .map_err(|e| format!("Failed to open {}: {}", app_name, e))?;
    if !st.success() {
        return Err(format!("macOS could not launch {} for Proxy Terminal.", app_name));
    }
    Ok(app_name.to_string())
}
