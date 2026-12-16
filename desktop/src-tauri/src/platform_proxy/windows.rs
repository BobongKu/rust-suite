use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

use super::ca_sha1_uppercase_hex;
use super::dotfiles::{escape_powershell_single, render_powershell_proxy_env, write_file_atomic};

const WIN_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinProxyBackup {
    pub proxy_enable: Option<String>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut std::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut std::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

/// Immediately broadcasts WinINet proxy setting updates so running Edge/Chrome/Electron/WinINet apps
/// adopt or release the proxy without restart.
fn notify_wininet_proxy_changed() {
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

fn reg_query_value(name: &str) -> Option<String> {
    let out = Command::new("reg")
        .args(["query", WIN_INET_KEY, "/v", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed
            .to_ascii_lowercase()
            .starts_with(&name.to_ascii_lowercase())
        {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                return Some(parts[2..].join(" "));
            }
        }
    }
    None
}

fn is_our_win_proxy_server(raw: &str, our_ports: &[i32]) -> bool {
    let trimmed = raw.trim();
    our_ports.iter().any(|p| {
        let bare = format!("127.0.0.1:{}", p);
        let typed = format!("http=127.0.0.1:{};https=127.0.0.1:{}", p, p);
        trimmed == bare || trimmed.starts_with(&typed)
    })
}

pub fn capture_current_backup(our_ports: &[i32]) -> WinProxyBackup {
    let raw_enable = reg_query_value("ProxyEnable");
    let raw_server = reg_query_value("ProxyServer");
    let raw_override = reg_query_value("ProxyOverride");
    let is_ours = raw_server
        .as_deref()
        .map(|s| is_our_win_proxy_server(s, our_ports))
        .unwrap_or(false);
    WinProxyBackup {
        proxy_enable: if is_ours {
            Some("0x0".to_string())
        } else {
            raw_enable
        },
        proxy_server: if is_ours { None } else { raw_server },
        proxy_override: if is_ours { None } else { raw_override },
    }
}

pub fn apply_system_proxy(
    backup: &WinProxyBackup,
    proxy_port: i32,
    socks_port: Option<u16>,
    bypass_llm_apis: bool,
) -> Result<(), String> {
    let mut overrides: Vec<&str> = vec!["localhost", "127.0.0.1", "<local>"];
    if bypass_llm_apis {
        overrides.extend_from_slice(TlsPassThrough::DEFAULT_LLM_API_BYPASS_HOSTS);
    }
    let server = match socks_port {
        Some(sp) => format!(
            "http=127.0.0.1:{};https=127.0.0.1:{};socks=127.0.0.1:{}",
            proxy_port, proxy_port, sp
        ),
        None => format!("127.0.0.1:{}", proxy_port),
    };
    let override_str = overrides.join(";");
    let st1 = Command::new("reg")
        .args([
            "add",
            WIN_INET_KEY,
            "/v",
            "ProxyServer",
            "/t",
            "REG_SZ",
            "/d",
            &server,
            "/f",
        ])
        .status()
        .map_err(|e| format!("reg add ProxyServer failed: {}", e))?;
    let st2 = Command::new("reg")
        .args([
            "add",
            WIN_INET_KEY,
            "/v",
            "ProxyOverride",
            "/t",
            "REG_SZ",
            "/d",
            &override_str,
            "/f",
        ])
        .status()
        .map_err(|e| format!("reg add ProxyOverride failed: {}", e))?;
    let st3 = Command::new("reg")
        .args([
            "add",
            WIN_INET_KEY,
            "/v",
            "ProxyEnable",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ])
        .status()
        .map_err(|e| format!("reg add ProxyEnable failed: {}", e))?;
    if !st1.success() || !st2.success() || !st3.success() {
        restore_system_proxy(Some(backup));
        return Err("Failed to update Windows user proxy registry settings.".to_string());
    }
    notify_wininet_proxy_changed();
    Ok(())
}

pub fn restore_system_proxy(backup: Option<&WinProxyBackup>) {
    if let Some(b) = backup {
        let enable_val = if b.proxy_enable.as_deref() == Some("0x1") {
            "1"
        } else {
            "0"
        };
        let _ = Command::new("reg")
            .args([
                "add",
                WIN_INET_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                enable_val,
                "/f",
            ])
            .status();
        if let Some(ref srv) = b.proxy_server {
            let _ = Command::new("reg")
                .args([
                    "add",
                    WIN_INET_KEY,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    srv,
                    "/f",
                ])
                .status();
        }
        if let Some(ref ovr) = b.proxy_override {
            let _ = Command::new("reg")
                .args([
                    "add",
                    WIN_INET_KEY,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    ovr,
                    "/f",
                ])
                .status();
        }
    } else {
        let _ = Command::new("reg")
            .args([
                "add",
                WIN_INET_KEY,
                "/v",
                "ProxyEnable",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ])
            .status();
    }
    notify_wininet_proxy_changed();
}

pub fn recover_orphaned_system_proxy(our_ports: &[i32]) -> bool {
    let en = reg_query_value("ProxyEnable");
    let srv = reg_query_value("ProxyServer");
    if en.as_deref() == Some("0x1")
        && srv
            .as_deref()
            .map(|s| is_our_win_proxy_server(s, our_ports))
            .unwrap_or(false)
    {
        restore_system_proxy(None);
        return true;
    }
    false
}

pub fn detect_os_ca_trusted(_ca_pem_path: &Path, ca_der: &[u8]) -> bool {
    let sha1 = ca_sha1_uppercase_hex(ca_der);
    Command::new("certutil")
        .args(["-user", "-verifystore", "Root", &sha1])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn set_os_ca_trust(ca_pem_path: &Path, ca_der: &[u8], trusted: bool) -> Result<(), String> {
    if trusted {
        if !ca_pem_path.exists() {
            return Err(format!("Public CA PEM not found at {}", ca_pem_path.display()));
        }
        let out = Command::new("certutil")
            .args(["-user", "-addstore", "Root"])
            .arg(ca_pem_path)
            .output()
            .map_err(|e| format!("Failed to invoke certutil: {}", e))?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if detail.is_empty() {
                "Windows user Root CA trust was cancelled or failed.".to_string()
            } else {
                format!("certutil -addstore failed: {}", detail)
            });
        }
        Ok(())
    } else {
        let sha1 = ca_sha1_uppercase_hex(ca_der);
        let out = Command::new("certutil")
            .args(["-user", "-delstore", "Root", &sha1])
            .output()
            .map_err(|e| format!("Failed to invoke certutil: {}", e))?;
        if !out.status.success() && detect_os_ca_trusted(ca_pem_path, ca_der) {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if detail.is_empty() {
                "Failed to remove Rust Suite CA from Windows user Root store.".to_string()
            } else {
                format!("certutil -delstore failed: {}", detail)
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
    let script_path = runtime_dir.join("proxy-terminal.ps1");
    let mut ps1 = render_powershell_proxy_env(proxy_url, no_proxy, ca_pem_path, ca_bundle_path);
    ps1.push_str("Write-Host '============================================================'\n");
    ps1.push_str(&format!(
        "Write-Host ' Rust Suite Proxy Terminal  |  HTTP {}'\n",
        escape_powershell_single(proxy_url)
    ));
    if let Some(s) = socks5_url {
        ps1.push_str(&format!(
            "Write-Host ' TCP / SOCKS5 Capture       |  {}'\n",
            escape_powershell_single(s)
        ));
    }
    ps1.push_str("Write-Host ' curl, python, node, go, and AI agents route automatically.'\n");
    ps1.push_str("Write-Host ' Close this window to return to direct networking.'\n");
    ps1.push_str("Write-Host '============================================================'\n");
    write_file_atomic(&script_path, ps1.as_bytes(), false)
        .map_err(|e| format!("Failed to write proxy-terminal.ps1: {}", e))?;

    if Command::new("wt.exe")
        .args(["powershell.exe", "-NoExit", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script_path)
        .spawn()
        .is_ok()
    {
        return Ok("Windows Terminal".to_string());
    }
    Command::new("cmd.exe")
        .args([
            "/C",
            "start",
            "Rust Suite Proxy Terminal",
            "powershell.exe",
            "-NoExit",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .spawn()
        .map_err(|e| format!("Failed to launch PowerShell Proxy Terminal: {}", e))?;
    Ok("PowerShell".to_string())
}
