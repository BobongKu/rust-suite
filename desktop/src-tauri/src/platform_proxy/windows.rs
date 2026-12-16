use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};

use rustsuite_core::proxy::tls_pass_through::TlsPassThrough;

use super::ca_sha1_uppercase_hex;
use super::dotfiles::{escape_powershell_single, render_powershell_proxy_env, write_file_atomic};

const WIN_INET_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinProxyBackup {
    pub proxy_enable: Option<String>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut c_void,
        dw_option: u32,
        lp_buffer: *mut c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[repr(C)]
struct CryptoapiBlob {
    cb_data: u32,
    pb_data: *const u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CertOpenStore(
        lpsz_store_provider: *const c_void,
        dw_encoding_type: u32,
        h_crypt_prov: usize,
        dw_flags: u32,
        pv_para: *const c_void,
    ) -> *mut c_void;
    fn CertFindCertificateInStore(
        h_cert_store: *mut c_void,
        dw_cert_encoding_type: u32,
        dw_find_flags: u32,
        dw_find_type: u32,
        pv_find_para: *const c_void,
        p_prev_cert_context: *const c_void,
    ) -> *const c_void;
    fn CertFreeCertificateContext(p_cert_context: *const c_void) -> i32;
    fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
}

fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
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

fn parse_reg_query_line(line: &str, name: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.len() <= name.len() {
        return None;
    }
    let (head, rest) = trimmed.split_at(name.len());
    if !head.eq_ignore_ascii_case(name) || !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let after_name = rest.trim_start();
    let split_idx = after_name
        .find(char::is_whitespace)
        .unwrap_or(after_name.len());
    let reg_type = &after_name[..split_idx];
    if !reg_type.starts_with("REG_") {
        return None;
    }
    let data = after_name[split_idx..].trim_start();
    Some((reg_type.to_string(), data.to_string()))
}

fn reg_query_value(name: &str) -> Option<String> {
    let out = hidden_command("reg")
        .args(["query", WIN_INET_KEY, "/v", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some((_, val)) = parse_reg_query_line(line, name) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn reg_set_value(name: &str, reg_type: &str, data: &str) -> Result<(), String> {
    let st = hidden_command("reg")
        .args([
            "add",
            WIN_INET_KEY,
            "/v",
            name,
            "/t",
            reg_type,
            "/d",
            data,
            "/f",
        ])
        .status()
        .map_err(|e| format!("reg add {} failed: {}", name, e))?;
    if !st.success() {
        return Err(format!("reg add {} exited with {}", name, st));
    }
    Ok(())
}

fn reg_delete_value(name: &str) {
    let _ = hidden_command("reg")
        .args(["delete", WIN_INET_KEY, "/v", name, "/f"])
        .status();
}

fn parse_reg_dword_enabled(raw: Option<&str>) -> bool {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map(|v| v != 0).unwrap_or(false)
    } else {
        s.parse::<u32>().map(|v| v != 0).unwrap_or(false)
    }
}

fn is_our_win_proxy_server(raw: &str, our_ports: &[i32]) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    our_ports.iter().any(|p| {
        let bare = format!("127.0.0.1:{}", p);
        let lh = format!("localhost:{}", p);
        let typed = format!("http=127.0.0.1:{};https=127.0.0.1:{}", p, p);
        trimmed == bare || trimmed == lh || trimmed.starts_with(&typed)
    })
}

fn is_our_win_proxy_override(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.contains("api.deepseek.com")
        || lower.contains("api.openai.com")
        || lower == "localhost;127.0.0.1;::1;<local>"
        || lower == "localhost;127.0.0.1;<local>"
}

pub fn capture_current_backup(our_ports: &[i32]) -> WinProxyBackup {
    let raw_enable = reg_query_value("ProxyEnable");
    let raw_server = reg_query_value("ProxyServer");
    let raw_override = reg_query_value("ProxyOverride");
    let is_ours = raw_server
        .as_deref()
        .map(|s| is_our_win_proxy_server(s, our_ports))
        .unwrap_or(false);
    let override_is_ours = raw_override
        .as_deref()
        .map(is_our_win_proxy_override)
        .unwrap_or(false);
    WinProxyBackup {
        proxy_enable: if is_ours {
            Some("0x0".to_string())
        } else {
            raw_enable
        },
        proxy_server: if is_ours { None } else { raw_server },
        proxy_override: if is_ours || override_is_ours {
            None
        } else {
            raw_override
        },
    }
}

pub fn apply_system_proxy(
    backup: &WinProxyBackup,
    proxy_port: i32,
    socks_port: Option<u16>,
    bypass_llm_apis: bool,
) -> Result<(), String> {
    let mut overrides: Vec<&str> = vec!["localhost", "127.0.0.1", "::1", "<local>"];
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
    if let Err(e) = reg_set_value("ProxyServer", "REG_SZ", &server)
        .and_then(|_| reg_set_value("ProxyOverride", "REG_SZ", &override_str))
        .and_then(|_| reg_set_value("ProxyEnable", "REG_DWORD", "1"))
    {
        restore_system_proxy(Some(backup));
        return Err(format!(
            "Failed to update Windows user proxy registry settings: {}",
            e
        ));
    }
    notify_wininet_proxy_changed();
    Ok(())
}

pub fn restore_system_proxy(backup: Option<&WinProxyBackup>) {
    if let Some(b) = backup {
        let enable_val = if parse_reg_dword_enabled(b.proxy_enable.as_deref()) {
            "1"
        } else {
            "0"
        };
        let _ = reg_set_value("ProxyEnable", "REG_DWORD", enable_val);
        if let Some(ref srv) = b.proxy_server {
            let _ = reg_set_value("ProxyServer", "REG_SZ", srv);
        } else {
            reg_delete_value("ProxyServer");
        }
        if let Some(ref ovr) = b.proxy_override {
            let _ = reg_set_value("ProxyOverride", "REG_SZ", ovr);
        } else {
            reg_delete_value("ProxyOverride");
        }
    } else {
        let _ = reg_set_value("ProxyEnable", "REG_DWORD", "0");
        reg_delete_value("ProxyServer");
        if reg_query_value("ProxyOverride")
            .as_deref()
            .map(is_our_win_proxy_override)
            .unwrap_or(false)
        {
            reg_delete_value("ProxyOverride");
        }
    }
    notify_wininet_proxy_changed();
}

pub fn recover_orphaned_system_proxy(our_ports: &[i32]) -> bool {
    let en = reg_query_value("ProxyEnable");
    let srv = reg_query_value("ProxyServer");
    if parse_reg_dword_enabled(en.as_deref())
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

/// Checks Windows CurrentUser Root store directly via Win32 CryptoAPI (zero subprocesses,
/// <1ms, no console window flash), falling back to hidden `certutil` if needed.
pub fn detect_os_ca_trusted(_ca_pem_path: &Path, ca_der: &[u8]) -> bool {
    const CERT_STORE_PROV_SYSTEM_W: usize = 10;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 1 << 16;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
    const CERT_FIND_SHA1_HASH: u32 = 0x0001_0000;

    let digest = Sha1::digest(ca_der);
    let store_name: Vec<u16> = "ROOT".encode_utf16().chain(std::iter::once(0)).collect();
    let blob = CryptoapiBlob {
        cb_data: digest.len() as u32,
        pb_data: digest.as_ptr(),
    };
    unsafe {
        let store = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W as *const c_void,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG,
            store_name.as_ptr() as *const c_void,
        );
        if !store.is_null() {
            let found = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                &blob as *const CryptoapiBlob as *const c_void,
                std::ptr::null(),
            );
            let exists = !found.is_null();
            if exists {
                CertFreeCertificateContext(found);
            }
            CertCloseStore(store, 0);
            return exists;
        }
    }

    let sha1 = ca_sha1_uppercase_hex(ca_der);
    hidden_command("certutil")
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
        // CREATE_NO_WINDOW hides the console while preserving Windows' native Root CA dialog.
        let out = hidden_command("certutil")
            .args(["-user", "-addstore", "Root"])
            .arg(ca_pem_path)
            .output()
            .map_err(|e| format!("Failed to invoke certutil: {}", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(if detail.is_empty() {
                "Windows user Root CA trust was cancelled or failed.".to_string()
            } else {
                format!("certutil -addstore failed: {}", detail)
            });
        }
        Ok(())
    } else {
        let sha1 = ca_sha1_uppercase_hex(ca_der);
        let out = hidden_command("certutil")
            .args(["-user", "-delstore", "Root", &sha1])
            .output()
            .map_err(|e| format!("Failed to invoke certutil: {}", e))?;
        if !out.status.success() && detect_os_ca_trusted(ca_pem_path, ca_der) {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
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
    // Prepend UTF-8 BOM so Windows PowerShell 5.1 decodes non-ASCII `%USERPROFILE%` CA paths as UTF-8.
    let mut ps1 = String::from("\u{FEFF}");
    ps1.push_str(&render_powershell_proxy_env(
        proxy_url,
        no_proxy,
        ca_pem_path,
        ca_bundle_path,
    ));
    ps1.push_str("$Host.UI.RawUI.WindowTitle = 'Rust Suite Proxy Terminal'\n");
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
    ps1.push_str("Write-Host ' curl.exe, python, node, go, and AI agents route automatically.'\n");
    ps1.push_str("Write-Host ' Close this window to return to direct networking.'\n");
    ps1.push_str("Write-Host '============================================================'\n");
    write_file_atomic(&script_path, ps1.as_bytes(), false)
        .map_err(|e| format!("Failed to write proxy-terminal.ps1: {}", e))?;

    let script_s = script_path.to_string_lossy();
    if !script_s.contains(';')
        && Command::new("wt.exe")
            .args([
                "new-tab",
                "--title",
                "Rust Suite Proxy Terminal",
                "powershell.exe",
                "-NoLogo",
                "-NoExit",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script_path)
            .spawn()
            .is_ok()
    {
        return Ok("Windows Terminal".to_string());
    }

    // Direct PowerShell launch with CREATE_NEW_CONSOLE avoids cmd.exe /C quote-stripping bugs
    // when %USERPROFILE% contains spaces or non-ASCII characters.
    Command::new("powershell.exe")
        .creation_flags(CREATE_NEW_CONSOLE)
        .args([
            "-NoLogo",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_query_parsing_and_win_proxy_detection() {
        assert_eq!(
            parse_reg_query_line("    ProxyEnable    REG_DWORD    0x1", "ProxyEnable"),
            Some(("REG_DWORD".to_string(), "0x1".to_string()))
        );
        assert_eq!(
            parse_reg_query_line(
                "    ProxyServer    REG_SZ    http=127.0.0.1:8080;https=127.0.0.1:8080",
                "ProxyServer"
            ),
            Some((
                "REG_SZ".to_string(),
                "http=127.0.0.1:8080;https=127.0.0.1:8080".to_string()
            ))
        );
        assert!(parse_reg_dword_enabled(Some("0x1")));
        assert!(parse_reg_dword_enabled(Some("0x00000001")));
        assert!(!parse_reg_dword_enabled(Some("0x0")));
        assert!(is_our_win_proxy_server("127.0.0.1:8080", &[8080]));
        assert!(is_our_win_proxy_server(
            "http=127.0.0.1:8080;https=127.0.0.1:8080;socks=127.0.0.1:8080",
            &[8080]
        ));
        assert!(!is_our_win_proxy_server("10.0.0.1:3128", &[8080]));
    }
}
