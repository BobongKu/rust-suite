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

use std::ffi::c_void;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrustSettingOutcome {
    TrustRoot,
    TrustAsRoot,
    Deny,
    Unspecified,
    NotFound,
}

const ERR_SEC_SUCCESS: i32 = 0;
const ERR_SEC_NO_TRUST_SETTINGS: i32 = -25263;
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const K_SEC_TRUST_SETTINGS_DOMAIN_USER: u32 = 0;
const K_SEC_TRUST_SETTINGS_DOMAIN_ADMIN: u32 = 1;
const K_SEC_TRUST_SETTINGS_RESULT_TRUST_ROOT: i32 = 1;
const K_SEC_TRUST_SETTINGS_RESULT_TRUST_AS_ROOT: i32 = 2;
const K_SEC_TRUST_SETTINGS_RESULT_DENY: i32 = 3;
const K_SEC_TRUST_SETTINGS_RESULT_UNSPECIFIED: i32 = 4;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT32_TYPE: isize = 3;
const APPLE_SSL_POLICY_OID: &str = "1.2.840.113635.100.1.3";

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFTypeArrayCallBacks: c_void;
    fn CFRelease(cf: *const c_void);
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, idx: isize) -> *const c_void;
    fn CFArrayCreate(
        allocator: *const c_void,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> *const c_void;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    fn CFDataGetLength(data: *const c_void) -> isize;
    fn CFStringGetTypeID() -> usize;
    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    fn CFStringGetCString(
        string: *const c_void,
        buffer: *mut i8,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFNumberGetTypeID() -> usize;
    fn CFNumberGetValue(number: *const c_void, the_type: isize, value_ptr: *mut c_void) -> u8;
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecCertificateCreateWithData(
        allocator: *const c_void,
        data: *const c_void,
    ) -> *const c_void;
    fn SecCertificateCopyData(certificate: *const c_void) -> *const c_void;
    fn SecTrustSettingsCopyCertificates(domain: u32, certs_out: *mut *const c_void) -> i32;
    fn SecTrustSettingsCopyTrustSettings(
        cert_ref: *const c_void,
        domain: u32,
        trust_settings_out: *mut *const c_void,
    ) -> i32;
    fn SecTrustSettingsSetTrustSettings(
        cert_ref: *const c_void,
        domain: u32,
        trust_settings_dict_or_array: *const c_void,
    ) -> i32;
    fn SecPolicyCreateSSL(server: u8, hostname: *const c_void) -> *const c_void;
    fn SecPolicyCopyProperties(policy_ref: *const c_void) -> *const c_void;
    fn SecTrustCreateWithCertificates(
        certificates: *const c_void,
        policies: *const c_void,
        trust_out: *mut *const c_void,
    ) -> i32;
    fn SecTrustSetNetworkFetchAllowed(trust: *const c_void, allow_fetch: u8) -> i32;
    fn SecTrustEvaluateWithError(trust: *const c_void, error_out: *mut *const c_void) -> u8;
    fn SecTrustGetCertificateCount(trust: *const c_void) -> isize;
    fn SecTrustGetCertificateAtIndex(trust: *const c_void, ix: isize) -> *const c_void;
}

struct CfRef(*const c_void);

impl CfRef {
    fn new(ptr: *const c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }

    fn as_ptr(&self) -> *const c_void {
        self.0
    }
}

impl Drop for CfRef {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

fn cf_string(s: &str) -> Option<CfRef> {
    unsafe {
        CfRef::new(CFStringCreateWithBytes(
            std::ptr::null(),
            s.as_ptr(),
            s.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
            0,
        ))
    }
}

fn cf_data(bytes: &[u8]) -> Option<CfRef> {
    unsafe {
        CfRef::new(CFDataCreate(
            std::ptr::null(),
            bytes.as_ptr(),
            bytes.len() as isize,
        ))
    }
}

fn cf_string_to_rust(cf: *const c_void) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    unsafe {
        if CFGetTypeID(cf) != CFStringGetTypeID() {
            return None;
        }
        let mut buf = [0i8; 256];
        if CFStringGetCString(cf, buf.as_mut_ptr(), buf.len() as isize, K_CF_STRING_ENCODING_UTF8)
            == 0
        {
            return None;
        }
        let cstr = std::ffi::CStr::from_ptr(buf.as_ptr());
        Some(cstr.to_string_lossy().into_owned())
    }
}

fn sec_cert_der(cert_ref: *const c_void) -> Option<Vec<u8>> {
    if cert_ref.is_null() {
        return None;
    }
    let data = CfRef::new(unsafe { SecCertificateCopyData(cert_ref) })?;
    unsafe {
        let len = CFDataGetLength(data.as_ptr());
        if len <= 0 {
            return None;
        }
        let ptr = CFDataGetBytePtr(data.as_ptr());
        if ptr.is_null() {
            return None;
        }
        Some(std::slice::from_raw_parts(ptr, len as usize).to_vec())
    }
}

fn sec_cert_from_der(der: &[u8]) -> Option<CfRef> {
    let data = cf_data(der)?;
    unsafe { CfRef::new(SecCertificateCreateWithData(std::ptr::null(), data.as_ptr())) }
}

fn policy_oid_is_ssl(policy_ref: *const c_void) -> bool {
    if policy_ref.is_null() {
        return false;
    }
    let Some(props) = CfRef::new(unsafe { SecPolicyCopyProperties(policy_ref) }) else {
        return false;
    };
    let Some(oid_key) = cf_string("SecPolicyOid") else {
        return false;
    };
    unsafe {
        if CFGetTypeID(props.as_ptr()) != CFDictionaryGetTypeID() {
            return false;
        }
        let val = CFDictionaryGetValue(props.as_ptr(), oid_key.as_ptr());
        cf_string_to_rust(val).as_deref() == Some(APPLE_SSL_POLICY_OID)
    }
}

fn evaluate_trust_settings_cf(arr: *const c_void) -> TrustSettingOutcome {
    if arr.is_null() {
        return TrustSettingOutcome::Unspecified;
    }
    unsafe {
        if CFGetTypeID(arr) != CFArrayGetTypeID() {
            return TrustSettingOutcome::Unspecified;
        }
        let count = CFArrayGetCount(arr);
        // Apple rule: a successful empty trust settings array means unconditional trustRoot for self-signed root.
        if count == 0 {
            return TrustSettingOutcome::TrustRoot;
        }
        let Some(k_app) = cf_string("kSecTrustSettingsApplication") else {
            return TrustSettingOutcome::Unspecified;
        };
        let Some(k_policy_str) = cf_string("kSecTrustSettingsPolicyString") else {
            return TrustSettingOutcome::Unspecified;
        };
        let Some(k_policy) = cf_string("kSecTrustSettingsPolicy") else {
            return TrustSettingOutcome::Unspecified;
        };
        let Some(k_result) = cf_string("kSecTrustSettingsResult") else {
            return TrustSettingOutcome::Unspecified;
        };

        for idx in 0..count {
            let dict = CFArrayGetValueAtIndex(arr, idx);
            if dict.is_null() || CFGetTypeID(dict) != CFDictionaryGetTypeID() {
                continue;
            }
            // Skip application-specific and hostname-constrained rules (matching Chromium TrustStoreMac).
            if !CFDictionaryGetValue(dict, k_app.as_ptr()).is_null()
                || !CFDictionaryGetValue(dict, k_policy_str.as_ptr()).is_null()
            {
                continue;
            }
            let policy = CFDictionaryGetValue(dict, k_policy.as_ptr());
            if !policy.is_null() && !policy_oid_is_ssl(policy) {
                continue;
            }
            let result_num = CFDictionaryGetValue(dict, k_result.as_ptr());
            if result_num.is_null() {
                // Apple rule: matching dictionary without kSecTrustSettingsResult defaults to TrustRoot.
                return TrustSettingOutcome::TrustRoot;
            }
            if CFGetTypeID(result_num) != CFNumberGetTypeID() {
                continue;
            }
            let mut val: i32 = 0;
            if CFNumberGetValue(
                result_num,
                K_CF_NUMBER_SINT32_TYPE,
                (&mut val as *mut i32).cast::<c_void>(),
            ) == 0
            {
                continue;
            }
            match val {
                K_SEC_TRUST_SETTINGS_RESULT_TRUST_ROOT => return TrustSettingOutcome::TrustRoot,
                K_SEC_TRUST_SETTINGS_RESULT_TRUST_AS_ROOT => {
                    return TrustSettingOutcome::TrustAsRoot
                }
                K_SEC_TRUST_SETTINGS_RESULT_DENY => return TrustSettingOutcome::Deny,
                K_SEC_TRUST_SETTINGS_RESULT_UNSPECIFIED => continue,
                _ => continue,
            }
        }
        TrustSettingOutcome::Unspecified
    }
}

fn resolve_domain_precedence(
    user_direct: TrustSettingOutcome,
    user_in_store: bool,
    admin_outcome: TrustSettingOutcome,
    admin_in_store: bool,
) -> bool {
    if user_direct == TrustSettingOutcome::Deny {
        return false;
    }
    if user_in_store
        && matches!(
            user_direct,
            TrustSettingOutcome::TrustRoot | TrustSettingOutcome::TrustAsRoot
        )
    {
        return true;
    }
    if admin_in_store
        && matches!(
            admin_outcome,
            TrustSettingOutcome::TrustRoot | TrustSettingOutcome::TrustAsRoot
        )
    {
        return true;
    }
    false
}

fn cert_in_trust_domain_enumeration(domain: u32, ca_der: &[u8]) -> bool {
    let mut arr_ptr: *const c_void = std::ptr::null();
    let status = unsafe { SecTrustSettingsCopyCertificates(domain, &mut arr_ptr) };
    let _guard = CfRef::new(arr_ptr);
    if status != ERR_SEC_SUCCESS || arr_ptr.is_null() {
        return false;
    }
    unsafe {
        if CFGetTypeID(arr_ptr) != CFArrayGetTypeID() {
            return false;
        }
        let count = CFArrayGetCount(arr_ptr);
        for idx in 0..count {
            let cert_ref = CFArrayGetValueAtIndex(arr_ptr, idx);
            if let Some(der) = sec_cert_der(cert_ref) {
                if der == ca_der {
                    return true;
                }
            }
        }
    }
    false
}

fn direct_trust_settings_outcome(ca_der: &[u8], domain: u32) -> (i32, TrustSettingOutcome) {
    let Some(cert) = sec_cert_from_der(ca_der) else {
        return (-50, TrustSettingOutcome::NotFound);
    };
    let mut arr_ptr: *const c_void = std::ptr::null();
    let status = unsafe { SecTrustSettingsCopyTrustSettings(cert.as_ptr(), domain, &mut arr_ptr) };
    let guard = CfRef::new(arr_ptr);
    if status == ERR_SEC_ITEM_NOT_FOUND || status == ERR_SEC_NO_TRUST_SETTINGS {
        return (status, TrustSettingOutcome::NotFound);
    }
    if status != ERR_SEC_SUCCESS {
        return (status, TrustSettingOutcome::Unspecified);
    }
    let outcome = match guard {
        Some(ref arr) => evaluate_trust_settings_cf(arr.as_ptr()),
        None => TrustSettingOutcome::Unspecified,
    };
    (status, outcome)
}

pub fn ca_pem_matches_der(ca_pem_path: &Path, expected_ca_der: &[u8]) -> bool {
    use base64::Engine as _;
    let Ok(raw) = std::fs::read_to_string(ca_pem_path) else {
        return false;
    };
    let mut b64 = String::new();
    let mut inside = false;
    for line in raw.lines() {
        let t = line.trim();
        if t == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            continue;
        }
        if t == "-----END CERTIFICATE-----" {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map(|der| der == expected_ca_der)
        .unwrap_or(false)
}

/// Strictly read-only trust detection matching Chromium's `TrustStoreMac` semantics:
/// checks exact DER presence in `SecTrustSettingsCopyCertificates(User/Admin)` AND
/// effective SSL trust-settings precedence via `SecTrustSettingsCopyTrustSettings`.
pub fn detect_os_ca_trusted(_ca_pem_path: &Path, ca_der: &[u8]) -> bool {
    if ca_der.is_empty() {
        return false;
    }
    let (_, user_direct) = direct_trust_settings_outcome(ca_der, K_SEC_TRUST_SETTINGS_DOMAIN_USER);
    let user_in_store = cert_in_trust_domain_enumeration(K_SEC_TRUST_SETTINGS_DOMAIN_USER, ca_der);
    let (_, admin_outcome) =
        direct_trust_settings_outcome(ca_der, K_SEC_TRUST_SETTINGS_DOMAIN_ADMIN);
    let admin_in_store = cert_in_trust_domain_enumeration(K_SEC_TRUST_SETTINGS_DOMAIN_ADMIN, ca_der);
    resolve_domain_precedence(user_direct, user_in_store, admin_outcome, admin_in_store)
}

/// Evaluates a freshly minted leaf certificate for `hostname` through macOS `SecTrust`
/// WITHOUT supplying manual anchors, and verifies the evaluated chain terminates at `expected_ca_der`.
pub fn verify_minted_leaf_trusted(
    leaf_der: &[u8],
    expected_ca_der: &[u8],
    hostname: &str,
) -> Result<(), String> {
    let leaf = sec_cert_from_der(leaf_der)
        .ok_or_else(|| "Failed to parse minted leaf certificate for SecTrust.".to_string())?;
    let host_cf = cf_string(hostname)
        .ok_or_else(|| "Failed to allocate hostname CFString for SecTrust.".to_string())?;
    let policy = CfRef::new(unsafe { SecPolicyCreateSSL(1, host_cf.as_ptr()) })
        .ok_or_else(|| "Failed to create macOS SSL SecPolicy.".to_string())?;
    let certs_raw = [leaf.as_ptr()];
    let certs_arr = CfRef::new(unsafe {
        CFArrayCreate(
            std::ptr::null(),
            certs_raw.as_ptr(),
            1,
            &kCFTypeArrayCallBacks,
        )
    })
    .ok_or_else(|| "Failed to create certificate array for SecTrust.".to_string())?;

    let mut trust_ptr: *const c_void = std::ptr::null();
    let create_status = unsafe {
        SecTrustCreateWithCertificates(certs_arr.as_ptr(), policy.as_ptr(), &mut trust_ptr)
    };
    let trust = CfRef::new(trust_ptr)
        .ok_or_else(|| format!("SecTrustCreateWithCertificates failed ({create_status})."))?;
    if create_status != ERR_SEC_SUCCESS {
        return Err(format!(
            "SecTrustCreateWithCertificates failed ({create_status})."
        ));
    }
    let _ = unsafe { SecTrustSetNetworkFetchAllowed(trust.as_ptr(), 0) };

    let mut err_ptr: *const c_void = std::ptr::null();
    let ok = unsafe { SecTrustEvaluateWithError(trust.as_ptr(), &mut err_ptr) };
    let _err_guard = CfRef::new(err_ptr);
    if ok == 0 {
        return Err(
            "macOS SecTrust rejected the minted leaf certificate (CA may be missing, untrusted, or constrained)."
                .to_string(),
        );
    }
    let count = unsafe { SecTrustGetCertificateCount(trust.as_ptr()) };
    if count <= 0 {
        return Err("macOS SecTrust returned an empty certificate chain.".to_string());
    }
    let root_ref = unsafe { SecTrustGetCertificateAtIndex(trust.as_ptr(), count - 1) };
    let root_der = sec_cert_der(root_ref)
        .ok_or_else(|| "Failed to read root certificate from evaluated SecTrust chain.".to_string())?;
    if root_der != expected_ca_der {
        return Err(
            "macOS SecTrust evaluated chain did not terminate at the active Rust Suite CA."
                .to_string(),
        );
    }
    Ok(())
}

pub fn set_os_ca_trust(
    home: &Path,
    ca_pem_path: &Path,
    ca_der: &[u8],
    trusted: bool,
) -> Result<(), String> {
    let kc = login_keychain_path(home);
    let sha1 = ca_sha1_uppercase_hex(ca_der);
    if trusted {
        if !ca_pem_path.exists() {
            return Err(format!("Public CA PEM not found at {}", ca_pem_path.display()));
        }
        let _ = Command::new("security")
            .args(["add-certificates", "-k"])
            .arg(&kc)
            .arg(ca_pem_path)
            .output();
        // Always invoke add-trusted-cert so macOS emits kSecTrustSettingsChangedEvent for running browsers.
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
        if !cert_in_trust_domain_enumeration(K_SEC_TRUST_SETTINGS_DOMAIN_USER, ca_der) {
            let _ = Command::new("security")
                .args(["add-certificates", "-k"])
                .arg(&kc)
                .arg(ca_pem_path)
                .output();
        }
        if !detect_os_ca_trusted(ca_pem_path, ca_der) {
            return Err(
                "macOS Keychain trust command succeeded, but exact CA trust verification failed for Chrome Root Store."
                    .to_string(),
            );
        }
        Ok(())
    } else {
        // P0 safe removal: confirm User trust settings are actually removed BEFORE deleting the cert object.
        let rm_out = Command::new("security")
            .arg("remove-trusted-cert")
            .arg(ca_pem_path)
            .output()
            .map_err(|e| format!("Failed to invoke macOS security tool: {}", e))?;
        let (user_status, _) =
            direct_trust_settings_outcome(ca_der, K_SEC_TRUST_SETTINGS_DOMAIN_USER);
        if user_status == ERR_SEC_SUCCESS {
            let stderr = String::from_utf8_lossy(&rm_out.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "macOS Keychain trust removal was cancelled or denied; certificate object was kept to avoid dangling trust settings."
                    .to_string()
            } else {
                format!("Failed to remove macOS trust settings: {}", stderr)
            });
        }
        if user_status != ERR_SEC_ITEM_NOT_FOUND && user_status != ERR_SEC_NO_TRUST_SETTINGS {
            return Err(format!(
                "Could not confirm macOS User trust removal (OSStatus {user_status}); kept certificate object."
            ));
        }

        let _ = Command::new("security")
            .args(["delete-certificate", "-Z", &sha1])
            .arg(&kc)
            .output();

        let (admin_status, admin_outcome) =
            direct_trust_settings_outcome(ca_der, K_SEC_TRUST_SETTINGS_DOMAIN_ADMIN);
        if admin_status == ERR_SEC_SUCCESS
            && matches!(
                admin_outcome,
                TrustSettingOutcome::TrustRoot | TrustSettingOutcome::TrustAsRoot
            )
        {
            return Err(
                "Removed User trust, but Admin/System Keychain still trusts Rust Suite CA. Remove it in Keychain Access."
                    .to_string(),
            );
        }
        if detect_os_ca_trusted(ca_pem_path, ca_der) {
            return Err("Failed to remove Rust Suite CA trust from macOS Keychain.".to_string());
        }
        Ok(())
    }
}

/// Explicitly re-applies existing User trust settings (preserving constraints, refusing to override Deny)
/// via `SecTrustSettingsSetTrustSettings` so macOS emits `kSecTrustSettingsChangedEvent` (`0x1000`) to
/// already-running browsers such as Chrome.
pub fn reapply_os_ca_trust(
    home: &Path,
    ca_pem_path: &Path,
    ca_der: &[u8],
) -> Result<String, String> {
    if !ca_pem_path.exists() {
        return Err(format!("Public CA PEM not found at {}", ca_pem_path.display()));
    }
    if ca_der.is_empty() {
        return Err("Active CA certificate DER is empty.".to_string());
    }
    let kc = login_keychain_path(home);
    let _ = Command::new("security")
        .args(["add-certificates", "-k"])
        .arg(&kc)
        .arg(ca_pem_path)
        .output();

    let cert = sec_cert_from_der(ca_der)
        .ok_or_else(|| "Failed to construct SecCertificateRef from active CA DER.".to_string())?;
    let mut existing_ptr: *const c_void = std::ptr::null();
    let copy_status = unsafe {
        SecTrustSettingsCopyTrustSettings(
            cert.as_ptr(),
            K_SEC_TRUST_SETTINGS_DOMAIN_USER,
            &mut existing_ptr,
        )
    };
    let existing = CfRef::new(existing_ptr);

    if copy_status == ERR_SEC_SUCCESS {
        let Some(arr) = existing else {
            return Err("macOS returned null trust settings for Rust Suite CA.".to_string());
        };
        if evaluate_trust_settings_cf(arr.as_ptr()) == TrustSettingOutcome::Deny {
            return Err(
                "Rust Suite CA is explicitly set to Never Trust in macOS Keychain Access. Change its trust setting there first."
                    .to_string(),
            );
        }
        let set_status = unsafe {
            SecTrustSettingsSetTrustSettings(
                cert.as_ptr(),
                K_SEC_TRUST_SETTINGS_DOMAIN_USER,
                arr.as_ptr(),
            )
        };
        if set_status != ERR_SEC_SUCCESS {
            return Err(format!(
                "SecTrustSettingsSetTrustSettings failed or was cancelled (OSStatus {set_status})."
            ));
        }
    } else if copy_status == ERR_SEC_ITEM_NOT_FOUND || copy_status == ERR_SEC_NO_TRUST_SETTINGS {
        set_os_ca_trust(home, ca_pem_path, ca_der, true)?;
    } else {
        return Err(format!(
            "Could not read existing macOS User trust settings (OSStatus {copy_status})."
        ));
    }

    if !detect_os_ca_trusted(ca_pem_path, ca_der) {
        return Err(
            "Re-applied trust settings, but exact CA trust verification failed for Chrome Root Store."
                .to_string(),
        );
    }
    Ok("Re-applied macOS Keychain trust settings and broadcast trust-store update notification.".to_string())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_domain_precedence_respects_user_deny_and_dangling_store_entries() {
        use TrustSettingOutcome::*;
        // User Deny always overrides Admin TrustRoot
        assert!(!resolve_domain_precedence(Deny, true, TrustRoot, true));
        assert!(!resolve_domain_precedence(Deny, false, TrustRoot, true));
        // Dangling User trust (direct TrustRoot, NOT in SecTrustSettingsCopyCertificates) is NOT trusted
        assert!(!resolve_domain_precedence(TrustRoot, false, NotFound, false));
        // Proper User TrustRoot / TrustAsRoot in enumeration is trusted
        assert!(resolve_domain_precedence(TrustRoot, true, NotFound, false));
        assert!(resolve_domain_precedence(TrustAsRoot, true, NotFound, false));
        // Admin TrustRoot without User Deny is trusted
        assert!(resolve_domain_precedence(NotFound, false, TrustRoot, true));
        assert!(resolve_domain_precedence(Unspecified, true, TrustRoot, true));
        // Unspecified alone is not affirmative trust
        assert!(!resolve_domain_precedence(Unspecified, true, NotFound, false));
        assert!(!resolve_domain_precedence(NotFound, false, NotFound, false));
    }

    #[test]
    fn ca_pem_matches_der_validates_decoded_bytes() {
        use base64::Engine as _;
        let der = b"fake-ca-der-bytes-12345";
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let path = std::env::temp_dir().join(format!("rs-pem-check-{}.pem", std::process::id()));
        std::fs::write(
            &path,
            format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        assert!(ca_pem_matches_der(&path, der));
        assert!(!ca_pem_matches_der(&path, b"different-der"));
        let _ = std::fs::remove_file(&path);
    }
}
