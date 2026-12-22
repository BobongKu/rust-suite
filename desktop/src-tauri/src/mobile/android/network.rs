//! Android proxy wiring and pure-Rust OpenSSL `subject_hash_old` CA installation.

use super::adb;
use super::super::types::{
    validate_adb_serial, MobileCaTrustReportDto, MobileFirewallStateDto,
    MobileNetworkConfigReportDto,
};
use base64::Engine as _;
use md5::{Digest, Md5};
use std::fs;
use std::path::Path;
use std::time::Duration;

fn read_der_tlv(data: &[u8], offset: usize) -> Result<(u8, usize, usize, usize), String> {
    if offset >= data.len() {
        return Err("Unexpected EOF while parsing ASN.1 DER.".to_string());
    }
    let tag = data[offset];
    let len_pos = offset + 1;
    if len_pos >= data.len() {
        return Err("Truncated DER length byte.".to_string());
    }
    let first = data[len_pos];
    let (content_len, content_start) = if first & 0x80 == 0 {
        (first as usize, len_pos + 1)
    } else {
        let num_bytes = (first & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || len_pos + 1 + num_bytes > data.len() {
            return Err("Invalid DER long-form length.".to_string());
        }
        let mut len: usize = 0;
        for i in 0..num_bytes {
            len = (len << 8) | (data[len_pos + 1 + i] as usize);
        }
        (len, len_pos + 1 + num_bytes)
    };
    let end = content_start
        .checked_add(content_len)
        .ok_or_else(|| "DER length overflow.".to_string())?;
    if end > data.len() {
        return Err("DER element exceeds certificate bounds.".to_string());
    }
    Ok((tag, offset, content_start, end))
}

fn decode_first_pem_certificate(pem: &str) -> Result<Vec<u8>, String> {
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            if in_cert {
                break;
            }
        }
        if in_cert && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err("No PEM CERTIFICATE block found.".to_string());
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("Failed to decode PEM certificate base64: {e}"))
}

/// Computes OpenSSL's legacy `subject_hash_old` (first 4 bytes of MD5(subject DER) as LE u32).
pub fn compute_openssl_subject_hash_old(pem: &str) -> Result<String, String> {
    let der = decode_first_pem_certificate(pem)?;

    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, _, cert_start, cert_end) = read_der_tlv(&der, 0)?;
    if cert_tag != 0x30 {
        return Err("Expected outer Certificate SEQUENCE (0x30).".to_string());
    }
    let cert_slice = &der[..cert_end];

    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, ... }
    let (tbs_tag, _, tbs_start, tbs_end) = read_der_tlv(cert_slice, cert_start)?;
    if tbs_tag != 0x30 {
        return Err("Expected TBSCertificate SEQUENCE (0x30).".to_string());
    }

    let mut pos = tbs_start;
    // Optional explicit [0] version (0xA0)
    let (tag, _, _, end) = read_der_tlv(cert_slice, pos)?;
    if tag == 0xA0 {
        pos = end;
    }
    if pos >= tbs_end {
        return Err("Truncated TBSCertificate before serialNumber.".to_string());
    }

    // Skip serialNumber (0x02), signature (0x30), issuer (0x30), validity (0x30)
    let expected = [0x02u8, 0x30, 0x30, 0x30];
    for exp_tag in expected {
        let (t, _, _, e) = read_der_tlv(cert_slice, pos)?;
        if t != exp_tag {
            return Err(format!(
                "Unexpected ASN.1 tag 0x{t:02x} (expected 0x{exp_tag:02x}) in TBSCertificate."
            ));
        }
        pos = e;
    }

    // Extract exact raw DER TLV slice of subject (0x30)
    let (subj_tag, subj_start, _, subj_end) = read_der_tlv(cert_slice, pos)?;
    if subj_tag != 0x30 || subj_end > tbs_end {
        return Err("Expected subject SEQUENCE (0x30) in TBSCertificate.".to_string());
    }
    let subject_der = &cert_slice[subj_start..subj_end];
    let digest = Md5::digest(subject_der);
    let val = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(format!("{val:08x}"))
}

pub fn compute_ca_file_hash(ca_pem_path: &Path) -> Option<String> {
    let pem = fs::read_to_string(ca_pem_path).ok()?;
    compute_openssl_subject_hash_old(&pem).ok()
}

const RUSTSUITE_FIREWALL_CHAIN: &str = "RUSTSUITE_OUT";

fn bool_to_fw_state(ok: bool, enabled: bool) -> String {
    if !ok {
        "error".to_string()
    } else if enabled {
        "enabled".to_string()
    } else {
        "disabled".to_string()
    }
}

pub fn build_firewall_apply_script(quic_fallback: bool, ipv6_tcp_block: bool) -> String {
    let mut parts = Vec::new();
    let need_v4 = quic_fallback;
    let need_v6 = quic_fallback || ipv6_tcp_block;

    if need_v4 {
        parts.push(format!(
            "(iptables -N {c} 2>/dev/null || true) && iptables -F {c} && (iptables -C OUTPUT -j {c} 2>/dev/null || iptables -I OUTPUT 1 -j {c}) && iptables -A {c} -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable && echo V4_QUIC=1 || echo V4_QUIC=0",
            c = RUSTSUITE_FIREWALL_CHAIN
        ));
    } else {
        parts.push(format!(
            "(while iptables -D OUTPUT -j {c} 2>/dev/null; do :; done; iptables -F {c} 2>/dev/null || true; iptables -X {c} 2>/dev/null || true); if iptables -C OUTPUT -j {c} 2>/dev/null; then echo V4_QUIC=ERR; else echo V4_QUIC=0; fi",
            c = RUSTSUITE_FIREWALL_CHAIN
        ));
    }

    if need_v6 {
        let mut v6_rules = String::new();
        if quic_fallback {
            v6_rules.push_str(&format!(
                " && ip6tables -A {c} -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable",
                c = RUSTSUITE_FIREWALL_CHAIN
            ));
        }
        if ipv6_tcp_block {
            v6_rules.push_str(&format!(
                " && ip6tables -A {c} ! -o lo -p tcp -j REJECT --reject-with tcp-reset",
                c = RUSTSUITE_FIREWALL_CHAIN
            ));
        }
        let v6_check_quic = if quic_fallback {
            format!(
                "if ip6tables -C {c} -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; then echo V6_QUIC=1; else echo V6_QUIC=0; fi",
                c = RUSTSUITE_FIREWALL_CHAIN
            )
        } else {
            "echo V6_QUIC=0".to_string()
        };
        let v6_check_tcp = if ipv6_tcp_block {
            format!(
                "if ip6tables -C {c} ! -o lo -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null; then echo V6_TCP=1; else echo V6_TCP=0; fi",
                c = RUSTSUITE_FIREWALL_CHAIN
            )
        } else {
            "echo V6_TCP=0".to_string()
        };
        parts.push(format!(
            "(ip6tables -N {c} 2>/dev/null || true) && ip6tables -F {c} && (ip6tables -C OUTPUT -j {c} 2>/dev/null || ip6tables -I OUTPUT 1 -j {c}){v6_rules}; {v6_check_quic}; {v6_check_tcp}",
            c = RUSTSUITE_FIREWALL_CHAIN
        ));
    } else {
        parts.push(format!(
            "(while ip6tables -D OUTPUT -j {c} 2>/dev/null; do :; done; ip6tables -F {c} 2>/dev/null || true; ip6tables -X {c} 2>/dev/null || true); if ip6tables -C OUTPUT -j {c} 2>/dev/null; then echo V6_QUIC=ERR; echo V6_TCP=ERR; else echo V6_QUIC=0; echo V6_TCP=0; fi",
            c = RUSTSUITE_FIREWALL_CHAIN
        ));
    }

    parts.push(format!(
        "if iptables -C OUTPUT -j {c} 2>/dev/null || ip6tables -C OUTPUT -j {c} 2>/dev/null; then echo CHAIN=1; else echo CHAIN=0; fi",
        c = RUSTSUITE_FIREWALL_CHAIN
    ));
    parts.join("; ")
}

fn parse_firewall_probe_output(
    stdout: &str,
    want_quic: Option<bool>,
    want_ipv6_tcp: Option<bool>,
) -> MobileFirewallStateDto {
    let mut v4_quic = "";
    let mut v6_quic = "";
    let mut v6_tcp = "";
    let mut chain = false;
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("V4_QUIC=") {
            v4_quic = v.trim();
        } else if let Some(v) = t.strip_prefix("V6_QUIC=") {
            v6_quic = v.trim();
        } else if let Some(v) = t.strip_prefix("V6_TCP=") {
            v6_tcp = v.trim();
        } else if let Some(v) = t.strip_prefix("CHAIN=") {
            chain = v.trim() == "1";
        }
    }

    let quic_ok = match want_quic {
        Some(true) => v4_quic == "1" && v6_quic != "ERR",
        Some(false) => v4_quic == "0" && v6_quic == "0",
        None => v4_quic != "ERR" && v6_quic != "ERR",
    };
    let quic_active = v4_quic == "1" || v6_quic == "1";

    let v6_tcp_ok = match want_ipv6_tcp {
        Some(true) => v6_tcp == "1",
        Some(false) => v6_tcp == "0",
        None => v6_tcp != "ERR",
    };
    let v6_tcp_active = v6_tcp == "1";

    let verified = quic_ok && v6_tcp_ok;
    let error = if !verified {
        Some(format!(
            "Firewall verification mismatch (v4_quic={v4_quic}, v6_quic={v6_quic}, v6_tcp={v6_tcp})."
        ))
    } else {
        None
    };

    MobileFirewallStateDto {
        quic_fallback: bool_to_fw_state(quic_ok, quic_active),
        ipv6_tcp_block: bool_to_fw_state(v6_tcp_ok, v6_tcp_active),
        chain_installed: chain,
        verified,
        error,
    }
}

pub fn query_android_firewall_state(adb_bin: &str, serial: &str) -> MobileFirewallStateDto {
    let Ok(serial) = validate_adb_serial(serial) else {
        return MobileFirewallStateDto {
            quic_fallback: "error".to_string(),
            ipv6_tcp_block: "error".to_string(),
            chain_installed: false,
            verified: false,
            error: Some("Invalid ADB serial.".to_string()),
        };
    };
    let script = format!(
        "if iptables -C {c} -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; then echo V4_QUIC=1; else echo V4_QUIC=0; fi; \
         if ip6tables -C {c} -p udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null; then echo V6_QUIC=1; else echo V6_QUIC=0; fi; \
         if ip6tables -C {c} ! -o lo -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null; then echo V6_TCP=1; else echo V6_TCP=0; fi; \
         if iptables -C OUTPUT -j {c} 2>/dev/null || ip6tables -C OUTPUT -j {c} 2>/dev/null; then echo CHAIN=1; else echo CHAIN=0; fi",
        c = RUSTSUITE_FIREWALL_CHAIN
    );
    match adb::adb_exec(adb_bin, &["-s", &serial, "shell", &script], Duration::from_secs(6)) {
        Ok(out) if out.success() => parse_firewall_probe_output(&out.stdout_lossy(), None, None),
        Ok(out) => MobileFirewallStateDto {
            quic_fallback: "unknown".to_string(),
            ipv6_tcp_block: "unknown".to_string(),
            chain_installed: false,
            verified: false,
            error: Some(out.stderr_lossy().trim().to_string()),
        },
        Err(e) => MobileFirewallStateDto {
            quic_fallback: "unknown".to_string(),
            ipv6_tcp_block: "unknown".to_string(),
            chain_installed: false,
            verified: false,
            error: Some(e),
        },
    }
}

pub fn apply_android_firewall_policy(
    adb_bin: &str,
    serial: &str,
    quic_fallback: bool,
    ipv6_tcp_block: bool,
) -> Result<MobileFirewallStateDto, String> {
    let serial = validate_adb_serial(serial)?;
    let script = build_firewall_apply_script(quic_fallback, ipv6_tcp_block);
    let out = adb::adb_exec(adb_bin, &["-s", &serial, "shell", &script], Duration::from_secs(10))?;
    if !out.success() {
        return Err(format!(
            "Failed updating Android firewall policy: {}",
            out.stderr_lossy().trim()
        ));
    }
    Ok(parse_firewall_probe_output(
        &out.stdout_lossy(),
        Some(quic_fallback),
        Some(ipv6_tcp_block),
    ))
}

pub fn clear_android_firewall_policy(
    adb_bin: &str,
    serial: &str,
) -> Result<MobileFirewallStateDto, String> {
    apply_android_firewall_policy(adb_bin, serial, false, false)
}

pub fn configure_android_network(
    adb_bin: &str,
    serial: &str,
    device_id: &str,
    proxy_port: Option<u16>,
    ca_pem_path: &Path,
    install_system_ca: bool,
    clear_proxy: bool,
) -> Result<MobileNetworkConfigReportDto, String> {
    let serial = validate_adb_serial(serial)?;
    let mut notes = Vec::new();

    let mut adb_reverse_ok = false;
    let mut global_proxy_set = false;
    let mut ca_pushed_path = None;
    let mut ca_subject_hash_old = None;
    let mut system_ca_installed = false;
    let mut ca_report: Option<MobileCaTrustReportDto> = None;

    // Run `adb root` BEFORE `adb reverse` because restarting adbd drops reverse forwards!
    let mut has_root = false;
    if install_system_ca {
        match adb::ensure_adb_root(adb_bin, &serial) {
            Ok(true) => {
                has_root = true;
                notes.push("adbd running as root (uid=0).".to_string());
            }
            Ok(false) => {
                notes.push(
                    "Device does not allow 'adb root' (use a userdebug/google_apis AOSP image for automatic system CA installation).".to_string(),
                );
            }
            Err(e) => notes.push(format!("adb root check failed: {e}")),
        }
    }

    if clear_proxy {
        let _ = adb::adb_shell(
            adb_bin,
            &serial,
            &["settings", "put", "global", "http_proxy", ":0"],
            Duration::from_secs(6),
        );
        if let Some(port) = proxy_port {
            let spec = format!("tcp:{port}");
            let _ = adb::adb_exec(
                adb_bin,
                &["-s", &serial, "reverse", "--remove", &spec],
                Duration::from_secs(6),
            );
        }
        notes.push("Cleared Android global http_proxy to :0 (TUN + eBPF mode).".to_string());
        if !install_system_ca {
            return Ok(MobileNetworkConfigReportDto {
                device_id: device_id.to_string(),
                serial,
                proxy_port,
                adb_reverse_ok: false,
                global_proxy_set: false,
                ca_pushed_path: None,
                ca_subject_hash_old: compute_ca_file_hash(ca_pem_path),
                system_ca_installed: false,
                ca_report: None,
                notes,
            });
        }
    } else if let Some(port) = proxy_port {
        match adb::reverse_tcp(adb_bin, &serial, port, port) {
            Ok(()) => {
                adb_reverse_ok = true;
                notes.push(format!("adb reverse tcp:{port} -> host 127.0.0.1:{port} active."));
            }
            Err(e) => notes.push(format!("adb reverse failed: {e}")),
        }
        let proxy_val = format!("127.0.0.1:{port}");
        match adb::adb_shell(
            adb_bin,
            &serial,
            &["settings", "put", "global", "http_proxy", &proxy_val],
            Duration::from_secs(6),
        ) {
            Ok(out) if out.success() => {
                global_proxy_set = true;
                notes.push(format!("Set global http_proxy = {proxy_val}."));
            }
            Ok(out) => notes.push(format!("Setting http_proxy failed: {}", out.stderr_lossy().trim())),
            Err(e) => notes.push(format!("Setting http_proxy failed: {e}")),
        }
    } else {
        notes.push("No active Rust Suite HTTP proxy port detected; skipped proxy wiring.".to_string());
    }

    if ca_pem_path.is_file() {
        let pem = fs::read_to_string(ca_pem_path)
            .map_err(|e| format!("Failed reading CA PEM '{}': {e}", ca_pem_path.display()))?;
        let hash = compute_openssl_subject_hash_old(&pem)?;
        ca_subject_hash_old = Some(hash.clone());
        let src = ca_pem_path.to_string_lossy().to_string();
        let tmp_cert = format!("/data/local/tmp/{hash}.0");
        let tmp_der = format!("/data/local/tmp/{hash}.der");
        let sdcard_cert = "/sdcard/Download/rustsuite-ca.crt";

        let der_pushed = match decode_first_pem_certificate(&pem) {
            Ok(der_bytes) => {
                let local_der = std::env::temp_dir().join(format!("rustsuite-ca-{hash}.der"));
                if fs::write(&local_der, &der_bytes).is_ok() {
                    let local_der_str = local_der.to_string_lossy().to_string();
                    let ok = adb::adb_exec(
                        adb_bin,
                        &["-s", &serial, "push", &local_der_str, &tmp_der],
                        Duration::from_secs(8),
                    )
                    .map(|o| o.success())
                    .unwrap_or(false);
                    let _ = fs::remove_file(&local_der);
                    ok
                } else {
                    false
                }
            }
            Err(_) => false,
        };

        let _ = adb::adb_exec(adb_bin, &["-s", &serial, "push", &src, sdcard_cert], Duration::from_secs(8));
        match adb::adb_exec(adb_bin, &["-s", &serial, "push", &src, &tmp_cert], Duration::from_secs(8)) {
            Ok(out) if out.success() => {
                ca_pushed_path = Some(tmp_cert.clone());
                notes.push(format!("Pushed CA cert to {tmp_cert} and {sdcard_cert}."));
            }
            Ok(out) => notes.push(format!("CA push failed: {}", out.stderr_lossy().trim())),
            Err(e) => notes.push(format!("CA push failed: {e}")),
        }

        if install_system_ca && !has_root {
            ca_report = Some(MobileCaTrustReportDto {
                system_installed: false,
                apex_installed: false,
                user_installed: false,
                zygote_verified: false,
                status: "unsupported".to_string(),
                notes: vec!["Device does not permit adb root; system CA installation requires userdebug/eng build.".to_string()],
            });
        }

        if install_system_ca && ca_pushed_path.is_some() && has_root {
            let api_level_opt = adb::adb_shell(
                adb_bin,
                &serial,
                &["getprop", "ro.build.version.sdk"],
                Duration::from_secs(4),
            )
            .ok()
            .filter(|o| o.success())
            .and_then(|o| o.stdout_lossy().trim().parse::<u32>().ok());

            let Some(api_level) = api_level_opt else {
                let msg = "Failed to detect Android API level (ro.build.version.sdk); aborted system CA overlay.".to_string();
                notes.push(msg.clone());
                ca_report = Some(MobileCaTrustReportDto {
                    system_installed: false,
                    apex_installed: false,
                    user_installed: false,
                    zygote_verified: false,
                    status: "failed".to_string(),
                    notes: vec![msg],
                });
                return Ok(MobileNetworkConfigReportDto {
                    device_id: device_id.to_string(),
                    serial,
                    proxy_port,
                    adb_reverse_ok,
                    global_proxy_set,
                    ca_pushed_path,
                    ca_subject_hash_old,
                    system_ca_installed: false,
                    ca_report,
                    notes,
                });
            };

            let user_ca_snippet = if der_pushed {
                format!(
                    "mkdir -p /data/misc/user/0/cacerts-added; \
                     cp {tmp_der} /data/misc/user/0/cacerts-added/{hash}.0; \
                     chown system:system /data/misc/user/0/cacerts-added /data/misc/user/0/cacerts-added/{hash}.0; \
                     chmod 755 /data/misc/user/0/cacerts-added; \
                     chmod 644 /data/misc/user/0/cacerts-added/{hash}.0; \
                     chcon u:object_r:misc_user_data_file:s0 /data/misc/user/0/cacerts-added /data/misc/user/0/cacerts-added/{hash}.0 2>/dev/null || true; \
                     restorecon -RF /data/misc/user/0/cacerts-added 2>/dev/null || true; \
                     am broadcast -a android.security.action.TRUST_STORE_CHANGED >/dev/null 2>&1 || true;"
                )
            } else {
                String::new()
            };

            let install_script = if api_level >= 34 {
                format!(
                    "set -e; \
                     for p in 1 $(pidof zygote zygote64 2>/dev/null || true); do \
                       while nsenter --mount=/proc/$p/ns/mnt -- /system/bin/grep -qE 'rs-cacerts|tmpfs /apex/com.android.conscrypt/cacerts|tmpfs /system/etc/security/cacerts' /proc/$p/mountinfo 2>/dev/null; do \
                         nsenter --mount=/proc/$p/ns/mnt -- /system/bin/umount -l /apex/com.android.conscrypt/cacerts 2>/dev/null || break; \
                       done; \
                     done; \
                     while /system/bin/grep -qE 'rs-cacerts|tmpfs /apex/com.android.conscrypt/cacerts' /proc/self/mountinfo 2>/dev/null; do \
                       /system/bin/umount -l /apex/com.android.conscrypt/cacerts 2>/dev/null || break; \
                     done; \
                     while /system/bin/grep -q ' /system/etc/security/cacerts ' /proc/self/mountinfo 2>/dev/null; do \
                       /system/bin/umount -l /system/etc/security/cacerts 2>/dev/null || break; \
                     done; \
                     mkdir -p /data/local/tmp/rs-cacerts; \
                     rm -f /data/local/tmp/rs-cacerts/*; \
                     cp -a /apex/com.android.conscrypt/cacerts/. /data/local/tmp/rs-cacerts/; \
                     cp {tmp_cert} /data/local/tmp/rs-cacerts/{hash}.0; \
                     /system/bin/mount -t tmpfs tmpfs /system/etc/security/cacerts; \
                     cp -a /data/local/tmp/rs-cacerts/. /system/etc/security/cacerts/; \
                     chown root:root /system/etc/security/cacerts /system/etc/security/cacerts/*; \
                     chmod 755 /system/etc/security/cacerts; \
                     chmod 644 /system/etc/security/cacerts/*; \
                     chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts /system/etc/security/cacerts/* 2>/dev/null || true; \
                     /system/bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts; \
                     for p in 1 $(pidof zygote zygote64 2>/dev/null || true); do \
                       nsenter --mount=/proc/$p/ns/mnt -- /system/bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true; \
                     done; \
                     for z in $(pidof zygote zygote64 2>/dev/null || true); do \
                       for p in $(ps -A -o PID,PPID | awk -v z=\"$z\" '$2==z {{print $1}}'); do \
                         nsenter --mount=/proc/$p/ns/mnt -- /system/bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true; \
                       done; \
                     done; \
                     {user_ca_snippet} \
                     set +e; \
                     if test -r /system/etc/security/cacerts/{hash}.0; then echo SYS=1; else echo SYS=0; fi; \
                     if test -r /apex/com.android.conscrypt/cacerts/{hash}.0; then echo APEX=1; else echo APEX=0; fi; \
                     if test -r /data/misc/user/0/cacerts-added/{hash}.0; then echo USER=1; else echo USER=0; fi; \
                     Z=$(pidof zygote64 zygote 2>/dev/null | awk '{{print $1}}'); \
                     if test -n \"$Z\" && nsenter --mount=/proc/$Z/ns/mnt -- test -r /apex/com.android.conscrypt/cacerts/{hash}.0 2>/dev/null; then echo ZYGOTE=1; else echo ZYGOTE=0; fi"
                )
            } else {
                format!(
                    "set -e; \
                     rm -rf /data/local/tmp/rs-cacerts && mkdir -p /data/local/tmp/rs-cacerts; \
                     cp -a /system/etc/security/cacerts/. /data/local/tmp/rs-cacerts/; \
                     cp {tmp_cert} /data/local/tmp/rs-cacerts/{hash}.0; \
                     mount -t tmpfs tmpfs /system/etc/security/cacerts; \
                     cp -a /data/local/tmp/rs-cacerts/. /system/etc/security/cacerts/; \
                     chown root:root /system/etc/security/cacerts/*; \
                     chmod 644 /system/etc/security/cacerts/*; \
                     chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts/* 2>/dev/null || true; \
                     {user_ca_snippet} \
                     set +e; \
                     if test -r /system/etc/security/cacerts/{hash}.0; then echo SYS=1; else echo SYS=0; fi; \
                     echo APEX=1; \
                     if test -r /data/misc/user/0/cacerts-added/{hash}.0; then echo USER=1; else echo USER=0; fi; \
                     echo ZYGOTE=1"
                )
            };

            match adb::adb_exec(adb_bin, &["-s", &serial, "shell", &install_script], Duration::from_secs(20)) {
                Ok(out) if out.success() => {
                    let stdout = out.stdout_lossy();
                    let sys_ok = stdout.lines().any(|l| l.trim() == "SYS=1");
                    let apex_ok = stdout.lines().any(|l| l.trim() == "APEX=1");
                    let user_ok = stdout.lines().any(|l| l.trim() == "USER=1");
                    let zygote_ok = stdout.lines().any(|l| l.trim() == "ZYGOTE=1");
                    let mut ca_notes = Vec::new();
                    if !sys_ok { ca_notes.push("System trust store verification failed.".to_string()); }
                    if api_level >= 34 && !apex_ok { ca_notes.push("APEX Conscrypt store verification failed.".to_string()); }
                    if !user_ok { ca_notes.push("User trust store verification failed.".to_string()); }
                    if api_level >= 34 && !zygote_ok { ca_notes.push("Zygote mount namespace verification failed.".to_string()); }
                    let all_ok = sys_ok && apex_ok && user_ok && zygote_ok;
                    let any_ok = sys_ok || apex_ok || user_ok;
                    let status = if all_ok {
                        "verified"
                    } else if any_ok {
                        "partial"
                    } else {
                        "failed"
                    }
                    .to_string();
                    system_ca_installed = all_ok;
                    if all_ok {
                        notes.push(format!("Verified {hash}.0 in system + APEX + user CA trust stores (API {api_level})."));
                    } else {
                        notes.push(format!("CA install status '{status}' for {hash}.0 (API {api_level}): {}", ca_notes.join(" ")));
                    }
                    ca_report = Some(MobileCaTrustReportDto {
                        system_installed: sys_ok,
                        apex_installed: apex_ok,
                        user_installed: user_ok,
                        zygote_verified: zygote_ok,
                        status,
                        notes: ca_notes,
                    });
                }
                Ok(out) => {
                    let msg = format!("System CA tmpfs mount failed: {}", out.stderr_lossy().trim());
                    notes.push(msg.clone());
                    ca_report = Some(MobileCaTrustReportDto {
                        system_installed: false,
                        apex_installed: false,
                        user_installed: false,
                        zygote_verified: false,
                        status: "failed".to_string(),
                        notes: vec![msg],
                    });
                }
                Err(e) => {
                    let msg = format!("System CA install failed: {e}");
                    notes.push(msg.clone());
                    ca_report = Some(MobileCaTrustReportDto {
                        system_installed: false,
                        apex_installed: false,
                        user_installed: false,
                        zygote_verified: false,
                        status: "failed".to_string(),
                        notes: vec![msg],
                    });
                }
            }
        }
    } else {
        notes.push(format!(
            "CA PEM file not found at '{}'.",
            ca_pem_path.display()
        ));
    }

    Ok(MobileNetworkConfigReportDto {
        device_id: device_id.to_string(),
        serial,
        proxy_port,
        adb_reverse_ok,
        global_proxy_set,
        ca_pushed_path,
        ca_subject_hash_old,
        system_ca_installed,
        ca_report,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustsuite_core::core::suite_context::SuiteContext;
    use rustsuite_core::proxy::proxy_server::ProxyServer;

    #[test]
    fn computes_openssl_subject_hash_old_from_real_ca() {
        let dir = crate::project::unique_test_temp_dir("rustsuite-android-ca-hash");
        let _ = fs::create_dir_all(&dir);
        let ctx = SuiteContext::new();
        let proxy = ProxyServer::new(ctx, &dir).expect("proxy ca init");
        let pem_path = proxy.ca().public_ca_pem_path();
        let pem = fs::read_to_string(&pem_path).expect("read ca pem");

        let hash = compute_openssl_subject_hash_old(&pem).expect("compute hash");
        assert_eq!(hash.len(), 8);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        // Cross-check against host `openssl` when available so DER math is 100% verified.
        if let Ok(out) = std::process::Command::new("openssl")
            .args(["x509", "-in", &pem_path.to_string_lossy(), "-subject_hash_old", "-noout"])
            .output()
        {
            if out.status.success() {
                let openssl_hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
                assert_eq!(hash, openssl_hash);
            }
        }
    }

    #[test]
    fn firewall_script_uses_dedicated_chain_and_parses_verification() {
        let on_both = build_firewall_apply_script(true, true);
        assert!(on_both.contains("RUSTSUITE_OUT"));
        assert!(on_both.contains("udp --dport 443"));
        assert!(on_both.contains("! -o lo -p tcp"));
        assert!(!on_both.contains("iptables -D OUTPUT -p udp"));

        let off_all = build_firewall_apply_script(false, false);
        assert!(off_all.contains("iptables -D OUTPUT -j RUSTSUITE_OUT"));
        assert!(off_all.contains("ip6tables -D OUTPUT -j RUSTSUITE_OUT"));
        assert!(off_all.contains("-X RUSTSUITE_OUT"));

        let ok = parse_firewall_probe_output("V4_QUIC=1\nV6_QUIC=1\nV6_TCP=1\nCHAIN=1\n", Some(true), Some(true));
        assert!(ok.verified);
        assert_eq!(ok.quic_fallback, "enabled");
        assert_eq!(ok.ipv6_tcp_block, "enabled");

        let partial = parse_firewall_probe_output("V4_QUIC=0\nV6_QUIC=0\nV6_TCP=1\nCHAIN=1\n", Some(true), Some(true));
        assert!(!partial.verified);
        assert_eq!(partial.quic_fallback, "error");
        assert_eq!(partial.ipv6_tcp_block, "enabled");
    }
}
