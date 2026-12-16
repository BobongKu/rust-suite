//! Windows `Wintun` (`wintun.dll`) adapter + Split Route + UAC elevation driver.

use std::path::{Path, PathBuf};
use std::process::Command;

use rustsuite_core::core::outbound_bind::OutboundInterface;

#[allow(dead_code)]
pub fn wintun_dll_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("tun").join("wintun.dll")
}

pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1; if ($r) { $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue; Write-Output \"$($r.InterfaceIndex)|$($a.Name)\" }",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (idx_s, name) = line.split_once('|')?;
    let index = idx_s.trim().parse::<u32>().ok()?;
    Some(OutboundInterface {
        name: name.trim().to_string(),
        index,
    })
}

pub fn platform_install_summary() -> &'static str {
    "Windows 공식 서명 Wintun(wintun.dll) 가상 드라이버를 사용하며, Split Route + IP_UNICAST_IF로 루프 없이 모든 트래픽을 캡처합니다."
}

pub fn install_tun_prerequisites(runtime_dir: &Path) -> Result<String, String> {
    let tun_dir = runtime_dir.join("tun");
    std::fs::create_dir_all(&tun_dir)
        .map_err(|e| format!("Failed to create TUN directory: {}", e))?;
    let dst = tun_dir.join("wintun.dll");
    if dst.exists() {
        return Ok(format!("Wintun driver ready at {}", dst.display()));
    }
    // Check bundled resource next to executable first
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join("wintun.dll"), dir.join("resources").join("wintun.dll")] {
                if cand.exists() {
                    std::fs::copy(&cand, &dst)
                        .map_err(|e| format!("Failed to stage bundled wintun.dll: {}", e))?;
                    return Ok(format!("Installed bundled Wintun driver to {}", dst.display()));
                }
            }
        }
    }
    // Note: Windows release bundles ship signed wintun.dll alongside the app binary; if absent
    // in a local dev build, guide the user clearly where to place signed wintun.dll.
    Err(format!(
        "Signed wintun.dll was not bundled in this build. Download official Wintun (wintun.net) and place wintun.dll at {}",
        dst.display()
    ))
}

pub fn uninstall_tun_prerequisites(runtime_dir: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(runtime_dir.join("tun"));
    Ok(())
}

pub fn spawn_elevated_helper(exe_path: &Path, session_path: &Path) -> Result<(), String> {
    let exe_s = exe_path.to_string_lossy().replace('\'', "''");
    let sess_s = session_path.to_string_lossy().replace('\'', "''");
    let ps = format!(
        "Start-Process -FilePath '{}' -ArgumentList '--tun-helper','{}' -Verb RunAs -WindowStyle Hidden",
        exe_s, sess_s
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
        .map_err(|e| format!("Failed to launch Windows UAC dialog: {}", e))?;
    if !out.status.success() {
        return Err("Windows UAC 관리자 승인이 취소되었거나 실패했습니다.".to_string());
    }
    Ok(())
}
