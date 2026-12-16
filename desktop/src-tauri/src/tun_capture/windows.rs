//! Windows `Wintun` (`wintun.dll`) adapter + Split Route + UAC elevation driver.

use std::path::Path;
use std::process::{Child, Command};

use rustsuite_core::core::outbound_bind::OutboundInterface;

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
    "Windows Wintun TUN 캡처는 이 빌드에서 아직 지원되지 않습니다. Windows에서는 System Proxy, Proxy Terminal 또는 TCP 리스너(SOCKS5/Port Forward)를 사용하세요."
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

pub fn spawn_elevated_helper(
    exe_path: &Path,
    session_path: &Path,
) -> Result<Option<Child>, String> {
    // Pass paths out-of-band via environment variables (avoiding PowerShell string interpolation)
    // and wrap the session path argument in embedded double quotes so spaces in paths are preserved.
    let ps = r#"$exe = $env:RS_TUN_EXE; $sess = $env:RS_TUN_SESSION -replace '"', '\"'; Start-Process -FilePath $exe -ArgumentList ('--tun-helper', "`"$sess`"") -Verb RunAs -WindowStyle Hidden"#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .env("RS_TUN_EXE", exe_path)
        .env("RS_TUN_SESSION", session_path)
        .output()
        .map_err(|e| format!("Failed to launch Windows UAC dialog: {}", e))?;
    if !out.status.success() {
        return Err("Windows UAC 관리자 승인이 취소되었거나 실패했습니다.".to_string());
    }
    Ok(None)
}
