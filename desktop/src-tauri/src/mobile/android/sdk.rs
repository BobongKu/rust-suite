//! Cross-platform Android SDK, emulator, AVD home, Java, LLDB, and eBPF agent discovery.

use super::super::types::AndroidSdkStatusDto;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
            name.to_string(),
        ]
    } else {
        vec![name.to_string()]
    };
    for dir in std::env::split_paths(&path_var) {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

pub fn user_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(p);
        }
    }
    if let Some(p) = std::env::var_os("HOME") {
        return PathBuf::from(p);
    }
    PathBuf::from(".")
}

pub fn ebpf_agent_dir() -> PathBuf {
    user_home_dir()
        .join(".rustsuite")
        .join("mobile")
        .join("agents")
}

/// Shared eBPF agent resolver used by BOTH SDK status reporting and probe attach.
pub fn find_ebpf_agent_for_abi(abi: Option<&str>) -> Option<(PathBuf, bool)> {
    let dir = ebpf_agent_dir();
    let mut candidates = Vec::new();
    if let Some(a) = abi {
        candidates.push((dir.join(format!("rustsuite-ebpf-{a}")), false));
        candidates.push((dir.join(format!("ecapture-{a}")), true));
    }
    candidates.push((dir.join("rustsuite-ebpf"), false));
    candidates.push((dir.join("ecapture"), true));
    candidates.into_iter().find(|(p, _)| p.is_file())
}

/// Resolves Android AVD home honoring `ANDROID_AVD_HOME`, `ANDROID_EMULATOR_HOME`,
/// `ANDROID_USER_HOME`, and finally `~/.android/avd`.
pub fn resolve_avd_home() -> PathBuf {
    if let Some(p) = std::env::var_os("ANDROID_AVD_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("ANDROID_EMULATOR_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(p).join("avd");
    }
    if let Some(p) = std::env::var_os("ANDROID_USER_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(p).join("avd");
    }
    user_home_dir().join(".android").join("avd")
}

/// Returns all existing candidate Android SDK roots (deduplicated by canonical path),
/// supporting split Homebrew + Android Studio SDK layouts.
pub fn list_candidate_sdk_roots() -> Vec<PathBuf> {
    let mut raw: Vec<PathBuf> = Vec::new();
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            raw.push(PathBuf::from(val));
        }
    }
    let home = user_home_dir();
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            raw.push(PathBuf::from(local).join("Android").join("Sdk"));
        }
    }
    raw.push(home.join("Library").join("Android").join("sdk"));
    raw.push(PathBuf::from("/opt/homebrew/share/android-commandlinetools"));
    raw.push(PathBuf::from("/usr/local/share/android-commandlinetools"));
    raw.push(home.join("Android").join("Sdk"));
    raw.push(home.join("Android").join("sdk"));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in raw {
        if p.is_dir() {
            let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen.insert(key) {
                out.push(p);
            }
        }
    }
    out
}

#[allow(dead_code)]
pub fn detect_sdk_root() -> Option<PathBuf> {
    list_candidate_sdk_roots().into_iter().next()
}

fn find_under_sdk_roots(roots: &[PathBuf], rels: &[&str]) -> Option<PathBuf> {
    for root in roots {
        for rel in rels {
            let p = root.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn find_cmdline_tool(roots: &[PathBuf], base_name: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path(base_name) {
        return Some(p);
    }
    let name = if cfg!(windows) {
        format!("{base_name}.bat")
    } else {
        base_name.to_string()
    };
    for root in roots {
        let latest = root
            .join("cmdline-tools")
            .join("latest")
            .join("bin")
            .join(&name);
        if latest.is_file() {
            return Some(latest);
        }
        let cmdline_dir = root.join("cmdline-tools");
        if let Ok(entries) = fs::read_dir(cmdline_dir) {
            for entry in entries.flatten() {
                let cand = entry.path().join("bin").join(&name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

pub fn detect_java_available() -> bool {
    if let Some(java_home) = std::env::var_os("JAVA_HOME").filter(|v| !v.is_empty()) {
        let bin = PathBuf::from(java_home).join("bin").join(exe_name("java"));
        if bin.is_file() {
            return true;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/libexec/java_home").output() {
            if out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty() {
                return true;
            }
        }
        let studio_jbr = Path::new("/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin/java");
        if studio_jbr.is_file() {
            return true;
        }
        for brew in ["/opt/homebrew/opt/openjdk/bin/java", "/usr/local/opt/openjdk/bin/java"] {
            if Path::new(brew).is_file() {
                return true;
            }
        }
    }
    if let Some(java_bin) = find_in_path("java") {
        if let Ok(out) = Command::new(java_bin).arg("-version").output() {
            if out.status.success() {
                return true;
            }
        }
    }
    false
}

pub fn list_available_ebpf_agents(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if lower.contains("ecapture") || lower.contains("ebpf") || lower.contains("uprobe")
                {
                    out.push(name.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

pub fn discover_android_sdk() -> AndroidSdkStatusDto {
    let roots = list_candidate_sdk_roots();
    let sdk_root = roots.first().cloned();
    let avd_home = resolve_avd_home();
    let adb_exe = exe_name("adb");
    let emu_exe = exe_name("emulator");

    let adb_path = find_in_path("adb")
        .or_else(|| find_under_sdk_roots(&roots, &[&format!("platform-tools/{adb_exe}")]));
    let emulator_path = find_in_path("emulator")
        .or_else(|| find_under_sdk_roots(&roots, &[&format!("emulator/{emu_exe}")]));
    let avdmanager_path = find_cmdline_tool(&roots, "avdmanager");
    let sdkmanager_path = find_cmdline_tool(&roots, "sdkmanager");
    let java_available = detect_java_available();
    let lldb_path = find_in_path("lldb");
    let agent_dir = ebpf_agent_dir();
    let available_ebpf_agents = list_available_ebpf_agents(&agent_dir);

    let installed_images = super::avd::list_installed_system_images_in_roots(&roots);
    let installed_images_count = installed_images.len();
    let can_create_avd = emulator_path.is_some() && installed_images_count > 0;
    let can_download_images = sdkmanager_path.is_some() && java_available;

    let mut warnings = Vec::new();
    if adb_path.is_none() {
        warnings.push("adb was not found in PATH or Android SDK platform-tools.".to_string());
    }
    if emulator_path.is_none() {
        warnings.push("Android emulator binary was not found.".to_string());
    }
    if installed_images_count == 0 {
        warnings.push("No installed Android system images found across SDK roots.".to_string());
    }
    if !java_available && sdkmanager_path.is_some() {
        warnings.push("Java Runtime not found; remote image download via sdkmanager is unavailable (local AVD creation from installed images still works).".to_string());
    }
    if available_ebpf_agents.is_empty() {
        warnings.push(format!(
            "No eBPF agent binary found in {}.",
            agent_dir.display()
        ));
    }

    let ready = adb_path.is_some();

    AndroidSdkStatusDto {
        adb_path: adb_path.map(|p| p.to_string_lossy().to_string()),
        emulator_path: emulator_path.map(|p| p.to_string_lossy().to_string()),
        avdmanager_path: avdmanager_path.map(|p| p.to_string_lossy().to_string()),
        sdkmanager_path: sdkmanager_path.map(|p| p.to_string_lossy().to_string()),
        sdk_root: sdk_root.map(|p| p.to_string_lossy().to_string()),
        sdk_roots: roots
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        avd_home: avd_home.to_string_lossy().to_string(),
        lldb_path: lldb_path.map(|p| p.to_string_lossy().to_string()),
        ebpf_agent_dir: agent_dir.to_string_lossy().to_string(),
        available_ebpf_agents,
        java_available,
        can_create_avd,
        can_download_images,
        installed_images_count,
        ready,
        warnings,
    }
}
