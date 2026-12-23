//! Cross-platform Android SDK, emulator, AVD home, Java, LLDB, and eBPF agent discovery.

use super::super::types::AndroidSdkStatusDto;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

pub(super) fn is_executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file()
}

// std::fs::canonicalize may return Windows verbatim paths (\\?\C:\...).
// Keep those for filesystem checks, but use ordinary paths in SDK tools and AVD files.
pub(super) fn tool_path(path: &Path) -> &Path {
    #[cfg(windows)]
    return dunce::simplified(path);
    #[cfg(not(windows))]
    path
}

fn find_tool(dir: &Path, name: &str) -> Option<PathBuf> {
    let path = dir.join(name);
    #[cfg(windows)]
    {
        ["exe", "cmd", "bat"]
            .into_iter()
            .map(|ext| path.with_extension(ext))
            .find(|p| is_executable(p))
    }
    #[cfg(not(windows))]
    is_executable(&path).then_some(path)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .find_map(|dir| find_tool(&dir, name))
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
    raw.push(user_sdk_dir());
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Local"));
        raw.push(local.join("Android").join("Sdk"));
        if let Some(base) = std::env::var_os("ProgramFiles(x86)").filter(|v| !v.is_empty()) {
            raw.push(PathBuf::from(base).join("Android").join("android-sdk"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        raw.push(home.join("Library/Android/sdk"));
        raw.push(PathBuf::from(
            "/opt/homebrew/share/android-commandlinetools",
        ));
        raw.push(PathBuf::from("/usr/local/share/android-commandlinetools"));
    }
    raw.push(home.join("Android").join("Sdk"));
    raw.push(home.join("Android").join("sdk"));
    #[cfg(target_os = "linux")]
    {
        let data = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        raw.push(data.join("android-sdk"));
        raw.push(PathBuf::from("/opt/android-sdk"));
        raw.push(PathBuf::from("/usr/local/android-sdk"));
        raw.push(PathBuf::from("/usr/lib/android-sdk"));
    }
    // Custom SDKs sometimes only expose platform-tools or emulator via PATH.
    for (name, subdir) in [("adb", "platform-tools"), ("emulator", "emulator")] {
        if let Some(root) = find_in_path(name).and_then(|p| sdk_root_from_tool(&p, subdir)) {
            raw.push(root);
        }
    }
    existing_sdk_roots(raw)
}

fn sdk_root_from_tool(path: &Path, subdir: &str) -> Option<PathBuf> {
    let absolute = fs::canonicalize(path).ok()?;
    let parent = tool_path(&absolute).parent()?;
    if !parent.file_name()?.eq_ignore_ascii_case(subdir) {
        return None;
    }
    Some(parent.parent()?.to_owned())
}

fn existing_sdk_roots(raw: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in raw {
        if p.is_dir() {
            let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen.insert(key) {
                out.push(tool_path(&p).to_owned());
            }
        }
    }
    out
}

#[allow(dead_code)]
pub fn detect_sdk_root() -> Option<PathBuf> {
    list_candidate_sdk_roots().into_iter().next()
}

fn find_sdk_tool(roots: &[PathBuf], dir: &str, name: &str) -> Option<PathBuf> {
    roots
        .iter()
        .map(|root| root.join(dir).join(exe_name(name)))
        .find(|p| is_executable(p))
        .or_else(|| find_in_path(name))
}

pub(super) fn user_sdk_dir() -> PathBuf {
    user_home_dir()
        .join(".rustsuite")
        .join("mobile")
        .join("android-sdk")
}

pub fn preferred_writable_sdk_root() -> PathBuf {
    list_candidate_sdk_roots()
        .into_iter()
        .find(|root| tempfile::tempfile_in(root).is_ok())
        .unwrap_or_else(user_sdk_dir)
}

pub(super) fn find_cmdline_tool(roots: &[PathBuf], name: &str) -> Option<PathBuf> {
    for root in roots {
        let dir = root.join("cmdline-tools");
        if let Some(tool) = find_tool(&dir.join("latest").join("bin"), name) {
            return Some(tool);
        }
        if let Ok(entries) = fs::read_dir(dir) {
            // Directory iteration order varies by filesystem. Compare versions numerically.
            let best = entries
                .flatten()
                .filter_map(|entry| {
                    let tool = find_tool(&entry.path().join("bin"), name)?;
                    let version: Vec<_> = entry
                        .file_name()
                        .to_string_lossy()
                        .split('.')
                        .map_while(|part| part.parse::<u32>().ok())
                        .collect();
                    Some((version, tool))
                })
                .max();
            if let Some((_, tool)) = best {
                return Some(tool);
            }
        }
    }
    find_in_path(name)
}

pub(super) fn java_binary() -> Option<PathBuf> {
    if let Some(java_home) = std::env::var_os("JAVA_HOME").filter(|v| !v.is_empty()) {
        let bin = PathBuf::from(java_home).join("bin").join(exe_name("java"));
        if is_executable(&bin) {
            return Some(bin);
        }
    }
    #[cfg(windows)]
    for base in ["ProgramFiles", "LOCALAPPDATA"] {
        if let Some(dir) = std::env::var_os(base).filter(|v| !v.is_empty()) {
            let bin = PathBuf::from(dir)
                .join("Android")
                .join("Android Studio")
                .join("jbr")
                .join("bin")
                .join("java.exe");
            if is_executable(&bin) {
                return Some(bin);
            }
        }
    }
    #[cfg(target_os = "linux")]
    for bin in [
        "/opt/android-studio/jbr/bin/java",
        "/usr/local/android-studio/jbr/bin/java",
        "/snap/android-studio/current/jbr/bin/java",
    ] {
        if is_executable(Path::new(bin)) {
            return Some(PathBuf::from(bin));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = super::sdk_command("/usr/libexec/java_home").output() {
            let bin = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()).join("bin/java");
            if out.status.success() && is_executable(&bin) {
                return Some(bin);
            }
        }
        let studio_jbr =
            Path::new("/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin/java");
        if is_executable(studio_jbr) {
            return Some(studio_jbr.to_owned());
        }
        for brew in [
            "/opt/homebrew/opt/openjdk/bin/java",
            "/usr/local/opt/openjdk/bin/java",
        ] {
            if is_executable(Path::new(brew)) {
                return Some(PathBuf::from(brew));
            }
        }
    }
    find_in_path("java").filter(|java| {
        super::adb::run_command_with_timeout(
            &java.to_string_lossy(),
            &["-version"],
            std::time::Duration::from_secs(3),
            4096,
        )
        .is_ok_and(|out| out.success())
    })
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
    let adb_path = find_sdk_tool(&roots, "platform-tools", "adb");
    let emulator_path = find_sdk_tool(&roots, "emulator", "emulator");
    let avdmanager_path = find_cmdline_tool(&roots, "avdmanager");
    let sdkmanager_path = find_cmdline_tool(&roots, "sdkmanager");
    let java_available = java_binary().is_some();
    let lldb_path = find_in_path("lldb");
    let agent_dir = ebpf_agent_dir();
    let available_ebpf_agents = list_available_ebpf_agents(&agent_dir);

    let installed_images = super::avd::list_installed_system_images_in_roots(&roots);
    let installed_images_count = installed_images.len();
    let has_compatible_image = installed_images.iter().any(|image| image.host_compatible);
    let can_create_avd = emulator_path.is_some() && has_compatible_image;
    let host = super::avd::host_arch();
    let can_download_images = super::avd::abi_rank(host, "arm64-v8a") > 0
        || super::avd::abi_rank(host, "x86_64") > 0
        || super::avd::abi_rank(host, "x86") > 0;
    let can_setup_env = super::repo::host_supports_env_setup();

    let mut warnings = Vec::new();
    if adb_path.is_none() {
        warnings.push("adb was not found in PATH or Android SDK platform-tools.".to_string());
    }
    if emulator_path.is_none() {
        warnings.push("Android emulator binary was not found.".to_string());
    }
    if installed_images_count == 0 {
        warnings.push("No installed Android system images found across SDK roots.".to_string());
    } else if !has_compatible_image {
        warnings.push("No installed Android system image matches the host CPU.".to_string());
    }
    if available_ebpf_agents.is_empty() {
        warnings.push(format!(
            "No eBPF agent binary found in {}.",
            agent_dir.display()
        ));
    }

    let ready = adb_path.is_some();

    AndroidSdkStatusDto {
        linux_kvm_missing: cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && !Path::new("/dev/kvm").exists(),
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
        can_setup_env,
        installed_images_count,
        ready,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_tool(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"stub").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(!is_executable(path));
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn resolves_custom_sdk_from_platform_tools_and_deduplicates_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Android SDK");
        let adb = root.join("platform-tools").join(exe_name("adb"));
        create_tool(&adb);
        let from_path = sdk_root_from_tool(&adb, "platform-tools").unwrap();
        assert_eq!(sdk_root_from_tool(&adb, "emulator"), None);
        let roots = existing_sdk_roots(vec![root.clone(), root.join("missing"), from_path]);
        assert_eq!(roots, [root]);
        assert_eq!(find_sdk_tool(&roots, "platform-tools", "adb"), Some(adb));
    }

    #[test]
    fn prefers_latest_then_highest_installed_cmdline_tools_version() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = [tmp.path().to_owned()];
        let name = if cfg!(windows) {
            "sdkmanager.bat"
        } else {
            "sdkmanager"
        };
        let install = |version: &str| {
            let bin = tmp.path().join("cmdline-tools").join(version).join("bin");
            let tool = bin.join(name);
            create_tool(&tool);
            #[cfg(windows)]
            fs::write(bin.join("sdkmanager"), b"Unix script").unwrap();
            tool
        };
        let highest = install("13.0");
        install("9.0");
        assert_eq!(find_cmdline_tool(&roots, "sdkmanager"), Some(highest));
        let latest = install("latest");
        assert_eq!(find_cmdline_tool(&roots, "sdkmanager"), Some(latest));
    }

    #[test]
    #[ignore = "Requires locally installed Android SDK tools"]
    fn installed_sdk_can_run_adb_and_list_avds() {
        let sdk = discover_android_sdk();
        let adb = sdk.adb_path.expect("adb");
        let emu = sdk.emulator_path.expect("emulator");
        let root = sdk.sdk_root.expect("SDK root");
        eprintln!("SDK {root}, adb {adb}, emulator {emu}");
        for (binary, arg) in [(&adb, "version"), (&emu, "-list-avds")] {
            let out = super::super::adb::run_command_with_timeout(
                binary,
                &[arg],
                std::time::Duration::from_secs(10),
                65536,
            )
            .unwrap();
            assert!(out.success(), "{}", out.stderr_lossy());
        }
    }
}
