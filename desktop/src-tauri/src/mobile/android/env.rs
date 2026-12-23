//! Pure-Rust in-app Android environment installer (`platform-tools` + `emulator`).

use super::repo::{self, RepoManifest};
use super::sdk;
use crate::mobile::types::AndroidSdkStatusDto;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

const COMPONENT_PLATFORM_TOOLS: &str = "platform-tools";
const COMPONENT_EMULATOR: &str = "emulator";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvComponentPlan {
    pub id: String,
    pub name: String,
    pub installed: bool,
    pub installed_path: Option<String>,
    pub version: Option<String>,
    pub download_bytes: Option<u64>,
    pub supported: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvSetupPlan {
    pub sdk_root: String,
    pub ready: bool,
    pub can_install: bool,
    pub linux_kvm_missing: bool,
    pub installed_images_count: usize,
    pub components: Vec<EnvComponentPlan>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum EnvProgress {
    License {
        text: String,
    },
    #[serde(rename_all = "camelCase")]
    Progress {
        component_id: String,
        component_name: String,
        phase: String,
        percent: Option<u8>,
        downloaded_bytes: u64,
        total_bytes: u64,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvInstallResult {
    pub sdk_root: String,
    pub installed_components: Vec<String>,
    pub sdk: AndroidSdkStatusDto,
}

fn component_display_name(id: &str) -> &'static str {
    match id {
        COMPONENT_PLATFORM_TOOLS => "Platform-Tools (ADB)",
        COMPONENT_EMULATOR => "Android Emulator",
        _ => "Android SDK Component",
    }
}

fn component_executable_path(sdk_root: &Path, id: &str) -> Option<std::path::PathBuf> {
    match id {
        COMPONENT_PLATFORM_TOOLS => {
            Some(sdk_root.join("platform-tools").join(sdk::exe_name("adb")))
        }
        COMPONENT_EMULATOR => Some(sdk_root.join("emulator").join(sdk::exe_name("emulator"))),
        _ => None,
    }
}

fn build_plan_from_manifest(
    sdk_info: &AndroidSdkStatusDto,
    sdk_root: &Path,
    manifest: Option<&RepoManifest>,
    os: &str,
    arch: &str,
) -> EnvSetupPlan {
    let entries = [
        (COMPONENT_PLATFORM_TOOLS, sdk_info.adb_path.clone()),
        (COMPONENT_EMULATOR, sdk_info.emulator_path.clone()),
    ];
    let mut components = Vec::with_capacity(entries.len());
    for (id, installed_path) in entries {
        let installed = installed_path.is_some();
        let (version, download_bytes, supported) = if installed {
            (None, None, true)
        } else if let Some(m) = manifest {
            if let Some((pkg, ar)) = repo::select_latest_stable(m, id, os, arch) {
                (Some(pkg.revision.display_string()), Some(ar.size), true)
            } else {
                (None, None, false)
            }
        } else {
            (None, None, repo::host_supports_env_setup())
        };
        components.push(EnvComponentPlan {
            id: id.to_owned(),
            name: component_display_name(id).to_owned(),
            installed,
            installed_path,
            version,
            download_bytes,
            supported,
        });
    }
    let ready = components.iter().all(|c| c.installed);
    let can_install = !ready && components.iter().any(|c| !c.installed && c.supported);
    EnvSetupPlan {
        sdk_root: sdk_root.to_string_lossy().into_owned(),
        ready,
        can_install,
        linux_kvm_missing: sdk_info.linux_kvm_missing,
        installed_images_count: sdk_info.installed_images_count,
        components,
    }
}

pub fn inspect_plan() -> Result<EnvSetupPlan, String> {
    let sdk_info = sdk::discover_android_sdk();
    let sdk_root = sdk::preferred_writable_sdk_root();
    if sdk_info.adb_path.is_some() && sdk_info.emulator_path.is_some() {
        return Ok(build_plan_from_manifest(
            &sdk_info,
            &sdk_root,
            None,
            repo::host_repo_os(),
            repo::host_repo_arch(),
        ));
    }
    let manifest = repo::fetch_core_manifest()?;
    Ok(build_plan_from_manifest(
        &sdk_info,
        &sdk_root,
        Some(&manifest),
        repo::host_repo_os(),
        repo::host_repo_arch(),
    ))
}

struct ActiveJob {
    id: String,
    actions: mpsc::Sender<Option<String>>,
    cancelled: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct EnvInstaller(Mutex<Option<ActiveJob>>);

impl EnvInstaller {
    pub fn action(&self, id: &str, license: Option<String>) -> Result<(), String> {
        let active = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let job = active
            .as_ref()
            .filter(|job| job.id == id)
            .ok_or("No matching environment installation.")?;
        if license.is_none() {
            job.cancelled.store(true, Ordering::SeqCst);
        }
        job.actions
            .send(license)
            .map_err(|_| "Environment installation ended.".to_owned())
    }

    pub fn install(
        &self,
        id: String,
        expected_root: &str,
        mut progress: impl FnMut(EnvProgress) -> Result<(), String>,
    ) -> Result<Option<EnvInstallResult>, String> {
        let (actions, input) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let mut active = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_some() {
                return Err("Another Android environment installation is running.".to_owned());
            }
            *active = Some(ActiveJob {
                id,
                actions,
                cancelled: Arc::clone(&cancelled),
            });
        }
        let result = (|| -> Result<Option<EnvInstallResult>, String> {
            let sdk_root = sdk::preferred_writable_sdk_root();
            if sdk_root != Path::new(expected_root) {
                return Err("Android SDK location changed. Refresh the setup plan.".to_owned());
            }
            let sdk_info = sdk::discover_android_sdk();
            let mut missing = Vec::new();
            if sdk_info.adb_path.is_none() {
                missing.push(COMPONENT_PLATFORM_TOOLS);
            }
            if sdk_info.emulator_path.is_none() {
                missing.push(COMPONENT_EMULATOR);
            }
            if missing.is_empty() {
                return Ok(Some(EnvInstallResult {
                    sdk_root: sdk_root.to_string_lossy().into_owned(),
                    installed_components: Vec::new(),
                    sdk: sdk_info,
                }));
            }

            let manifest = repo::fetch_core_manifest()?;
            if cancelled.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let os = repo::host_repo_os();
            let arch = repo::host_repo_arch();

            let mut resolved = Vec::new();
            for comp_id in missing {
                let Some((pkg, ar)) = repo::select_latest_stable(&manifest, comp_id, os, arch)
                else {
                    return Err(format!(
                        "{} is not available for {os}/{arch}.",
                        component_display_name(comp_id)
                    ));
                };
                resolved.push((comp_id, pkg, ar));
            }

            // Prompt once per unaccepted required license before writing or downloading.
            let mut checked_licenses = HashSet::new();
            for (_, pkg, _) in &resolved {
                let Some(ref license_id) = pkg.license_id else {
                    continue;
                };
                if !checked_licenses.insert(license_id.clone()) {
                    continue;
                }
                let raw = manifest
                    .licenses
                    .get(license_id)
                    .ok_or_else(|| format!("License '{license_id}' missing from SDK manifest."))?;
                let hash = repo::aosp_license_hash(raw);
                if repo::is_license_accepted(&sdk_root, license_id, &hash) {
                    continue;
                }
                let prompt_text = repo::format_license_prompt(license_id, raw);
                progress(EnvProgress::License {
                    text: prompt_text.clone(),
                })?;
                let reply = input
                    .recv()
                    .map_err(|_| "License prompt channel closed.".to_owned())?;
                let Some(accepted) = reply else {
                    return Ok(None);
                };
                if accepted != prompt_text {
                    return Err("The Android SDK license prompt changed. Please retry.".to_owned());
                }
                repo::record_license_acceptance(&sdk_root, license_id, &hash)?;
            }

            if cancelled.load(Ordering::SeqCst) {
                return Ok(None);
            }

            let temp_dir = repo::ensure_sdk_layout(&sdk_root)?;
            let mut installed_components = Vec::new();
            let is_cancelled = || cancelled.load(Ordering::SeqCst);

            for (comp_id, _pkg, ar) in resolved {
                if is_cancelled() {
                    return Ok(None);
                }
                let comp_name = component_display_name(comp_id).to_owned();
                let zip_path = temp_dir.join(format!("{comp_id}-{}.zip", std::process::id()));
                let mut stream_err: Option<String> = None;

                progress(EnvProgress::Progress {
                    component_id: comp_id.to_owned(),
                    component_name: comp_name.clone(),
                    phase: "downloading".to_owned(),
                    percent: Some(0),
                    downloaded_bytes: 0,
                    total_bytes: ar.size,
                })?;

                let downloaded = repo::download_verified_zip(
                    &ar.url,
                    &ar.sha1,
                    ar.size,
                    &zip_path,
                    &is_cancelled,
                    |done, total| {
                        if stream_err.is_some() {
                            return;
                        }
                        let pct = (total > 0).then(|| ((done.saturating_mul(100)) / total).min(100) as u8);
                        if let Err(e) = progress(EnvProgress::Progress {
                            component_id: comp_id.to_owned(),
                            component_name: comp_name.clone(),
                            phase: "downloading".to_owned(),
                            percent: pct,
                            downloaded_bytes: done,
                            total_bytes: total,
                        }) {
                            stream_err = Some(e);
                            cancelled.store(true, Ordering::SeqCst);
                        }
                    },
                );
                if let Some(e) = stream_err {
                    let _ = fs::remove_file(&zip_path);
                    return Err(e);
                }
                let ok = downloaded?;
                if !ok {
                    return Ok(None);
                }

                progress(EnvProgress::Progress {
                    component_id: comp_id.to_owned(),
                    component_name: comp_name.clone(),
                    phase: "verifying".to_owned(),
                    percent: Some(100),
                    downloaded_bytes: ar.size,
                    total_bytes: ar.size,
                })?;

                if !install_component_zip(
                    comp_id,
                    &zip_path,
                    &sdk_root,
                    &temp_dir,
                    &is_cancelled,
                    |pct| {
                        let _ = progress(EnvProgress::Progress {
                            component_id: comp_id.to_owned(),
                            component_name: comp_name.clone(),
                            phase: "extracting".to_owned(),
                            percent: Some(pct),
                            downloaded_bytes: ar.size,
                            total_bytes: ar.size,
                        });
                    },
                )? {
                    return Ok(None);
                }
                installed_components.push(comp_id.to_owned());
            }

            Ok(Some(EnvInstallResult {
                sdk_root: sdk_root.to_string_lossy().into_owned(),
                installed_components,
                sdk: sdk::discover_android_sdk(),
            }))
        })();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        result
    }
}

fn install_component_zip(
    comp_id: &str,
    zip_path: &Path,
    sdk_root: &Path,
    temp_dir: &Path,
    is_cancelled: &dyn Fn() -> bool,
    on_progress: impl FnMut(u8),
) -> Result<bool, String> {
    let target_dir = sdk_root.join(comp_id);
    let extract_res =
        repo::extract_zip_atomically(zip_path, &target_dir, temp_dir, is_cancelled, on_progress);
    let _ = fs::remove_file(zip_path);
    if !extract_res? {
        return Ok(false);
    }
    if let Some(exe) = component_executable_path(sdk_root, comp_id) {
        if !sdk::is_executable(&exe) {
            return Err(format!(
                "Installed {comp_id}, but executable was not found at '{}'.",
                exe.display()
            ));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    #[test]
    fn plan_reports_ready_when_both_tools_exist() {
        let sdk = AndroidSdkStatusDto {
            adb_path: Some("/sdk/platform-tools/adb".to_owned()),
            emulator_path: Some("/sdk/emulator/emulator".to_owned()),
            ..Default::default()
        };
        let plan = build_plan_from_manifest(&sdk, Path::new("/sdk"), None, "macosx", "aarch64");
        assert!(plan.ready);
        assert!(!plan.can_install);
        assert!(plan.components.iter().all(|c| c.installed));
    }

    #[test]
    fn installs_fixture_platform_tools_zip_and_verifies_executable() {
        let tmp = tempfile::tempdir().unwrap();
        let sdk_root = tmp.path();
        let temp_dir = repo::ensure_sdk_layout(sdk_root).unwrap();
        let zip_path = temp_dir.join("platform-tools.zip");
        {
            let file = fs::File::create(&zip_path).unwrap();
            let mut zip = ZipWriter::new(file);
            let opts = SimpleFileOptions::default().unix_permissions(0o755);
            zip.start_file(format!("platform-tools/{}", sdk::exe_name("adb")), opts)
                .unwrap();
            zip.write_all(b"stub-adb").unwrap();
            zip.finish().unwrap();
        }
        let ok = install_component_zip(
            COMPONENT_PLATFORM_TOOLS,
            &zip_path,
            sdk_root,
            &temp_dir,
            &|| false,
            |_| {},
        )
        .unwrap();
        assert!(ok);
        assert!(sdk::is_executable(
            &sdk_root.join("platform-tools").join(sdk::exe_name("adb"))
        ));
        assert!(sdk_root.join("platforms").is_dir());
    }

    #[test]
    fn builds_cross_platform_env_plans_for_windows_and_linux() {
        let xml = r#"<sdk-repository>
          <remotePackage path="platform-tools">
            <revision><major>37</major><minor>0</minor><micro>3</micro></revision>
            <display-name>Android SDK Platform-Tools</display-name>
            <channelRef ref="channel-0"/>
            <archives>
              <archive>
                <complete><size>8000000</size><checksum type="sha1">1111111111111111111111111111111111111111</checksum><url>pt-win.zip</url></complete>
                <host-os>windows</host-os>
              </archive>
              <archive>
                <complete><size>9000000</size><checksum type="sha1">2222222222222222222222222222222222222222</checksum><url>pt-lin.zip</url></complete>
                <host-os>linux</host-os>
              </archive>
            </archives>
          </remotePackage>
          <remotePackage path="emulator">
            <revision><major>37</major><minor>3</minor><micro>10</micro></revision>
            <display-name>Android Emulator</display-name>
            <channelRef ref="channel-0"/>
            <archives>
              <archive>
                <complete><size>450000000</size><checksum type="sha1">3333333333333333333333333333333333333333</checksum><url>emu-win.zip</url></complete>
                <host-os>windows</host-os><host-arch>x64</host-arch>
              </archive>
              <archive>
                <complete><size>350000000</size><checksum type="sha1">4444444444444444444444444444444444444444</checksum><url>emu-lin.zip</url></complete>
                <host-os>linux</host-os><host-arch>x64</host-arch>
              </archive>
            </archives>
          </remotePackage>
        </sdk-repository>"#;
        let manifest = repo::parse_manifest(xml, repo::REPO_BASE_URL).unwrap();

        let empty_sdk = AndroidSdkStatusDto::default();
        for (os, arch, pt_size, emu_size) in [
            ("windows", "x64", 8_000_000u64, 450_000_000u64),
            ("linux", "x64", 9_000_000u64, 350_000_000u64),
        ] {
            let plan = build_plan_from_manifest(&empty_sdk, Path::new("/sdk"), Some(&manifest), os, arch);
            assert!(!plan.ready);
            assert!(plan.can_install);
            assert_eq!(plan.components.len(), 2);
            assert_eq!(plan.components[0].download_bytes, Some(pt_size));
            assert_eq!(plan.components[0].version.as_deref(), Some("37.0.3"));
            assert_eq!(plan.components[1].download_bytes, Some(emu_size));
            assert_eq!(plan.components[1].version.as_deref(), Some("37.3.10"));
            assert!(plan.components.iter().all(|c| !c.installed && c.supported));
        }

        // Unsupported host architecture should mark emulator unsupported rather than panicking.
        let arm_linux = build_plan_from_manifest(&empty_sdk, Path::new("/sdk"), Some(&manifest), "linux", "aarch64");
        assert!(!arm_linux.ready);
        assert!(arm_linux.components[0].supported);
        assert!(!arm_linux.components[1].supported);
    }

    #[test]
    #[ignore = "Downloads and executes real platform-tools and emulator from dl.google.com into a temp SDK dir"]
    fn live_downloads_extracts_and_runs_platform_tools_and_emulator() {
        let tmp = tempfile::tempdir().unwrap();
        let sdk_root = tmp.path();
        let temp_dir = repo::ensure_sdk_layout(sdk_root).unwrap();
        let manifest = repo::fetch_core_manifest().unwrap();
        let os = repo::host_repo_os();
        let arch = repo::host_repo_arch();

        for comp_id in [COMPONENT_PLATFORM_TOOLS, COMPONENT_EMULATOR] {
            let (pkg, ar) = repo::select_latest_stable(&manifest, comp_id, os, arch)
                .unwrap_or_else(|| panic!("missing {comp_id} archive for {os}/{arch}"));
            let zip_path = temp_dir.join(format!("{comp_id}.zip"));
            let mut saw_progress = false;
            let ok = repo::download_verified_zip(
                &ar.url,
                &ar.sha1,
                ar.size,
                &zip_path,
                &|| false,
                |done, total| {
                    if done > 0 && total > 0 {
                        saw_progress = true;
                    }
                },
            )
            .unwrap();
            assert!(ok, "download returned cancelled for {comp_id}");
            assert!(saw_progress, "no download progress emitted for {comp_id}");

            let extracted = install_component_zip(
                comp_id,
                &zip_path,
                sdk_root,
                &temp_dir,
                &|| false,
                |_| {},
            )
            .unwrap();
            assert!(extracted, "extract returned cancelled for {comp_id}");
            eprintln!(
                "installed {comp_id} {} ({} bytes) on {os}/{arch}",
                pkg.revision.display_string(),
                ar.size
            );
        }

        let adb = component_executable_path(sdk_root, COMPONENT_PLATFORM_TOOLS).unwrap();
        let emu = component_executable_path(sdk_root, COMPONENT_EMULATOR).unwrap();
        assert!(sdk::is_executable(&adb));
        assert!(sdk::is_executable(&emu));

        let adb_out = super::super::adb::run_command_with_timeout(
            &adb.to_string_lossy(),
            &["version"],
            std::time::Duration::from_secs(15),
            65536,
        )
        .unwrap();
        assert!(adb_out.success(), "adb version failed: {}", adb_out.stderr_lossy());
        eprintln!("adb version:\n{}", adb_out.stdout_lossy().trim());

        let emu_out = super::super::adb::run_command_with_timeout(
            &emu.to_string_lossy(),
            &["-version"],
            std::time::Duration::from_secs(15),
            65536,
        )
        .unwrap();
        assert!(emu_out.success(), "emulator -version failed: {}", emu_out.stderr_lossy());
        eprintln!("emulator -version:\n{}", emu_out.stdout_lossy().trim());
    }
}
