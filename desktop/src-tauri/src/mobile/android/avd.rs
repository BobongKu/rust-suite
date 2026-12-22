//! Android Virtual Device (AVD) offline system-image discovery, pure-Rust transactional
//! creation/deletion (zero Java requirement), launching, and shutdown.

use super::adb;
use super::sdk;
use super::super::types::{
    validate_adb_serial, validate_avd_name, MobileCreateAvdRequest, MobileCreateAvdResultDto,
    MobileHardwareProfileDto, MobileLaunchRequest, MobileLaunchResultDto, MobileSystemImageDto,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn list_hardware_profiles() -> Vec<MobileHardwareProfileDto> {
    vec![
        MobileHardwareProfileDto {
            id: "pixel_8".to_string(),
            name: "Pixel 8".to_string(),
            manufacturer: "Google".to_string(),
            width: 1080,
            height: 2400,
            density: 420,
            ram_mb: 4096,
            data_partition_gb: 8,
        },
        MobileHardwareProfileDto {
            id: "pixel_7".to_string(),
            name: "Pixel 7".to_string(),
            manufacturer: "Google".to_string(),
            width: 1080,
            height: 2400,
            density: 420,
            ram_mb: 3072,
            data_partition_gb: 8,
        },
        MobileHardwareProfileDto {
            id: "pixel_6".to_string(),
            name: "Pixel 6".to_string(),
            manufacturer: "Google".to_string(),
            width: 1080,
            height: 2400,
            density: 411,
            ram_mb: 3072,
            data_partition_gb: 8,
        },
        MobileHardwareProfileDto {
            id: "medium_phone".to_string(),
            name: "Medium Phone".to_string(),
            manufacturer: "Generic".to_string(),
            width: 1080,
            height: 2400,
            density: 420,
            ram_mb: 2048,
            data_partition_gb: 6,
        },
    ]
}

fn parse_source_properties(text: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn abi_host_compatible(abi: &str) -> bool {
    let lower = abi.to_ascii_lowercase();
    if cfg!(target_arch = "aarch64") {
        lower == "arm64-v8a"
    } else if cfg!(target_arch = "x86_64") {
        lower == "x86_64" || lower == "x86"
    } else {
        true
    }
}

fn abi_to_cpu_arch(abi: &str) -> &'static str {
    match abi.to_ascii_lowercase().as_str() {
        "arm64-v8a" => "arm64",
        "armeabi-v7a" => "arm",
        "x86_64" => "x86_64",
        _ => "x86",
    }
}

/// Scans all supplied SDK roots for installed Android system images without invoking Java.
/// Note: Intentionally does NOT require top-level `userdata.img` because modern Homebrew API 35
/// ARM64 images ship without it and boot cleanly.
pub fn list_installed_system_images_in_roots(roots: &[PathBuf]) -> Vec<MobileSystemImageDto> {
    let mut images = Vec::new();
    for root in roots {
        let sys_dir = root.join("system-images");
        let Ok(api_entries) = fs::read_dir(&sys_dir) else {
            continue;
        };
        for api_entry in api_entries.flatten() {
            let api_path = api_entry.path();
            if !api_path.is_dir() {
                continue;
            }
            let api_folder = api_entry.file_name().to_string_lossy().to_string();
            let Ok(tag_entries) = fs::read_dir(&api_path) else {
                continue;
            };
            for tag_entry in tag_entries.flatten() {
                let tag_path = tag_entry.path();
                if !tag_path.is_dir() {
                    continue;
                }
                let tag_folder = tag_entry.file_name().to_string_lossy().to_string();
                let Ok(abi_entries) = fs::read_dir(&tag_path) else {
                    continue;
                };
                for abi_entry in abi_entries.flatten() {
                    let abi_path = abi_entry.path();
                    if !abi_path.is_dir() {
                        continue;
                    }
                    let abi_folder = abi_entry.file_name().to_string_lossy().to_string();
                    let props_path = abi_path.join("source.properties");
                    if !props_path.is_file() {
                        continue;
                    }
                    let has_boot_asset = abi_path.join("system.img").is_file()
                        || abi_path.join("kernel-ranchu").is_file()
                        || abi_path.join("kernel-ranchu-64").is_file();
                    if !has_boot_asset {
                        continue;
                    }
                    let props = fs::read_to_string(&props_path)
                        .map(|t| parse_source_properties(&t))
                        .unwrap_or_default();
                    let api_level = props
                        .get("AndroidVersion.ApiLevel")
                        .and_then(|s| s.parse::<u32>().ok())
                        .or_else(|| {
                            api_folder
                                .strip_prefix("android-")
                                .and_then(|s| s.split('.').next())
                                .and_then(|s| s.parse::<u32>().ok())
                        })
                        .unwrap_or(0);
                    let tag = props
                        .get("SystemImage.TagId")
                        .cloned()
                        .unwrap_or_else(|| tag_folder.clone());
                    let tag_display = props
                        .get("SystemImage.TagDisplay")
                        .cloned()
                        .unwrap_or_else(|| tag.clone());
                    let abi = props
                        .get("SystemImage.Abi")
                        .cloned()
                        .unwrap_or_else(|| abi_folder.clone());
                    let revision = props.get("Pkg.Revision").cloned();
                    let rel_path = format!("system-images/{api_folder}/{tag_folder}/{abi_folder}");
                    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                    let sdk_root_str = canon_root.to_string_lossy().to_string();
                    let id = format!("{rel_path}@{sdk_root_str}");
                    let host_compatible = abi_host_compatible(&abi);
                    let recommended_for_capture =
                        matches!(tag.as_str(), "google_apis" | "default" | "aosp_atd");

                    images.push(MobileSystemImageDto {
                        id,
                        api_level,
                        tag,
                        tag_display,
                        abi,
                        revision,
                        sdk_root: sdk_root_str,
                        rel_path,
                        host_compatible,
                        recommended_for_capture,
                    });
                }
            }
        }
    }

    images.sort_by(|a, b| {
        b.host_compatible
            .cmp(&a.host_compatible)
            .then_with(|| b.recommended_for_capture.cmp(&a.recommended_for_capture))
            .then_with(|| b.api_level.cmp(&a.api_level))
            .then_with(|| a.tag.cmp(&b.tag))
    });
    images
}

pub fn list_installed_system_images() -> Vec<MobileSystemImageDto> {
    let roots = sdk::list_candidate_sdk_roots();
    list_installed_system_images_in_roots(&roots)
}

pub fn list_avds(emulator_path: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(emu) = emulator_path {
        if let Ok(out) = adb::run_command_with_timeout(
            emu,
            &["-list-avds"],
            Duration::from_secs(6),
            64 * 1024,
        ) {
            if out.success() {
                names = out
                    .stdout_lossy()
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter(|l| !l.starts_with("INFO") && !l.starts_with("WARNING"))
                    .map(|l| l.to_string())
                    .collect();
            }
        }
    }

    // Always also scan resolved AVD home (handles ANDROID_AVD_HOME and newly written AVDs).
    let avd_dir = sdk::resolve_avd_home();
    if let Ok(entries) = fs::read_dir(avd_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("ini") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if validate_avd_name(stem).is_ok() {
                        names.push(stem.to_string());
                    }
                }
            }
        }
    }

    names.sort();
    names.dedup();
    names
}

pub fn create_avd_in_home(
    avd_home: &Path,
    available_images: &[MobileSystemImageDto],
    req: &MobileCreateAvdRequest,
) -> Result<MobileCreateAvdResultDto, String> {
    let avd_name = validate_avd_name(&req.name)?;
    let image = available_images
        .iter()
        .find(|img| img.id == req.image_id)
        .ok_or_else(|| "Selected Android system image was not found on disk.".to_string())?;
    let profile = list_hardware_profiles()
        .into_iter()
        .find(|p| p.id == req.profile_id)
        .ok_or_else(|| format!("Unknown hardware profile '{}'.", req.profile_id))?;

    fs::create_dir_all(avd_home)
        .map_err(|e| format!("Failed creating AVD directory '{}': {e}", avd_home.display()))?;

    // Reject case-insensitive duplicates (critical on macOS/Windows filesystems).
    let lower_target = avd_name.to_ascii_lowercase();
    if let Ok(entries) = fs::read_dir(avd_home) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if fname == format!("{lower_target}.ini") || fname == format!("{lower_target}.avd") {
                return Err(format!("An AVD named '{avd_name}' already exists."));
            }
        }
    }

    let ram_mb = req.ram_mb.unwrap_or(profile.ram_mb).clamp(1024, 16384);
    let data_gb = req
        .data_partition_gb
        .unwrap_or(profile.data_partition_gb)
        .clamp(2, 64);
    let cpu_cores = req.cpu_cores.unwrap_or(4).clamp(1, 16);
    let arch = abi_to_cpu_arch(&image.abi);
    let playstore = if image.tag.contains("playstore") {
        "yes"
    } else {
        "no"
    };
    let rel_sysdir = format!("{}/", image.rel_path.trim_end_matches('/'));
    let target = format!("android-{}", image.api_level);

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_dir = avd_home.join(format!(".tmp-{avd_name}-{ts}"));
    let final_dir = avd_home.join(format!("{avd_name}.avd"));
    let final_ini = avd_home.join(format!("{avd_name}.ini"));
    let staging_ini = avd_home.join(format!(".tmp-{avd_name}-{ts}.ini"));

    let config_content = format!(
        "AvdId={avd_name}\n\
PlayStore.enabled={playstore}\n\
abi.type={abi}\n\
avd.ini.displayname={avd_name}\n\
avd.ini.encoding=UTF-8\n\
disk.cachePartition=yes\n\
disk.cachePartition.size=66MB\n\
disk.dataPartition.size={data_gb}G\n\
fastboot.forceChosenSnapshotBoot=no\n\
fastboot.forceColdBoot=no\n\
fastboot.forceFastBoot=yes\n\
hw.accelerometer=yes\n\
hw.arc=false\n\
hw.audioInput=yes\n\
hw.audioOutput=yes\n\
hw.battery=yes\n\
hw.camera.back=emulated\n\
hw.camera.front=none\n\
hw.cpu.arch={arch}\n\
hw.cpu.ncore={cpu_cores}\n\
hw.dPad=no\n\
hw.device.manufacturer={mfr}\n\
hw.device.name={dev_name}\n\
hw.gps=yes\n\
hw.gpu.enabled=yes\n\
hw.gpu.mode=auto\n\
hw.keyboard=yes\n\
hw.lcd.density={density}\n\
hw.lcd.height={height}\n\
hw.lcd.width={width}\n\
hw.mainKeys=no\n\
hw.ramSize={ram_mb}\n\
hw.sdCard=yes\n\
hw.sensors.orientation=yes\n\
hw.sensors.proximity=yes\n\
hw.useext4=yes\n\
image.sysdir.1={rel_sysdir}\n\
rustsuite.sdk_root={sdk_root}\n\
sdcard.size=512M\n\
showDeviceFrame=yes\n\
tag.display={tag_display}\n\
tag.id={tag}\n\
target={target}\n\
vm.heapSize=256M\n",
        abi = image.abi,
        mfr = profile.manufacturer,
        dev_name = profile.id,
        density = profile.density,
        height = profile.height,
        width = profile.width,
        sdk_root = image.sdk_root,
        tag_display = image.tag_display,
        tag = image.tag,
    );

    let ini_content = format!(
        "avd.ini.encoding=UTF-8\n\
path={}\n\
path.rel=avd/{avd_name}.avd\n\
target={target}\n",
        final_dir.to_string_lossy()
    );

    let write_res = (|| -> Result<(), String> {
        fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("Failed creating staging AVD directory: {e}"))?;
        fs::write(staging_dir.join("config.ini"), config_content)
            .map_err(|e| format!("Failed writing AVD config.ini: {e}"))?;
        fs::write(&staging_ini, ini_content)
            .map_err(|e| format!("Failed writing AVD descriptor ini: {e}"))?;
        fs::rename(&staging_dir, &final_dir)
            .map_err(|e| format!("Failed finalizing AVD directory: {e}"))?;
        if let Err(e) = fs::rename(&staging_ini, &final_ini) {
            let _ = fs::remove_dir_all(&final_dir);
            return Err(format!("Failed finalizing AVD descriptor ini: {e}"));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_dir_all(&staging_dir);
        let _ = fs::remove_file(&staging_ini);
        return Err(err);
    }

    Ok(MobileCreateAvdResultDto {
        avd_name: avd_name.clone(),
        device_id: format!("avd:{avd_name}"),
        avd_dir: final_dir.to_string_lossy().to_string(),
        sdk_root: image.sdk_root.clone(),
        image_rel_path: image.rel_path.clone(),
        launched: false,
    })
}

pub fn delete_avd_in_home(avd_home: &Path, avd_name: &str) -> Result<(), String> {
    let valid_name = validate_avd_name(avd_name)?;
    let canon_home = fs::canonicalize(avd_home)
        .map_err(|_| format!("AVD home '{}' does not exist.", avd_home.display()))?;
    let ini_path = avd_home.join(format!("{valid_name}.ini"));
    let dir_path = avd_home.join(format!("{valid_name}.avd"));

    if !ini_path.exists() && !dir_path.exists() {
        return Err(format!("AVD '{valid_name}' was not found."));
    }

    // Refuse deleting symlinks or paths escaping avd_home.
    if dir_path.exists() {
        let meta = fs::symlink_metadata(&dir_path)
            .map_err(|e| format!("Failed inspecting AVD directory: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to delete symlinked AVD directory.".to_string());
        }
        let canon_dir = fs::canonicalize(&dir_path)
            .map_err(|e| format!("Failed resolving AVD directory path: {e}"))?;
        if !canon_dir.starts_with(&canon_home) {
            return Err("Refusing to delete AVD directory outside AVD home.".to_string());
        }
        fs::remove_dir_all(&canon_dir)
            .map_err(|e| format!("Failed deleting AVD directory: {e}"))?;
    }
    if ini_path.exists() {
        let meta = fs::symlink_metadata(&ini_path)
            .map_err(|e| format!("Failed inspecting AVD ini: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to delete symlinked AVD descriptor.".to_string());
        }
        let canon_ini = fs::canonicalize(&ini_path)
            .map_err(|e| format!("Failed resolving AVD descriptor path: {e}"))?;
        if !canon_ini.starts_with(&canon_home) {
            return Err("Refusing to delete AVD descriptor outside AVD home.".to_string());
        }
        fs::remove_file(&canon_ini)
            .map_err(|e| format!("Failed deleting AVD descriptor: {e}"))?;
    }
    Ok(())
}

pub fn launch_avd(
    emulator_path: &str,
    adb_path: Option<&str>,
    req: &MobileLaunchRequest,
    proxy_port: Option<u16>,
) -> Result<(MobileLaunchResultDto, Child), String> {
    let avd_name = validate_avd_name(&req.avd_name)?;
    let before_serials: HashSet<String> = adb_path
        .and_then(|a| adb::list_connected_devices(a).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.serial)
        .collect();

    let mut cmd = Command::new(emulator_path);
    // Note: Do NOT pass `-prop persist.debug.dalvik.vm.jdwp.enabled=1`; Android Emulator 37+
    // rejects non-`qemu.*` properties with a warning and ignores them.
    cmd.arg("-avd").arg(&avd_name).arg("-no-snapshot-load");

    if let Some(sdk_root) = detect_sdk_root_for_avd(&avd_name) {
        cmd.env("ANDROID_SDK_ROOT", &sdk_root);
        cmd.env("ANDROID_HOME", &sdk_root);
    }
    if let Some(port) = proxy_port {
        cmd.arg("-http-proxy")
            .arg(format!("http://127.0.0.1:{port}"));
    } else {
        // Ensure proxy-free TUN launches never silently inherit shell HTTP(S)_PROXY env vars.
        for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            cmd.env_remove(key);
        }
    }
    if req.headless {
        cmd.arg("-no-window")
            .arg("-no-audio")
            .arg("-gpu")
            .arg("swiftshader_indirect");
    }
    if req.writable_system {
        cmd.arg("-writable-system");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn Android emulator '{}': {}", emulator_path, e))?;
    let pid = child.id();
    let mut notes = Vec::new();
    if let Some(port) = proxy_port {
        notes.push(format!("Configured emulator -http-proxy http://127.0.0.1:{port}."));
    }

    let mut detected_serial = None;
    let mut state = "booting".to_string();

    if req.wait_boot {
        if let Some(adb_bin) = adb_path {
            let deadline = Instant::now() + Duration::from_secs(90);
            while Instant::now() < deadline {
                if let Ok(devs) = adb::list_connected_devices(adb_bin) {
                    if detected_serial.is_none() {
                        detected_serial = devs
                            .iter()
                            .find(|d| d.is_emulator && !before_serials.contains(&d.serial))
                            .map(|d| d.serial.clone());
                    }
                    if let Some(ref ser) = detected_serial {
                        if adb::is_boot_completed(adb_bin, ser) {
                            state = "running".to_string();
                            notes.push(format!("Boot completed on {ser}."));
                            break;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(1200));
            }
            if state != "running" {
                notes.push("Timed out waiting for sys.boot_completed=1; emulator may still be booting.".to_string());
            }
        }
    } else {
        notes.push("Emulator spawned asynchronously (waitBoot=false).".to_string());
    }

    let result = MobileLaunchResultDto {
        device_id: detected_serial
            .as_ref()
            .map(|s| format!("adb:{s}"))
            .unwrap_or_else(|| format!("avd:{avd_name}")),
        avd_name,
        pid: Some(pid),
        serial: detected_serial,
        state,
        proxy_port,
        notes,
    };

    Ok((result, child))
}

pub fn detect_sdk_root_for_avd(avd_name: &str) -> Option<PathBuf> {
    let config_path = sdk::resolve_avd_home()
        .join(format!("{avd_name}.avd"))
        .join("config.ini");
    let text = fs::read_to_string(config_path).ok()?;
    let rel = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("image.sysdir.1="))?
        .trim()
        .trim_end_matches('/');

    // Honor explicit SDK root written at creation time (disambiguates split roots).
    if let Some(explicit) = text.lines().find_map(|l| l.trim().strip_prefix("rustsuite.sdk_root=")) {
        let p = PathBuf::from(explicit.trim());
        if !rel.is_empty() && p.join(rel).is_dir() {
            return Some(p);
        }
    }
    if rel.is_empty() {
        return None;
    }

    sdk::list_candidate_sdk_roots()
        .into_iter()
        .find(|r| r.join(rel).is_dir())
}

pub fn stop_emulator(
    adb_path: Option<&str>,
    serial: Option<&str>,
    mut child: Option<Child>,
) -> Result<(), String> {
    let mut adb_ok = false;
    if let (Some(adb_bin), Some(ser)) = (adb_path, serial) {
        if let Ok(valid) = validate_adb_serial(ser) {
            if let Ok(out) = adb::adb_exec(adb_bin, &["-s", &valid, "emu", "kill"], Duration::from_secs(8)) {
                adb_ok = out.success();
            }
        }
    }
    let mut child_ok = false;
    if let Some(ref mut ch) = child {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            if matches!(ch.try_wait(), Ok(Some(_))) {
                child_ok = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !child_ok {
            let _ = ch.kill();
            child_ok = ch.wait().is_ok();
        }
    }
    if !adb_ok && !child_ok && serial.is_some() {
        return Err("Failed stopping Android emulator via both adb emu kill and process termination.".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_system_images_without_requiring_userdata_img() {
        let tmp = crate::project::unique_test_temp_dir("rustsuite-avd-img-scan");
        let img_dir = tmp.join("system-images/android-35/google_apis/arm64-v8a");
        fs::create_dir_all(&img_dir).unwrap();
        fs::write(
            img_dir.join("source.properties"),
            "AndroidVersion.ApiLevel=35\nSystemImage.TagId=google_apis\nSystemImage.TagDisplay=Google APIs\nSystemImage.Abi=arm64-v8a\nPkg.Revision=9\n",
        )
        .unwrap();
        // Only system.img, intentionally NO userdata.img!
        fs::write(img_dir.join("system.img"), b"stub").unwrap();

        let found = list_installed_system_images_in_roots(&[tmp.clone()]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].api_level, 35);
        assert_eq!(found[0].abi, "arm64-v8a");
        assert!(found[0].recommended_for_capture);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn creates_and_deletes_avd_transactionally_with_case_insensitive_dup_check() {
        let tmp = crate::project::unique_test_temp_dir("rustsuite-avd-crud");
        let sdk_root = tmp.join("sdk");
        let avd_home = tmp.join("avd");
        let img_dir = sdk_root.join("system-images/android-35/google_apis/arm64-v8a");
        fs::create_dir_all(&img_dir).unwrap();
        fs::write(
            img_dir.join("source.properties"),
            "AndroidVersion.ApiLevel=35\nSystemImage.TagId=google_apis\nSystemImage.TagDisplay=Google APIs\nSystemImage.Abi=arm64-v8a\n",
        )
        .unwrap();
        fs::write(img_dir.join("system.img"), b"stub").unwrap();

        let imgs = list_installed_system_images_in_roots(&[sdk_root]);
        let req = MobileCreateAvdRequest {
            name: "Test_Pixel_35".to_string(),
            image_id: imgs[0].id.clone(),
            profile_id: "pixel_8".to_string(),
            ram_mb: Some(4096),
            data_partition_gb: Some(8),
            cpu_cores: Some(4),
            launch_after_create: false,
        };
        let created = create_avd_in_home(&avd_home, &imgs, &req).expect("create avd");
        assert_eq!(created.avd_name, "Test_Pixel_35");
        assert!(avd_home.join("Test_Pixel_35.ini").is_file());
        assert!(avd_home.join("Test_Pixel_35.avd/config.ini").is_file());

        // Case-insensitive duplicate rejected
        let mut dup = req.clone();
        dup.name = "test_pixel_35".to_string();
        assert!(create_avd_in_home(&avd_home, &imgs, &dup).is_err());

        // Clean delete removes both descriptor and directory
        delete_avd_in_home(&avd_home, "Test_Pixel_35").expect("delete avd");
        assert!(!avd_home.join("Test_Pixel_35.ini").exists());
        assert!(!avd_home.join("Test_Pixel_35.avd").exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
