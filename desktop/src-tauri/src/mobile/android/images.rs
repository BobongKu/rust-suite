//! Pure-Rust Android system image catalog and interactive installation via Google's
//! official SDK Repository v2-3 manifests (zero Java or sdkmanager required).

use super::{avd, repo, sdk};
use crate::mobile::types::MobileSystemImageDto;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    sdk_root: String,
    images: Vec<Package>,
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    package_id: String,
    api: String,
    tag: String,
    abi: String,
    description: String,
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Progress {
    License { text: String },
    Installing { percent: Option<u8> },
}

fn package(id: &str, host: &str) -> Option<Package> {
    let mut parts = id.strip_prefix("system-images;android-")?.split(';');
    let (api, tag, abi) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || id.len() > 150
        || avd::abi_rank(host, abi) == 0
        || tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || api.split('.').count() > 2
        || !api
            .split('.')
            .all(|s| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(Package {
        package_id: id.to_owned(),
        api: api.to_owned(),
        tag: tag.to_owned(),
        abi: abi.to_owned(),
        description: String::new(),
    })
}

fn sort_packages(images: &mut [Package], host: &str) {
    images.sort_by_cached_key(|i| {
        let version: Vec<_> = i
            .api
            .split('.')
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        (
            std::cmp::Reverse(version),
            std::cmp::Reverse(avd::abi_rank(host, &i.abi)),
            i.tag != "google_apis",
            i.tag.clone(),
        )
    });
}

fn collect_catalog_from_manifests(
    manifests: &[repo::RepoManifest],
    host: &str,
    os: &str,
    arch: &str,
    installed: &[MobileSystemImageDto],
) -> Vec<Package> {
    let installed_ids: HashSet<String> = installed
        .iter()
        .map(|i| i.rel_path.replace('/', ";"))
        .collect();
    let mut by_id: HashMap<String, (repo::Revision, Package)> = HashMap::new();
    for manifest in manifests {
        for pkg in &manifest.packages {
            if pkg.channel != "channel-0" || installed_ids.contains(&pkg.path) {
                continue;
            }
            if repo::select_archive(pkg, os, arch).is_none() {
                continue;
            }
            let Some(mut item) = package(&pkg.path, host) else {
                continue;
            };
            item.description = pkg.display_name.clone();
            match by_id.get(&pkg.path) {
                Some((rev, _)) if *rev >= pkg.revision => {}
                _ => {
                    by_id.insert(pkg.path.clone(), (pkg.revision.clone(), item));
                }
            }
        }
    }
    let mut images: Vec<Package> = by_id.into_values().map(|(_, item)| item).collect();
    sort_packages(&mut images, host);
    images
}

pub fn catalog() -> Result<Catalog, String> {
    let root = sdk::preferred_writable_sdk_root();
    let results: Vec<Result<repo::RepoManifest, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = repo::SYS_IMG_FEEDS
            .iter()
            .map(|(_, url)| scope.spawn(move || repo::fetch_sys_img_manifest(url)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("Catalog worker panicked.".to_owned())))
            .collect()
    });
    let mut manifests = Vec::new();
    let mut first_err = None;
    for res in results {
        match res {
            Ok(m) => manifests.push(m),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if manifests.is_empty() {
        return Err(first_err.unwrap_or_else(|| "Failed loading Android system image catalog.".to_owned()));
    }
    let images = collect_catalog_from_manifests(
        &manifests,
        avd::host_arch(),
        repo::host_repo_os(),
        repo::host_repo_arch(),
        &avd::list_installed_system_images(),
    );
    Ok(Catalog {
        sdk_root: root.to_string_lossy().into_owned(),
        images,
    })
}

fn find_package_manifest(
    package_id: &str,
    tag: &str,
    os: &str,
    arch: &str,
) -> Result<repo::RepoManifest, String> {
    let primary = repo::SYS_IMG_FEEDS
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, url)| *url);
    if let Some(url) = primary {
        let manifest = repo::fetch_sys_img_manifest(url)?;
        if repo::select_latest_stable(&manifest, package_id, os, arch).is_some() {
            return Ok(manifest);
        }
    }
    for (_, url) in repo::SYS_IMG_FEEDS {
        if Some(*url) == primary {
            continue;
        }
        if let Ok(manifest) = repo::fetch_sys_img_manifest(url) {
            if repo::select_latest_stable(&manifest, package_id, os, arch).is_some() {
                return Ok(manifest);
            }
        }
    }
    Err(format!(
        "System image '{package_id}' was not found in the official Android SDK repository."
    ))
}

struct Active {
    id: String,
    actions: mpsc::Sender<Option<String>>,
    cancelled: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct Installer(Mutex<Option<Active>>);

impl Installer {
    pub fn action(&self, id: &str, license: Option<String>) -> Result<(), String> {
        let active = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let job = active
            .as_ref()
            .filter(|job| job.id == id)
            .ok_or("No matching image installation.")?;
        if license.is_none() {
            job.cancelled.store(true, Ordering::SeqCst);
        }
        job.actions
            .send(license)
            .map_err(|_| "Image installation ended.".to_owned())
    }

    pub fn install(
        &self,
        id: String,
        package_id: &str,
        expected_root: &str,
        mut progress: impl FnMut(Progress) -> Result<(), String>,
    ) -> Result<Option<MobileSystemImageDto>, String> {
        let image =
            package(package_id, avd::host_arch()).ok_or("Invalid or incompatible system image.")?;
        let (actions, input) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let mut active = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if active.is_some() {
                return Err("Another system image installation is running.".into());
            }
            *active = Some(Active {
                id,
                actions,
                cancelled: Arc::clone(&cancelled),
            });
        }
        let result = (|| {
            let root = sdk::preferred_writable_sdk_root();
            if root != Path::new(expected_root) {
                return Err("Android SDK location changed. Refresh the image list.".into());
            }
            let rel = image.package_id.replace(';', "/");
            if let Some(installed) = installed_image(&root, &rel) {
                return Ok(Some(installed));
            }
            let os = repo::host_repo_os();
            let arch = repo::host_repo_arch();
            let manifest = find_package_manifest(package_id, &image.tag, os, arch)?;
            if cancelled.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let (pkg, ar) = repo::select_latest_stable(&manifest, package_id, os, arch)
                .ok_or_else(|| format!("No compatible archive found for {package_id}."))?;

            if let Some(ref license_id) = pkg.license_id {
                let raw = manifest
                    .licenses
                    .get(license_id)
                    .ok_or_else(|| format!("License '{license_id}' missing from SDK manifest."))?;
                let hash = repo::aosp_license_hash(raw);
                if !repo::is_license_accepted(&root, license_id, &hash) {
                    let prompt_text = repo::format_license_prompt(license_id, raw);
                    progress(Progress::License {
                        text: prompt_text.clone(),
                    })?;
                    let reply = input
                        .recv()
                        .map_err(|_| "License prompt channel closed.".to_owned())?;
                    let Some(accepted) = reply else {
                        return Ok(None);
                    };
                    if accepted != prompt_text {
                        return Err("The Android SDK license prompt changed. Please retry.".into());
                    }
                    repo::record_license_acceptance(&root, license_id, &hash)?;
                }
            }

            if cancelled.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let temp_dir = repo::ensure_sdk_layout(&root)?;
            let zip_path = temp_dir.join(format!(
                "sysimg-{}-{}.zip",
                image.abi,
                std::process::id()
            ));
            let is_cancelled = || cancelled.load(Ordering::SeqCst);
            let mut last_pct: Option<u8> = None;
            let mut stream_err: Option<String> = None;
            progress(Progress::Installing { percent: Some(0) })?;

            let downloaded = repo::download_verified_zip(
                &ar.url,
                &ar.sha1,
                ar.size,
                &zip_path,
                &is_cancelled,
                |done, total| {
                    if stream_err.is_some() || total == 0 {
                        return;
                    }
                    let pct = ((done.saturating_mul(80)) / total).min(80) as u8;
                    if last_pct != Some(pct) {
                        last_pct = Some(pct);
                        if let Err(e) = progress(Progress::Installing { percent: Some(pct) }) {
                            stream_err = Some(e);
                            cancelled.store(true, Ordering::SeqCst);
                        }
                    }
                },
            );
            if let Some(e) = stream_err {
                let _ = fs::remove_file(&zip_path);
                return Err(e);
            }
            if !downloaded? {
                return Ok(None);
            }

            let target_dir = root.join(&rel);
            let extract_res = repo::extract_zip_atomically(
                &zip_path,
                &target_dir,
                &temp_dir,
                &is_cancelled,
                |epct| {
                    let pct = (80u8.saturating_add(((epct as u16 * 20) / 100) as u8)).min(100);
                    if last_pct != Some(pct) {
                        last_pct = Some(pct);
                        let _ = progress(Progress::Installing { percent: Some(pct) });
                    }
                },
            );
            let _ = fs::remove_file(&zip_path);
            if !extract_res? {
                return Ok(None);
            }

            installed_image(&root, &rel)
                .map(Some)
                .ok_or_else(|| format!("Installed {package_id}, but system.img was missing."))
        })();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        result
    }
}

fn installed_image(root: &Path, rel: &str) -> Option<MobileSystemImageDto> {
    let system = root.join(rel).join("system.img");
    if !system
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() > 0)
    {
        return None;
    }
    avd::list_installed_system_images_in_roots(&[root.to_owned()])
        .into_iter()
        .find(|i| i.rel_path == rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_catalog_filters_installed_and_incompatible_packages() {
        let xml = r#"<sdk-repository>
          <remotePackage path="system-images;android-35;google_apis;x86_64">
            <revision><major>9</major></revision>
            <display-name>Google APIs</display-name>
            <channelRef ref="channel-0"/>
            <archives><archive><complete><size>1</size><checksum type="sha1">1111111111111111111111111111111111111111</checksum><url>a.zip</url></complete></archive></archives>
          </remotePackage>
          <remotePackage path="system-images;android-36.1;default;x86_64">
            <revision><major>2</major></revision>
            <display-name>Android</display-name>
            <channelRef ref="channel-0"/>
            <archives><archive><complete><size>1</size><checksum type="sha1">2222222222222222222222222222222222222222</checksum><url>b.zip</url></complete></archive></archives>
          </remotePackage>
          <remotePackage path="system-images;android-36;google_apis;arm64-v8a">
            <revision><major>1</major></revision>
            <display-name>ARM</display-name>
            <channelRef ref="channel-0"/>
            <archives><archive><complete><size>1</size><checksum type="sha1">3333333333333333333333333333333333333333</checksum><url>c.zip</url></complete></archive></archives>
          </remotePackage>
          <remotePackage path="system-images;android-34;default;x86">
            <revision><major>1</major></revision>
            <display-name>Installed</display-name>
            <channelRef ref="channel-0"/>
            <archives><archive><complete><size>1</size><checksum type="sha1">4444444444444444444444444444444444444444</checksum><url>d.zip</url></complete></archive></archives>
          </remotePackage>
          <remotePackage path="system-images;android-38.0-beta1;default;x86_64">
            <revision><major>1</major></revision>
            <display-name>Beta</display-name>
            <channelRef ref="channel-0"/>
            <archives><archive><complete><size>1</size><checksum type="sha1">5555555555555555555555555555555555555555</checksum><url>e.zip</url></complete></archive></archives>
          </remotePackage>
        </sdk-repository>"#;
        let manifest = repo::parse_manifest(xml, repo::REPO_BASE_URL).unwrap();
        let installed = vec![MobileSystemImageDto {
            id: "x".into(),
            api_level: 34,
            tag: "default".into(),
            tag_display: "Default".into(),
            abi: "x86".into(),
            revision: Some("1".into()),
            sdk_root: "/sdk".into(),
            rel_path: "system-images/android-34/default/x86".into(),
            host_compatible: true,
            recommended_for_capture: true,
        }];
        let list = collect_catalog_from_manifests(&[manifest.clone()], "x86_64", "linux", "x64", &installed);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].api, "36.1");
        assert_eq!(list[1].tag, "google_apis");
        assert_eq!(
            collect_catalog_from_manifests(&[manifest], "aarch64", "macosx", "aarch64", &installed).len(),
            1
        );
        for id in [
            "platform-tools",
            "system-images;android-35;../bad;x86_64",
            "system-images;android-35;default;x86_64;--licenses",
            "system-images;android-35;bad&name;x86_64",
        ] {
            assert!(package(id, "x86_64").is_none());
        }
    }

    #[test]
    fn installed_image_requires_non_empty_system_img() {
        const REL: &str = "system-images/android-35/google_apis/x86_64";
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(REL);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("source.properties"),
            "AndroidVersion.ApiLevel=35\n",
        )
        .unwrap();
        fs::write(dir.join("system.img"), b"").unwrap();
        assert!(installed_image(tmp.path(), REL).is_none());
        fs::write(dir.join("system.img"), b"fixture").unwrap();
        assert_eq!(installed_image(tmp.path(), REL).unwrap().api_level, 35);
    }

    #[test]
    #[ignore = "Hits live dl.google.com sys-img2-3.xml feeds"]
    fn live_catalog_returns_compatible_images_without_java() {
        let cat = catalog().unwrap();
        assert!(!cat.images.is_empty());
        eprintln!("sdk_root={} images={}", cat.sdk_root, cat.images.len());
    }
}
