//! Local recent-project index and atomic replacement of its JSON file.

use super::paths::{
    display_canonical_path, project_display_name, same_path, strip_windows_verbatim_prefix,
};
use super::session::{now_epoch_ms, RecentProjectDto};
use crate::user_home;
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RECENT_PROJECTS: usize = 20;
static PROJECT_ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredRecentEntry {
    name: String,
    file_path: String,
    last_accessed_ms: i64,
    entry_count: usize,
}

fn format_time_label(ms: i64) -> String {
    match Local.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => String::new(),
    }
}

pub(super) fn recent_projects_store_path() -> PathBuf {
    user_home().join(".rustsuite").join("recent-projects.json")
}

pub(super) fn load_recent_entries_from(store_path: &Path) -> Vec<RecentProjectDto> {
    let raw = match fs::read_to_string(store_path) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let stored: Vec<StoredRecentEntry> = serde_json::from_str(&raw).unwrap_or_default();
    let mut out = Vec::with_capacity(stored.len());
    for item in stored {
        let clean_path = strip_windows_verbatim_prefix(&item.file_path);
        let p = PathBuf::from(&clean_path);
        let (exists, size) = match fs::metadata(&p) {
            Ok(meta) if meta.is_file() => (true, meta.len()),
            _ => (false, 0),
        };
        out.push(RecentProjectDto {
            name: item.name,
            file_path: clean_path,
            last_accessed_ms: item.last_accessed_ms,
            last_accessed_label: format_time_label(item.last_accessed_ms),
            file_size_bytes: size,
            entry_count: item.entry_count,
            exists,
        });
    }
    out.sort_by(|a, b| b.last_accessed_ms.cmp(&a.last_accessed_ms));
    out
}

pub(super) fn record_recent_entry_in(
    store_path: &Path,
    name: &str,
    file_path: &Path,
    entry_count: usize,
) {
    let canonical = display_canonical_path(file_path);
    let path_str = canonical.to_string_lossy().to_string();
    let mut list: Vec<StoredRecentEntry> = fs::read_to_string(store_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.retain(|e| !same_path(Path::new(&e.file_path), &canonical));
    list.insert(
        0,
        StoredRecentEntry {
            name: project_display_name(name, &canonical),
            file_path: path_str,
            last_accessed_ms: now_epoch_ms(),
            entry_count,
        },
    );
    if list.len() > MAX_RECENT_PROJECTS {
        list.truncate(MAX_RECENT_PROJECTS);
    }
    if let Some(parent) = store_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&list) {
        let _ = write_file_atomic(store_path, json.as_bytes());
    }
}

pub(super) fn remove_recent_entry_from(
    store_path: &Path,
    file_path: &str,
) -> Vec<RecentProjectDto> {
    let target = display_canonical_path(Path::new(file_path));
    let mut list: Vec<StoredRecentEntry> = fs::read_to_string(store_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.retain(|e| !same_path(Path::new(&e.file_path), &target));
    if let Some(parent) = store_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&list) {
        let _ = write_file_atomic(store_path, json.as_bytes());
    }
    load_recent_entries_from(store_path)
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    use rand::RngCore as _;
    use std::io::Write as _;

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;
        }
    }
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    let pid = std::process::id();

    let mut created: Option<(PathBuf, fs::File)> = None;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let seq = PROJECT_ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let tmp_name = format!(
            ".{}.tmp.{}.{}.{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            base_name, pid, seq, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]
        );
        let tmp_path = target.with_file_name(tmp_name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "Failed to create temporary file {}: {}",
                    tmp_path.display(),
                    e
                ));
            }
        }
    }
    let (tmp_path, mut file) = created.ok_or_else(|| {
        format!(
            "Failed to allocate unique temporary file for {}: {}",
            target.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "file exists".to_string())
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to set permissions on temporary file {}: {}",
                tmp_path.display(),
                e
            ));
        }
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to write temporary file {}: {}",
            tmp_path.display(),
            e
        ));
    }
    drop(file);

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Failed to finalize project file {}: {}",
            target.display(),
            e
        )
    })
}
