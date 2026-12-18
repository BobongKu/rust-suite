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

// Serialize the full read-modify-write, including removal from the launcher.
static RECENTS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
const MAX_RECENT_PROJECTS: usize = 20;
static PROJECT_ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredRecentEntry {
    #[serde(default)]
    auto_save: bool,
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

fn read_entries(store_path: &Path) -> Result<Vec<StoredRecentEntry>, String> {
    match fs::read(store_path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map_err(|e| format!("Invalid recent projects file {}: {e}", store_path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!(
            "Cannot read recent projects {}: {e}",
            store_path.display()
        )),
    }
}

fn write_entries(store_path: &Path, entries: &[StoredRecentEntry]) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(entries).map_err(|e| e.to_string())?;
    write_file_atomic(store_path, &json)
}

pub(super) fn try_load_recent_entries_from(
    store_path: &Path,
) -> Result<Vec<RecentProjectDto>, String> {
    read_entries(store_path).map(recent_dtos)
}

// Opening or saving a project can succeed independently of the launcher index.
pub(super) fn load_recent_entries_from(store_path: &Path) -> Vec<RecentProjectDto> {
    try_load_recent_entries_from(store_path).unwrap_or_default()
}

fn recent_dtos(stored: Vec<StoredRecentEntry>) -> Vec<RecentProjectDto> {
    let mut out = Vec::with_capacity(stored.len());
    for item in stored {
        let clean_path = strip_windows_verbatim_prefix(&item.file_path);
        let p = PathBuf::from(&clean_path);
        let (exists, size) = match fs::metadata(&p) {
            Ok(meta) if meta.is_file() => (true, meta.len()),
            _ => (false, 0),
        };
        out.push(RecentProjectDto {
            auto_save: item.auto_save,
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
    auto_save: bool,
) {
    let canonical = display_canonical_path(file_path);
    let path_str = canonical.to_string_lossy().to_string();
    let _guard = RECENTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = match read_entries(store_path) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!("{error}");
            return;
        }
    };
    list.retain(|e| !same_path(Path::new(&e.file_path), &canonical));
    list.insert(
        0,
        StoredRecentEntry {
            auto_save,
            name: project_display_name(name, &canonical),
            file_path: path_str,
            last_accessed_ms: now_epoch_ms(),
            entry_count,
        },
    );
    list.truncate(MAX_RECENT_PROJECTS);
    if let Err(error) = write_entries(store_path, &list) {
        eprintln!("Cannot update recent projects: {error}");
    }
}

pub(super) fn remove_recent_entry_from(
    store_path: &Path,
    file_path: &str,
) -> Result<Vec<RecentProjectDto>, String> {
    let target = display_canonical_path(Path::new(file_path));
    let _guard = RECENTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = read_entries(store_path)?;
    let before = list.len();
    list.retain(|e| !same_path(Path::new(&e.file_path), &target));
    if list.len() != before {
        write_entries(store_path, &list)?;
    }
    drop(_guard);
    Ok(recent_dtos(list))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_index_survives_removal_and_new_saves() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("recent.json");
        let broken = br#"[{"filePath":"unfinished"#;
        fs::write(&store, broken).unwrap();
        assert!(try_load_recent_entries_from(&store).is_err());
        assert!(remove_recent_entry_from(&store, "unrelated").is_err());
        record_recent_entry_in(&store, "new", &dir.path().join("new.rsuite"), 0, true);
        assert_eq!(fs::read(&store).unwrap(), broken);
    }

    #[test]
    fn unreadable_index_is_distinct_from_first_launch() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("recent.json");
        assert!(remove_recent_entry_from(&store, "absent")
            .unwrap()
            .is_empty());
        assert!(!store.exists());
        fs::create_dir(&store).unwrap();
        assert!(remove_recent_entry_from(&store, "absent").is_err());
        assert!(try_load_recent_entries_from(&store).is_err());
    }

    #[test]
    fn removal_persists_without_touching_the_document() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("recent.json");
        let doc = dir.path().join("메모.rsuite");
        fs::write(&doc, b"keep").unwrap();
        record_recent_entry_in(&store, "old", &doc, 1, false);
        record_recent_entry_in(&store, "new", &doc, 2, true);
        let recent = try_load_recent_entries_from(&store).unwrap();
        assert_eq!(recent.len(), 1);
        assert!(recent[0].auto_save);
        assert_eq!(recent[0].name, "new");
        assert!(remove_recent_entry_from(&store, &recent[0].file_path)
            .unwrap()
            .is_empty());
        assert!(try_load_recent_entries_from(&store).unwrap().is_empty());
        assert_eq!(fs::read(doc).unwrap(), b"keep");
    }

    #[test]
    fn concurrent_index_updates_keep_other_documents() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("recent.json");
        let old = dir.path().join("old.rsuite");
        record_recent_entry_in(&store, "old", &old, 0, false);
        std::thread::scope(|scope| {
            let index = &store;
            for id in 1..=8 {
                let doc = dir.path().join(format!("{id}.rsuite"));
                scope.spawn(move || record_recent_entry_in(index, &id.to_string(), &doc, 0, false));
            }
            scope.spawn(|| remove_recent_entry_from(index, old.to_str().unwrap()).unwrap());
        });
        let recent = try_load_recent_entries_from(&store).unwrap();
        assert_eq!(recent.len(), 8);
        assert!(!recent.iter().any(|r| r.name == "old"));
    }
}
