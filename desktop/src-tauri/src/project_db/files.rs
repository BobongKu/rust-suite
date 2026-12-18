use super::{
    HTTP_BODIES, HTTP_META, KEY_FORMAT, KEY_VERSION, META_KV, ORGANIZER_ITEMS,
    PROJECT_DB_FORMAT_VERSION, PROJECT_FORMAT_ID, TCP_PACKETS, TEMP_DB_SEQ, WS_META, WS_PAYLOADS,
};
use rand::RngCore;
use redb::{Database, Durability};
use std::fs;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::time::Duration;

pub(super) fn init_empty_tables(db: &Database) -> Result<(), String> {
    let mut wtx = db
        .begin_write()
        .map_err(|e| format!("Failed to begin redb init transaction: {}", e))?;
    wtx.set_durability(Durability::Immediate);
    {
        let mut meta = wtx
            .open_table(META_KV)
            .map_err(|e| format!("Failed to create meta_kv table: {}", e))?;
        meta.insert(KEY_FORMAT, PROJECT_FORMAT_ID.as_bytes())
            .map_err(|e| e.to_string())?;
        meta.insert(
            KEY_VERSION,
            PROJECT_DB_FORMAT_VERSION.to_string().as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        let _ = wtx.open_table(HTTP_META).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(HTTP_BODIES).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(WS_META).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(WS_PAYLOADS).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(ORGANIZER_ITEMS).map_err(|e| e.to_string())?;
        let _ = wtx.open_table(TCP_PACKETS).map_err(|e| e.to_string())?;
    }
    wtx.commit()
        .map_err(|e| format!("Failed to commit redb init transaction: {}", e))?;
    Ok(())
}

pub(super) fn ensure_owner_only_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Publish an initialized sibling file without a check-then-rename race.
/// Use the platform's exclusive rename where available.
pub(super) fn publish_project(tmp: &Path, target: &Path, overwrite: bool) -> Result<(), String> {
    let result = if overwrite {
        rename_replace_file(tmp, target)
    } else {
        tempfile::TempPath::try_from_path(tmp)
            .and_then(|file| file.persist_noclobber(target).map_err(|err| err.error))
    };
    result.map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            "PROJECT_FILE_EXISTS".to_string()
        } else {
            format!("Failed to publish project {}: {}", target.display(), err)
        }
    })
}

fn rename_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..8 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let retryable = e.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(5 | 32 | 33));
                    last_err = Some(e);
                    if !retryable || attempt == 7 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20 * (attempt + 1) as u64));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

pub(super) fn unique_sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project.rsuite");
    let seq = TEMP_DB_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let rand_hex = u32::from_le_bytes(rnd);
    parent.join(format!(
        ".{}.{}.{}-{}-{:08x}.tmp",
        stem,
        tag,
        std::process::id(),
        seq,
        rand_hex
    ))
}

pub(super) fn create_secure_redb_file(path: &Path) -> Result<Database, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;
    }
    // Pre-create empty file with owner-only mode 0600 on Unix before redb formats it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed to create project DB {}: {}", path.display(), e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("Failed to create project DB {}: {}", path.display(), e))?;
    }
    let db = Database::create(path).map_err(|e| {
        format!(
            "Failed to initialize redb project {}: {}",
            path.display(),
            e
        )
    })?;
    ensure_owner_only_file(path);
    init_empty_tables(&db)?;
    Ok(db)
}

pub(super) fn sweep_dead_temp_dbs(temp_root: &Path) {
    let Ok(rd) = fs::read_dir(temp_root) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("session-") || !name.ends_with(".rsuite") {
            continue;
        }
        let pid_part = name
            .trim_start_matches("session-")
            .split('-')
            .next()
            .and_then(|s| s.parse::<u32>().ok());
        if let Some(pid) = pid_part {
            if pid != my_pid && !crate::platform_proxy::is_pid_alive(pid) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}
