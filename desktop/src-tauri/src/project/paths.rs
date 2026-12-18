//! Project naming, path normalization and platform-specific path comparisons.

use crate::user_home;
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};

pub fn default_projects_dir() -> PathBuf {
    user_home().join("RustSuiteProjects")
}

pub fn default_project_name() -> String {
    let base = format!("rust-suite-{}", Local::now().format("%Y-%m-%d"));
    let dir = default_projects_dir();
    let mut name = base.clone();
    for n in 2.. {
        if !dir.join(format!("{name}.rsuite")).exists() {
            break;
        }
        name = format!("{base}-{n}");
    }
    name
}

pub fn normalize_project_path(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Project file path cannot be empty.".to_string());
    }
    if trimmed == "~"
        || trimmed.ends_with(std::path::is_separator)
        || trimmed.rsplit(std::path::is_separator).next() == Some(".")
    {
        return Err("Choose a project file, not a folder.".into());
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        user_home().join(rest.trim_start_matches('/'))
    } else {
        PathBuf::from(trimmed)
    };
    if expanded.file_name().is_none() || expanded.is_dir() {
        return Err("Choose a project file, not a folder.".into());
    }
    let with_ext = if expanded.extension().is_none() {
        expanded.with_extension("rsuite")
    } else {
        expanded
    };
    if with_ext != Path::new(trimmed) && with_ext.is_dir() {
        return Err("Choose a project file, not a folder.".into());
    }
    Ok(with_ext)
}

pub fn project_display_name(name: &str, path: &Path) -> String {
    let trimmed = name.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Untitled project")
        .to_string()
}

pub(super) fn strip_windows_verbatim_prefix(raw: &str) -> String {
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{}", unc);
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    raw.to_string()
}

pub(super) fn display_canonical_path(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    PathBuf::from(strip_windows_verbatim_prefix(&canonical.to_string_lossy()))
}

pub(super) fn same_path(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    #[cfg(windows)]
    {
        let sa = ca.to_string_lossy();
        let sb = cb.to_string_lossy();
        let na = sa.strip_prefix(r"\\?\").unwrap_or(&sa);
        let nb = sb.strip_prefix(r"\\?\").unwrap_or(&sb);
        na.eq_ignore_ascii_case(nb)
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories_never_become_sibling_project_files() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("새 폴더");
        fs::create_dir(&folder).unwrap();
        for path in [
            "~",
            "~/",
            ".",
            "..",
            "new/.",
            "new/..",
            "~/new/",
            folder.to_str().unwrap(),
        ] {
            assert!(normalize_project_path(path).is_err(), "{path}");
        }
        assert!(!folder.with_extension("rsuite").exists());
    }

    #[test]
    fn expanded_home_preserves_the_requested_filename() {
        assert_eq!(
            normalize_project_path("~//notes/연습").unwrap(),
            user_home().join("notes/연습.rsuite")
        );
    }
}
