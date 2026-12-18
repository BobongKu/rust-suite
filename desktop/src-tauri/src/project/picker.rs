//! Native file picker adapters. Run on a blocking worker.
#[cfg(any(target_os = "macos", target_os = "windows"))]
use super::paths::{default_project_name, default_projects_dir};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::{fs, path::PathBuf, process::Command};

pub(super) fn project_pick_file_blocking(
    mode: String,
    default_name: Option<String>,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let dir = default_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_projects_dir);
        if mode == "save" {
            let _ = fs::create_dir_all(&dir);
        }
        let mut cmd = Command::new("/usr/bin/osascript");
        if mode == "save" {
            let fname = default_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    if s.ends_with(".rsuite") {
                        s.to_string()
                    } else {
                        format!("{}.rsuite", s)
                    }
                })
                .unwrap_or_else(|| format!("{}.rsuite", default_project_name()));
            cmd.args([
                "-e",
                "on run argv",
                "-e",
                "POSIX path of (choose file name with prompt \"Save Rust Suite project\" default name (item 1 of argv) default location (POSIX file (item 2 of argv)))",
                "-e",
                "end run",
                "--",
            ])
            .arg(&fname)
            .arg(&dir);
        } else {
            let loc = if dir.is_dir() {
                dir
            } else {
                crate::user_home()
            };
            cmd.args([
                "-e",
                "on run argv",
                "-e",
                "POSIX path of (choose file with prompt \"Open Rust Suite project\" default location (POSIX file (item 1 of argv)))",
                "-e",
                "end run",
                "--",
            ])
            .arg(&loc);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to invoke file picker: {}", e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // User pressed Cancel (-128)
            if stderr.contains("-128") || stderr.to_lowercase().contains("cancel") {
                return Ok(None);
            }
            return Err(stderr.trim().to_string());
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen))
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const SAVE_PS_SCRIPT: &str = "\
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
            Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.SaveFileDialog; \
            $d.Title = 'Save Rust Suite project'; \
            $d.Filter = 'Rust Suite Project (*.rsuite)|*.rsuite|All files (*.*)|*.*'; \
            $d.DefaultExt = 'rsuite'; \
            if ($env:RS_PICK_DIR) { $d.InitialDirectory = $env:RS_PICK_DIR }; \
            if ($env:RS_PICK_NAME) { $d.FileName = $env:RS_PICK_NAME }; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Write($d.FileName) }";
        const OPEN_PS_SCRIPT: &str = "\
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
            Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.OpenFileDialog; \
            $d.Title = 'Open Rust Suite project'; \
            $d.Filter = 'Rust Suite Project (*.rsuite)|*.rsuite|All files (*.*)|*.*'; \
            if ($env:RS_PICK_DIR) { $d.InitialDirectory = $env:RS_PICK_DIR }; \
            if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Write($d.FileName) }";
        let dir = default_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_projects_dir);
        if mode == "save" {
            let _ = fs::create_dir_all(&dir);
        }
        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-STA",
            "-Command",
            if mode == "save" {
                SAVE_PS_SCRIPT
            } else {
                OPEN_PS_SCRIPT
            },
        ])
        .env("RS_PICK_DIR", &dir)
        .creation_flags(CREATE_NO_WINDOW);
        if mode == "save" {
            let fname = default_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    if s.ends_with(".rsuite") {
                        s.to_string()
                    } else {
                        format!("{}.rsuite", s)
                    }
                })
                .unwrap_or_else(|| format!("{}.rsuite", default_project_name()));
            cmd.env("RS_PICK_NAME", &fname);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to invoke Windows file picker: {}", e))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(chosen))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (mode, default_name, default_dir);
        Ok(None)
    }
}
