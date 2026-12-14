use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use rustsuite_core::core::os;
use rustsuite_core::proxy::browser_installer::{self, BrowserInstaller};
use rustsuite_core::proxy::embedded_browser::EmbeddedBrowser;

// Note: tests sharing EmbeddedBrowser's static running/throwaway state serialize on this lock.
static TRACK_LOCK: Mutex<()> = Mutex::new(());
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), seq));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_zip(dir: &Path, name: &str, entries: &[(&str, &[u8])]) -> PathBuf {
    let z = dir.join(name);
    let file = File::create(&z).unwrap();
    let mut out = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();
    for &(entry_name, data) in entries {
        out.start_file(entry_name, opts).unwrap();
        out.write_all(data).unwrap();
    }
    out.finish().unwrap();
    z
}

fn is_executable(p: &Path) -> bool {
    let Ok(md) = fs::metadata(p) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        md.is_file()
    }
}

#[test]
fn a_browser_fetched_by_an_earlier_version_is_moved_out_of_plain_sight_once() {
    let home = temp_dir("oshome");
    let old = home.join("opensuite/browser/chrome-linux");
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join("chrome"), "x").unwrap();
    EmbeddedBrowser::tidy_old_install(&home);
    assert!(
        home.join(".opensuite/bundled/browser/chrome-linux/chrome")
            .is_file(),
        "moved into the application's own folder"
    );
    assert!(
        !home.join("opensuite").exists(),
        "the empty old folder is gone"
    );
    EmbeddedBrowser::tidy_old_install(&home);
    assert!(
        home.join(".opensuite/bundled/browser/chrome-linux/chrome")
            .is_file(),
        "a second run changes nothing"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn a_mac_browser_fetched_by_an_earlier_version_is_moved_too() {
    let home = temp_dir("oshome");
    let app = home.join("opensuite/browser/chrome-mac/Chromium.app/Contents/MacOS");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Chromium"), "x").unwrap();
    EmbeddedBrowser::tidy_old_install(&home);
    assert!(
        home.join(".opensuite/bundled/browser/chrome-mac/Chromium.app/Contents/MacOS/Chromium")
            .is_file(),
        "moved into the application's own folder"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn an_old_folder_holding_anything_else_is_kept() {
    let home = temp_dir("oshome");
    fs::create_dir_all(home.join("opensuite/browser/chrome-linux")).unwrap();
    fs::write(home.join("opensuite/notes.txt"), "mine").unwrap();
    fs::create_dir_all(home.join("opensuite/other/browser")).unwrap();
    EmbeddedBrowser::tidy_old_install(&home);
    assert!(
        home.join("opensuite/notes.txt").is_file(),
        "the user's own file is untouched"
    );
    assert!(
        home.join(".opensuite/bundled/browser/chrome-linux")
            .is_dir(),
        "the browser is still moved"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn closing_the_suite_closes_the_browser_and_removes_its_throwaway_profile() {
    if os::WINDOWS {
        return;
    }
    let _g = TRACK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let profile = temp_dir("opensuite-browser");
    fs::write(profile.join("Local State"), "{}").unwrap();
    let browser = Arc::new(Mutex::new(Command::new("sleep").arg("60").spawn().unwrap()));
    EmbeddedBrowser::track(Some(Arc::clone(&browser)), Some(profile.clone()));
    EmbeddedBrowser::shutdown();
    assert!(
        browser.lock().unwrap().try_wait().unwrap().is_some(),
        "the browser is no longer running"
    );
    assert!(!profile.exists(), "its throwaway profile is gone");
    EmbeddedBrowser::track(None, None);
}

#[test]
fn a_kept_profile_stays_when_the_browser_is_closed() {
    if os::WINDOWS {
        return;
    }
    let _g = TRACK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let profile = temp_dir("opensuite-kept");
    let browser = Arc::new(Mutex::new(Command::new("sleep").arg("60").spawn().unwrap()));
    EmbeddedBrowser::track(Some(Arc::clone(&browser)), None);
    EmbeddedBrowser::shutdown();
    assert!(
        browser.lock().unwrap().try_wait().unwrap().is_some(),
        "the browser is no longer running"
    );
    assert!(
        profile.is_dir(),
        "a profile that is kept is not touched"
    );
    let _ = fs::remove_dir(&profile);
    EmbeddedBrowser::shutdown();
}

#[test]
fn a_browser_that_gives_up_as_it_starts_is_explained() {
    assert!(
        EmbeddedBrowser::start_failure(0, Some("anything")).is_none(),
        "a clean exit is no failure"
    );
    let sandbox = EmbeddedBrowser::start_failure(
        134,
        Some(
            "[1:1:FATAL:zygote_host_impl_linux.cc:144] No usable sandbox! If you are running on Ubuntu 23.10+\n#0 0x1 base::debug",
        ),
    );
    assert!(
        sandbox
            .as_deref()
            .is_some_and(|s| s.contains("without a sandbox") && s.contains("Settings > Tools > Browser")),
        "a refused sandbox points at the setting"
    );
    let other = EmbeddedBrowser::start_failure(
        1,
        Some("\n#0 trace\nerror while loading shared libraries: libnss3.so\n"),
    );
    assert!(
        other
            .as_deref()
            .is_some_and(|s| s.contains("exit code 1") && s.contains("libnss3.so")),
        "any other end quotes its first line"
    );
    assert!(
        EmbeddedBrowser::start_failure(2, None).is_some(),
        "silence is still reported"
    );
}

#[test]
fn the_pinned_build_is_the_one_tools_versions_names() {
    assert!(!browser_installer::REVISION.is_empty(), "revision");
    assert_eq!(browser_installer::CHROME_SHA256.len(), 64, "browser checksum");
    assert_eq!(browser_installer::DRIVER_SHA256.len(), 64, "driver checksum");
    assert!(!browser_installer::MAC_REVISION.is_empty(), "mac revision");
    assert_eq!(
        browser_installer::MAC_CHROME_SHA256.len(),
        64,
        "mac browser checksum"
    );
    assert_eq!(
        browser_installer::MAC_DRIVER_SHA256.len(),
        64,
        "mac driver checksum"
    );
    assert!(!browser_installer::MAC_X64_REVISION.is_empty(), "intel mac revision");
    assert_eq!(
        browser_installer::MAC_X64_CHROME_SHA256.len(),
        64,
        "intel mac browser checksum"
    );
    assert_eq!(
        browser_installer::MAC_X64_DRIVER_SHA256.len(),
        64,
        "intel mac driver checksum"
    );
    assert!(!browser_installer::WIN_REVISION.is_empty(), "windows revision");
    assert_eq!(
        browser_installer::WIN_CHROME_SHA256.len(),
        64,
        "windows browser checksum"
    );
    assert_eq!(
        browser_installer::WIN_DRIVER_SHA256.len(),
        64,
        "windows driver checksum"
    );
}

#[test]
fn a_download_that_does_not_match_its_checksum_is_refused() {
    let dir = temp_dir("otbi");
    let f = dir.join("f");
    fs::write(&f, "abc").unwrap();
    assert!(
        BrowserInstaller::verify(
            &f,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        .is_ok(),
        "the right sum passes"
    );
    assert!(
        BrowserInstaller::verify(
            &f,
            "00ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015"
        )
        .is_err(),
        "a wrong sum does not"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn programs_come_out_runnable_and_nothing_lands_outside_the_folder() {
    let dir = temp_dir("otbi");
    let elf: [u8; 7] = [0x7F, b'E', b'L', b'F', 1, 2, 3];
    let good = make_zip(
        &dir,
        "good.zip",
        &[
            ("app/chrome", &elf),
            ("app/run.sh", b"#!/bin/sh\n"),
            ("app/data.pak", b"data"),
        ],
    );
    let out = dir.join("out");
    assert!(
        BrowserInstaller::unzip(&good, &out, &|| false).is_ok(),
        "unpacks"
    );
    // On a Mac the archive's own file modes are kept rather than guessed from the content.
    if !os::MAC {
        assert!(is_executable(&out.join("app/chrome")), "the program runs");
        assert!(is_executable(&out.join("app/run.sh")), "the script runs");
    }
    // Windows has no runnable mark: every file there counts as runnable.
    if !os::WINDOWS {
        assert!(
            !is_executable(&out.join("app/data.pak")),
            "data is left as data"
        );
    }
    let bad = make_zip(&dir, "bad.zip", &[("../escaped", b"x")]);
    assert!(
        BrowserInstaller::unzip(&bad, &dir.join("out2"), &|| false).is_err(),
        "a path outside is refused"
    );
    assert!(
        !dir.join("escaped").exists(),
        "and nothing was written there"
    );
    assert!(
        BrowserInstaller::unzip(&good, &dir.join("out3"), &|| true).is_err(),
        "cancelling stops it"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "macos")]
#[test]
fn a_macos_app_bundle_keeps_its_links_and_modes() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = temp_dir("otbi");
    let app = dir.join("src/A.app/Contents");
    fs::create_dir_all(app.join("Versions/1")).unwrap();
    let run_file = app.join("Versions/1/run");
    fs::write(&run_file, "#!/bin/sh\n").unwrap();
    let mut perms = fs::metadata(&run_file).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&run_file, perms).unwrap();
    symlink(Path::new("1"), app.join("Versions/Current")).unwrap();

    let z = dir.join("a.zip");
    let status = Command::new("/usr/bin/zip")
        .args(["-qry", &z.to_string_lossy(), "A.app"])
        .current_dir(dir.join("src"))
        .status()
        .unwrap();
    assert!(status.success(), "zip created");

    let out = dir.join("out");
    assert!(
        BrowserInstaller::unzip(&z, &out, &|| false).is_ok(),
        "unpacks"
    );
    assert!(
        out.join("A.app/Contents/Versions/Current").is_symlink(),
        "the link is a link"
    );
    assert!(
        is_executable(&out.join("A.app/Contents/Versions/Current/run")),
        "the program runs through it"
    );
    let _ = fs::remove_dir_all(&dir);
}
