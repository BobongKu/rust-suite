use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rustsuite_core::engine::login_store::{Credentials, Login, LoginStore, RecordedLogin};

/// Stored application logins carry plaintext credentials and must only be
/// accessible by the owning user where the operating system supports it.

// Note: Java's Harness runs the cases in order on one thread and System.setProperty is
// process-global; Rust runs tests in parallel, so this mutex serialises the HOME changes.
static HOME_LOCK: Mutex<()> = Mutex::new(());

// Note: System.setProperty("user.home", ...) has no std equivalent; HOME is the same
// directory (see LoginStore::dir), restored and the temporary home deleted on drop like the
// finally block.
struct Home {
    prev: Option<std::ffi::OsString>,
    dir: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        match &self.prev {
            Some(prev) => std::env::set_var("HOME", prev),
            None => std::env::remove_var("HOME"),
        }
        // Note: Java's delete() walks the tree in reverse order; remove_dir_all is the
        // std form of the same best-effort cleanup, with its errors swallowed like the catches.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// Note: Files.createTempDirectory("opensuite-login-home") has no std equivalent; the same
// prefix is used under the process temporary directory with a unique suffix.
fn temp_dir() -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "opensuite-login-home-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ));
    fs::create_dir(&p).unwrap();
    p
}

// Note: withTempHome's catch (AssertionError e) { throw e; } / catch (Exception e) {
// throw new AssertionError(...); } is the test runner's own panic reporting; the guard above
// is the finally block.
fn with_temp_home<F: FnOnce(&Path)>(body: F) {
    let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = std::env::var_os("HOME");
    let dir = temp_dir();
    std::env::set_var("HOME", &dir);
    let home = Home { prev, dir };
    body(&home.dir);
}

// Note: PosixFilePermissions.toString prints the rwx bits of the mode; this builds the
// same string for Expect.equal's message.
#[cfg(unix)]
fn posix_string(mode: u32) -> String {
    let mut s = String::new();
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        s.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        s.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        s.push(if bits & 0o1 != 0 { 'x' } else { '-' });
    }
    s
}

// Note: Files.getFileAttributeView(..., PosixFileAttributeView.class) != null is true on
// unix and false elsewhere in std; the Windows AclFileAttributeView branch is cfg(not(unix)).
#[cfg(unix)]
fn assert_owner_only_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
    let actual = posix_string(mode);
    assert!(
        actual == "rwx------",
        "login directory permissions: expected <rwx------> but was <{}>",
        actual
    );
}

#[cfg(not(unix))]
fn assert_owner_only_dir(_dir: &Path) {
    // Note: Windows-only AclFileAttributeView branch (AGENTS.md review gate): reading the
    // ACL needs the JDK ACL API, which std does not expose and AGENTS.md forbids reimplementing.
}

// Note: Files.getFileAttributeView(..., PosixFileAttributeView.class) != null is true on
// unix and false elsewhere in std; the Windows AclFileAttributeView branch is cfg(not(unix)).
#[cfg(unix)]
fn assert_owner_only_file(file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(file).unwrap().permissions().mode() & 0o777;
    let actual = posix_string(mode);
    assert!(
        actual == "rw-------",
        "login file permissions: expected <rw-------> but was <{}>",
        actual
    );
}

#[cfg(not(unix))]
fn assert_owner_only_file(_file: &Path) {
    // Note: Windows-only AclFileAttributeView branch (AGENTS.md review gate): reading the
    // ACL needs the JDK ACL API, which std does not expose and AGENTS.md forbids reimplementing.
}

#[test]
fn saved_credentials_and_recorded_logins_restrict_directory_and_file_permissions() {
    with_temp_home(|home| {
        LoginStore::save_credentials(&Credentials::new_with_label_username_password(
            "admin login".to_string(),
            "alice".to_string(),
            "s3cr3t".to_string(),
        ))
        .unwrap();
        let mut rec = RecordedLogin::new();
        rec.label = "recorded flow".to_string();
        rec.script = "click(#go)".to_string();
        rec.status_url = "https://example.test/me".to_string();
        rec.confirmation_text = "Signed in".to_string();
        LoginStore::save_recorded(&rec).unwrap();

        let dir = home.join(".opensuite").join("library").join("login");
        let cred_file = dir.join("admin login.txt");
        let rec_file = dir.join("recorded flow.txt");
        assert!(
            cred_file.is_file(),
            "expected credentials file created"
        );
        assert!(
            rec_file.is_file(),
            "expected recorded login file created"
        );
        let leftover = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".new"))
            .count();
        assert!(
            leftover == 0,
            "no leftover temp files: expected <0> but was <{}>",
            leftover
        );
        assert_owner_only_dir(&dir);
        assert_owner_only_file(&cred_file);
        assert_owner_only_file(&rec_file);

        let names = LoginStore::names();
        let expected = vec!["admin login".to_string(), "recorded flow".to_string()];
        assert!(
            names == expected,
            "names sorted: expected <[{}]> but was <[{}]>",
            expected.join(", "),
            names.join(", ")
        );
        let loaded_cred = LoginStore::load("admin login");
        assert!(
            matches!(loaded_cred, Some(Login::Credentials(_))),
            "expected credentials type"
        );
        let cred = match loaded_cred.unwrap() {
            Login::Credentials(c) => c,
            Login::RecordedLogin(_) => unreachable!(),
        };
        assert!(
            cred.username == "alice",
            "username round-trips: expected <alice> but was <{}>",
            cred.username
        );
        assert!(
            cred.password == "s3cr3t",
            "password round-trips: expected <s3cr3t> but was <{}>",
            cred.password
        );
        let loaded_rec = LoginStore::load("recorded flow");
        assert!(
            matches!(loaded_rec, Some(Login::RecordedLogin(_))),
            "expected recorded type"
        );
        let rec = match loaded_rec.unwrap() {
            Login::RecordedLogin(r) => r,
            Login::Credentials(_) => unreachable!(),
        };
        assert!(
            rec.script == "click(#go)",
            "script round-trips: expected <click(#go)> but was <{}>",
            rec.script
        );
    });
}

#[test]
fn resaving_over_a_permissive_existing_login_file_restricts_it_to_owner_only() {
    with_temp_home(|home| {
        let dir = home.join(".opensuite").join("library").join("login");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("legacy.txt");
        fs::write(&target, "kind=credentials\n").unwrap();
        // Note: Files.getFileAttributeView(..., PosixFileAttributeView.class) != null is
        // cfg(unix); setPosixFilePermissions is set_permissions with a mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        }

        LoginStore::save_credentials(&Credentials::new_with_label_username_password(
            "legacy".to_string(),
            "bob".to_string(),
            "updated".to_string(),
        ))
        .unwrap();
        assert_owner_only_dir(&dir);
        assert_owner_only_file(&target);
        let loaded = LoginStore::load("legacy");
        let cred = match loaded {
            Some(Login::Credentials(c)) => c,
            _ => panic!("expected credentials"),
        };
        assert!(
            cred.password == "updated",
            "overwritten login reloads: expected <updated> but was <{}>",
            cred.password
        );
    });
}

#[test]
fn a_damaged_login_file_loads_as_nothing_instead_of_throwing() {
    with_temp_home(|home| {
        // A broken backslash-u escape makes Properties.load throw IllegalArgumentException, not IOException.
        let dir = home.join(".opensuite").join("library").join("login");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("damaged.txt"),
            "kind=credentials\nusername=a\\u00zz\n",
        )
        .unwrap();
        // Note: Java wraps a RuntimeException from load in AssertionError("load threw ...");
        // a Rust panic fails the test the same way, so load is called directly.
        let loaded = LoginStore::load("damaged");
        // Note: Java prints the loaded Object with String.valueOf; the Rust enum has no
        // toString, so the variant name stands in on the failure path.
        let got = match &loaded {
            None => "null".to_string(),
            Some(Login::Credentials(_)) => "Credentials".to_string(),
            Some(Login::RecordedLogin(_)) => "RecordedLogin".to_string(),
        };
        assert!(
            loaded.is_none(),
            "expected nothing loaded, got {}",
            got
        );
    });
}
