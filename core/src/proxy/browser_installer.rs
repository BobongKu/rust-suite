//! Fetches Open Suite's own browser the first time it is wanted, so a machine with
//! no browser installed needs nothing done by hand. The same pinned Chromium
//! snapshot and checksums as fetch-browser.sh (tools/versions): the download is
//! verified before anything is unpacked, and only a complete, verified tree is
//! moved into place.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

/// Pinned in step with tools/versions; a test holds the two together.
pub const REVISION: &str = "1739897";
pub const CHROME_SHA256: &str = "1e91cc79f03fdc3ee88ec41d83916363486f54196cf7d5dffedad4b6574537fa";
pub const DRIVER_SHA256: &str = "322d5da8574828f52e6f975ed20a5cb5d8835dcc4667207585f95a8e22525e5c";
/// The Apple Silicon build: its own revision, since snapshots are not made for every revision on every platform.
pub const MAC_REVISION: &str = "1739876";
pub const MAC_CHROME_SHA256: &str =
    "7e3ba9bc8065d2f4616727fcacc47c6e48dea6f682cb9e6f62a655e826811880";
pub const MAC_DRIVER_SHA256: &str =
    "bb7594fe4904987d5216d3ffb184d18085d5815e1c7df8eb498b1fadb9778d7e";
/// The Intel Mac build, likewise the nearest revision that was built for it.
pub const MAC_X64_REVISION: &str = "1739889";
pub const MAC_X64_CHROME_SHA256: &str =
    "66e2fc1327bebdfbfc2bb7e36387d708494c20308b3b12436a5ebba0aa4cab13";
pub const MAC_X64_DRIVER_SHA256: &str =
    "2a8cc1909ea17cdefb7703111d63d0421f23df923e55f993392a2494210af062";
/// The 64-bit Windows build, likewise the nearest revision that was built for it.
pub const WIN_REVISION: &str = "1739871";
pub const WIN_CHROME_SHA256: &str =
    "1f64ba54679753406996d4f67de232fe9eb0f9ded142a172ed66791cdb37895e";
pub const WIN_DRIVER_SHA256: &str =
    "640c74be989045ffc147b029831890cc8c5078376d04be5243dbf4e72f897444";
const SNAPSHOTS: &str = "https://commondatastorage.googleapis.com/chromium-browser-snapshots/";

/// One platform's snapshot: where it is, what it is called, and its checksums.
// Note: Java's nested `record Build(String, String, String, String, String, String, String)`
// is this module-level struct. Every instance is one of the pinned statics below, so the fields
// are &'static str rather than String, and the record's public accessors are the fields.
pub struct Build {
    pub platform: &'static str,
    pub revision: &'static str,
    pub name: &'static str,
    pub chrome_sha: &'static str,
    pub driver_name: &'static str,
    pub driver_sha: &'static str,
    pub binary: &'static str,
}

pub static LINUX: Build = Build {
    platform: "Linux_x64",
    revision: REVISION,
    name: "chrome-linux",
    chrome_sha: CHROME_SHA256,
    driver_name: "chromedriver_linux64",
    driver_sha: DRIVER_SHA256,
    binary: "chrome",
};

pub static MAC: Build = Build {
    platform: "Mac_Arm",
    revision: MAC_REVISION,
    name: "chrome-mac",
    chrome_sha: MAC_CHROME_SHA256,
    driver_name: "chromedriver_mac64",
    driver_sha: MAC_DRIVER_SHA256,
    binary: "Chromium.app/Contents/MacOS/Chromium",
};

pub static MAC_X64: Build = Build {
    platform: "Mac",
    revision: MAC_X64_REVISION,
    name: "chrome-mac",
    chrome_sha: MAC_X64_CHROME_SHA256,
    driver_name: "chromedriver_mac64",
    driver_sha: MAC_X64_DRIVER_SHA256,
    binary: "Chromium.app/Contents/MacOS/Chromium",
};

pub static WINDOWS: Build = Build {
    platform: "Win_x64",
    revision: WIN_REVISION,
    name: "chrome-win",
    chrome_sha: WIN_CHROME_SHA256,
    driver_name: "chromedriver_win32",
    driver_sha: WIN_DRIVER_SHA256,
    binary: "chrome.exe",
};

/// The build for this machine, or None where there is none.
// Note: System.getProperty("os.name", "") and ("os.arch", "") map to std::env::consts::OS and
// ::ARCH, which are the same platform and architecture names, already lower case, and to_lowercase
// keeps Java's Locale.ROOT lowering. Java's os.name on macOS is "Mac OS X", which starts_with("mac")
// still matches ("macos" lower-cased here); the null return is Option::None.
pub fn build() -> Option<&'static Build> {
    let os = std::env::consts::OS.to_lowercase();
    let arch = std::env::consts::ARCH.to_lowercase();
    if os.contains("linux") && (arch == "amd64" || arch == "x86_64") {
        return Some(&LINUX);
    }
    if os.starts_with("mac") && arch == "aarch64" {
        return Some(&MAC);
    }
    if os.starts_with("mac") && (arch == "x86_64" || arch == "amd64") {
        return Some(&MAC_X64);
    }
    if os.starts_with("windows") && (arch == "amd64" || arch == "x86_64") {
        return Some(&WINDOWS);
    }
    None
}

/// Where the pinned build runs, for messages.
pub const PLATFORMS: &str = "64-bit Intel or AMD Linux, 64-bit Windows and Macs";

// Note: Java's private BrowserInstaller() {} constructor has no Rust counterpart; the unit
// struct is where the static functions live, and it has no state.
pub struct BrowserInstaller;

// Note: Java's package-private members are pub here, since a Rust integration test is outside
// the crate and cannot otherwise reach what a same-package Java test reaches.
impl BrowserInstaller {
    /// True where a pinned build runs: 64-bit Intel or AMD Linux or Windows, or a Mac.
    pub fn supported() -> bool {
        build().is_some()
    }

    /// Download, verify and unpack the browser and its driver into `browser_dir`.
    // Note: Java's single-method `BrowserInstaller.Progress` interface maps to a mutable
    // closure and `BooleanSupplier` to a shared one, as java.util.function interfaces do elsewhere
    // in this crate; Java's lambdas become closures.
    pub fn install(
        browser_dir: &Path,
        progress: &mut dyn FnMut(&str, i64, i64),
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        let b = match build() {
            Some(b) => b,
            None => {
                return Err(io::Error::other(format!(
                    "The bundled browser supports {} only.",
                    PLATFORMS
                )))
            }
        };
        fs::create_dir_all(browser_dir)?;
        let tmp = create_temp_directory(browser_dir, ".fetch")?;
        // Note: Java's try/finally; the tree is deleted on both paths, and a failure to delete
        // it wins over the body's result, as an exception thrown from a finally block does.
        let result = (|| -> io::Result<()> {
            let base = format!("{}{}/{}/", SNAPSHOTS, b.platform, b.revision);
            let chrome_zip = tmp.join("chrome.zip");
            let driver_zip = tmp.join("driver.zip");
            Self::download(
                &format!("{}{}.zip", base, b.name),
                &chrome_zip,
                "Downloading browser",
                progress,
                cancelled,
            )?;
            Self::verify(&chrome_zip, b.chrome_sha)?;
            Self::download(
                &format!("{}{}.zip", base, b.driver_name),
                &driver_zip,
                "Downloading driver",
                progress,
                cancelled,
            )?;
            Self::verify(&driver_zip, b.driver_sha)?;
            progress("Unpacking", -1, -1);
            let out = tmp.join("out");
            Self::unzip(&chrome_zip, &out, cancelled)?;
            Self::unzip(&driver_zip, &out, cancelled)?;
            let chrome = out.join(b.name);
            if !chrome.join(b.binary).is_file() {
                return Err(io::Error::other(
                    "The download did not contain the browser.",
                ));
            }
            fs::write(chrome.join("REVISION"), format!("{}\n", b.revision))?;
            // The Windows snapshot carries a test program a third of its size that nothing here runs.
            remove_if_exists(&chrome.join("interactive_ui_tests.exe"))?;
            let dest = browser_dir.join(b.name);
            Self::delete_tree(&dest)?;
            // Note: Files.move(..., ATOMIC_MOVE) is the same rename(2) call.
            fs::rename(&chrome, &dest)?;
            // Note: Java compares the record instances by reference; the pointer is that
            // same identity, since build() returns the pinned statics.
            let driver_file = if std::ptr::eq(b, &WINDOWS) {
                "chromedriver.exe"
            } else {
                "chromedriver"
            };
            let driver = out.join(b.driver_name).join(driver_file);
            if driver.is_file() {
                // Note: Files.move(..., REPLACE_EXISTING) deletes the target first, which
                // std::fs::rename only does for files on some platforms.
                let target = browser_dir.join(driver_file);
                remove_if_exists(&target)?;
                fs::rename(&driver, &target)?;
            }
            Ok(())
        })();
        Self::delete_tree(&tmp)?;
        result
    }

    fn download(
        url: &str,
        to: &Path,
        step: &str,
        progress: &mut dyn FnMut(&str, i64, i64),
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        // Note: java.net.http.HttpClient → ureq. HttpClient.Redirect.NORMAL follows at most
        // five hops and never downgrades HTTPS to HTTP; ureq follows five hops with no scheme
        // rule, its default count being the same five.
        let http = ureq::AgentBuilder::new()
            .redirects(5)
            .timeout_connect(Duration::from_secs(20))
            .build();
        let r = match http.get(url).call() {
            Ok(r) => r,
            // Note: ureq reports 4xx and 5xx as an error; Java reads the code off the
            // response, so both paths report the same message.
            Err(ureq::Error::Status(code, _)) => {
                return Err(io::Error::other(format!(
                    "The download server returned HTTP {}.",
                    code
                )))
            }
            // Note: a transport failure is the IOException Java's send throws; the crate's
            // own message is kept.
            Err(ureq::Error::Transport(t)) => return Err(io::Error::other(t.to_string())),
        };
        if r.status() != 200 {
            return Err(io::Error::other(format!(
                "The download server returned HTTP {}.",
                r.status()
            )));
        }
        let total = r
            .header("content-length")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(-1);
        // Note: HttpResponse.BodyHandlers.ofInputStream() is Response::into_reader(), and
        // try-with-resources is the dropped reader and file.
        let mut input = r.into_reader();
        let mut output = fs::File::create(to)?;
        let mut buf = vec![0u8; 1 << 16];
        let mut done: i64 = 0;
        loop {
            let n = input.read(&mut buf)?;
            // Java's `(n = in.read(buf)) > 0` stops at end of stream too.
            if n == 0 {
                break;
            }
            // Note: HttpClient.send's InterruptedException branch has no counterpart here;
            // the supplier is the only cancellation.
            if cancelled() {
                return Err(io::Error::other("Cancelled."));
            }
            output.write_all(&buf[..n])?;
            done += n as i64;
            progress(step, done, total);
        }
        Ok(())
    }

    /// Refuse a file whose SHA-256 is not the pinned one.
    // Note: MessageDigest.getInstance("SHA-256") is sha2's Sha256 and HexFormat.of().formatHex
    // is format!("{:x}"), both lower-case; NoSuchAlgorithmException cannot happen here.
    pub fn verify(file: &Path, sha256: &str) -> io::Result<()> {
        let mut input = fs::File::open(file)?;
        let mut md = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            md.update(&buf[..n]);
        }
        let got = format!("{:x}", md.finalize());
        if !got.eq_ignore_ascii_case(sha256) {
            return Err(io::Error::other(
                "The download failed checksum verification and was discarded.",
            ));
        }
        Ok(())
    }

    /// Unpack an archive under `dir`. An entry that would land outside it
    /// is refused, and a program or script is made executable, since the archive
    /// format read here does not carry file modes.
    // Note: Path.toAbsolutePath() is std::path::absolute (which also drops "." and a trailing
    // separator); Path.normalize has no std call, so normalize below resolves "." and ".."
    // lexically the way the extraction check needs.
    pub fn unzip(zip: &Path, dir: &Path, cancelled: &dyn Fn() -> bool) -> io::Result<()> {
        let root = normalize(&std::path::absolute(dir)?);
        fs::create_dir_all(&root)?;
        // A macOS app bundle needs its symbolic links and file modes, which this
        // reader drops; the system's own unpacker keeps them, once every name is checked.
        if crate::core::os::MAC {
            Self::unzip_keeping_links(zip, &root, cancelled)?;
            return Ok(());
        }
        // Note: java.util.zip.ZipInputStream → the zip crate's ZipArchive, which reads the
        // central directory first; its entries come in the same order.
        let mut archive = zip::ZipArchive::new(fs::File::open(zip)?)?;
        for i in 0..archive.len() {
            // Java reads the next entry first, then asks whether it was cancelled.
            let mut entry = archive.by_index(i)?;
            if cancelled() {
                return Err(io::Error::other("Cancelled."));
            }
            let name = entry.name().to_string();
            let to = normalize(&root.join(&name));
            if !to.starts_with(&root) {
                return Err(io::Error::other(format!(
                    "The archive contains a path outside the extraction directory: {}",
                    name
                )));
            }
            if entry.is_dir() {
                fs::create_dir_all(&to)?;
                continue;
            }
            // Note: Files.createDirectories(to.getParent()) is skipped at the root, which
            // exists already.
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            // Note: Files.copy(in, to, REPLACE_EXISTING) is File::create, which truncates,
            // followed by a stream copy.
            let mut out = fs::File::create(&to)?;
            io::copy(&mut entry, &mut out)?;
            if Self::runnable(&to)? {
                // Note: File.setExecutable(true, false) asks for the execute bit of owner,
                // group and others; std has no such call, so the mode is read and ORed with 0o111
                // on unix. Windows has no execute bit and setExecutable does nothing there, so
                // the other branch is empty. As in Java, the call's result is ignored.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = fs::metadata(&to) {
                        let mut perms = meta.permissions();
                        perms.set_mode(perms.mode() | 0o111);
                        let _ = fs::set_permissions(&to, perms);
                    }
                }
            }
        }
        Ok(())
    }

    fn unzip_keeping_links(
        zip: &Path,
        root: &Path,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        // Note: java.util.zip.ZipFile → the zip crate's ZipArchive, and
        // Collections.list(z.entries()) → 0..len with by_index.
        let mut archive = zip::ZipArchive::new(fs::File::open(zip)?)?;
        for i in 0..archive.len() {
            let entry = archive.by_index(i)?;
            if !normalize(&root.join(entry.name())).starts_with(root) {
                return Err(io::Error::other(format!(
                    "The archive contains a path outside the extraction directory: {}",
                    entry.name()
                )));
            }
        }
        if cancelled() {
            return Err(io::Error::other("Cancelled."));
        }
        // Note: ProcessBuilder(...).redirectErrorStream(true).start() is std::process::Command;
        // std cannot merge the two streams, so both are captured and joined before trimming.
        let out = Command::new("/usr/bin/ditto")
            .arg("-x")
            .arg("-k")
            .arg(zip)
            .arg(root)
            .output()?;
        let mut said_bytes = out.stdout;
        said_bytes.extend_from_slice(&out.stderr);
        let said = String::from_utf8_lossy(&said_bytes).trim().to_string();
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "Could not unpack the download: {}",
                said
            )));
        }
        Ok(())
    }

    /// A native program (ELF) or a script with an interpreter line.
    // Note: readNBytes(head, 0, 4) blocks until four bytes or the end of the file, which is
    // take(4).read_to_end.
    pub fn runnable(file: &Path) -> io::Result<bool> {
        let mut head: Vec<u8> = Vec::new();
        fs::File::open(file)?.take(4).read_to_end(&mut head)?;
        let n = head.len();
        Ok(
            (n == 4 && head[0] == 0x7F && head[1] == b'E' && head[2] == b'L' && head[3] == b'F')
                || (n >= 2 && head[0] == b'#' && head[1] == b'!'),
        )
    }

    // Note: Files.walk(p) does not follow links and yields the tree, so the recursion visits
    // children first to leave each directory empty before removing it.
    fn delete_tree(p: &Path) -> io::Result<()> {
        // Note: Files.exists(p, LinkOption.NOFOLLOW_LINKS) → symlink_metadata().is_ok(); a
        // failed query counts as absent, as Files.exists returns false.
        let meta = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(_) => return Ok(()),
        };
        if meta.is_dir() {
            for entry in fs::read_dir(p)? {
                Self::delete_tree(&entry?.path())?;
            }
            // Note: Files.deleteIfExists removes an empty directory too, which needs remove_dir.
            return match fs::remove_dir(p) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            };
        }
        remove_if_exists(p)
    }
}

// Note: Files.createTempDirectory(dir, prefix) has no std counterpart: it creates a new
// directory named `prefix` plus a unique suffix, retries on collision, and uses POSIX mode
// rwx------. The suffix is the process id and a counter rather than a random long; DirBuilderExt
// asks mkdir for the mode.
fn create_temp_directory(dir: &Path, prefix: &str) -> io::Result<PathBuf> {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    loop {
        let candidate = dir.join(format!(
            "{}{}{}",
            prefix,
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&candidate)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(&candidate);
        match created {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
}

// Note: Files.deleteIfExists is remove_file with NotFound swallowed.
fn remove_if_exists(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

// Note: Path.normalize() has no std counterpart; it drops "." and resolves ".." lexically,
// leaving the path absolute or relative as it was, without touching the file system.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                // At the root of an absolute path ".." is the root itself.
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => out.push(Component::ParentDir.as_os_str()),
            },
            Component::Normal(s) => out.push(s),
        }
    }
    out
}
