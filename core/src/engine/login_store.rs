//! Application logins a scan can use: username/password credentials, and
//! recorded login sequences (a script of steps). Saved to
//! `~/.opensuite/library/login/<label>.txt` so they can be reused across
//! scans and projects. Passwords are stored as typed, so keep the folder private.

use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use regex::Regex;

use crate::core::private_files::PrivateFiles;

// Note: Java's `private LoginStore() {}` constructor has no Rust counterpart; the type has no state.
pub struct LoginStore;

// Note: `implements java.io.Serializable` has no Rust counterpart; the fields are the whole
// state and Java's default empty-string field initialisers become the no-argument constructor.
pub struct Credentials {
    pub label: String,
    pub username: String,
    pub password: String,
}

impl Credentials {
    pub fn new() -> Credentials {
        Credentials {
            label: String::new(),
            username: String::new(),
            password: String::new(),
        }
    }

    // Note: Java overloads the constructor; Rust has no overloading, so the fields form
    // has its own name.
    pub fn new_with_label_username_password(
        label: String,
        username: String,
        password: String,
    ) -> Credentials {
        Credentials {
            label,
            username,
            password,
        }
    }
}

// Note: `implements java.io.Serializable` has no Rust counterpart; the fields are the whole
// state and Java's default empty-string field initialisers become the no-argument constructor.
pub struct RecordedLogin {
    pub label: String,
    pub script: String,
    pub status_url: String,
    pub confirmation_text: String,
}

impl RecordedLogin {
    pub fn new() -> RecordedLogin {
        RecordedLogin {
            label: String::new(),
            script: String::new(),
            status_url: String::new(),
            confirmation_text: String::new(),
        }
    }
}

// Note: Java's `load` returns Object (a Credentials or a RecordedLogin, or null), which
// has no Rust counterpart; the enum carries the same two alternatives next to Option.
pub enum Login {
    Credentials(Credentials),
    RecordedLogin(RecordedLogin),
}

impl LoginStore {
    fn dir() -> PathBuf {
        // Note: JDK `System.getProperty("user.home", ".")` has no std equivalent; HOME
        // (or USERPROFILE on Windows) is the same directory, with "." when neither is set.
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .unwrap_or_else(|| ".".into());
        Path::new(&home)
            .join(".opensuite")
            .join("library")
            .join("login")
    }

    pub fn save_credentials(c: &Credentials) -> io::Result<()> {
        let mut p = Properties::new();
        p.set_property("kind", "credentials");
        p.set_property("label", &c.label);
        p.set_property("username", &c.username);
        p.set_property("password", &c.password);
        Self::write(&c.label, &p)
    }

    // Note: Java overloads save(Credentials)/save(RecordedLogin); Rust has no
    // overloading, so each overload carries its parameter type in its name.
    pub fn save_recorded(r: &RecordedLogin) -> io::Result<()> {
        let mut p = Properties::new();
        p.set_property("kind", "recorded");
        p.set_property("label", &r.label);
        p.set_property("script", &r.script);
        p.set_property("statusUrl", &r.status_url);
        p.set_property("confirmationText", &r.confirmation_text);
        Self::write(&r.label, &p)
    }

    fn write(label: &str, p: &Properties) -> io::Result<()> {
        // Note: Java's `private static synchronized void write` takes the class monitor;
        // this mutex stands in for that exclusion.
        static WRITE_LOCK: Mutex<()> = Mutex::new(());
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let d = Self::dir();
        PrivateFiles::ensure_directory(&d)?;
        let name = format!("{}.txt", Self::safe(label));
        let target = d.join(name);
        // Note: Files.createTempFile(dir(), "login-", ".new") is a create_new loop with a
        // random name in the same directory.
        let fresh = create_temp_file(&d)?;
        // Note: Java's try/finally becomes this closure plus the deleteIfExists below; the
        // catch-free close of try-with-resources is the flush and drop of the writer.
        let result: io::Result<()> = (|| {
            PrivateFiles::restrict_file(&fresh);
            let mut w = BufWriter::new(std::fs::File::create(&fresh)?);
            p.store(&mut w, "Open Suite application login")?;
            w.flush()?;
            drop(w);
            // Note: Files.move(fresh, target, StandardCopyOption.REPLACE_EXISTING) is
            // std::fs::rename, which replaces an existing target on both unix and Windows.
            std::fs::rename(&fresh, &target)?;
            PrivateFiles::restrict_file(&target);
            Ok(())
        })();
        // Note: the finally's Files.deleteIfExists(fresh) swallows only NotFound; any other
        // error replaces the result, as an exception thrown from a finally block does.
        match std::fs::remove_file(&fresh) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        result
    }

    pub fn names() -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let d = Self::dir();
        if !d.is_dir() {
            return out;
        }
        // Note: Files.newDirectoryStream(dir(), "*.txt") and the catch (IOException
        // ignore) become read_dir with its error swallowed; names are decoded lossily the way
        // Path.toString replaces undecodable bytes.
        if let Ok(ds) = std::fs::read_dir(&d) {
            for entry in ds.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".txt") {
                    out.push(name[..name.len() - 4].to_string());
                }
            }
        }
        // Note: Collections.sort uses String's natural order over UTF-16 code units;
        // encode_utf16 keeps that order for names outside the BMP.
        out.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        out
    }

    /// Load by name: a Credentials or a RecordedLogin, or null.
    pub fn load(name: &str) -> Option<Login> {
        let f = Self::dir().join(format!("{}.txt", Self::safe(name)));
        if !f.is_file() {
            return None;
        }
        let mut p = Properties::new();
        // Note: try-with-resources plus `catch (IOException | IllegalArgumentException e)
        // { return null; }` becomes this read and parse; a broken escape (the IllegalArgumentException
        // Properties throws) and an unreadable file both return None.
        let mut r = std::fs::File::open(&f).ok()?;
        let mut bytes = Vec::new();
        if r.read_to_end(&mut bytes).is_err() {
            return None;
        }
        // Note: Files.newBufferedReader decodes UTF-8 with replacement, like from_utf8_lossy.
        let text = String::from_utf8_lossy(&bytes);
        if p.load(&text).is_err() {
            return None;
        }
        if p.get_property("kind") == Some("recorded") {
            let mut rl = RecordedLogin::new();
            rl.label = p.get_property_or("label", name);
            rl.script = p.get_property_or("script", "");
            rl.status_url = p.get_property_or("statusUrl", "");
            rl.confirmation_text = p.get_property_or("confirmationText", "");
            return Some(Login::RecordedLogin(rl));
        }
        Some(Login::Credentials(
            Credentials::new_with_label_username_password(
                p.get_property_or("label", name),
                p.get_property_or("username", ""),
                p.get_property_or("password", ""),
            ),
        ))
    }

    fn safe(s: &str) -> String {
        Regex::new("[^A-Za-z0-9 _.-]")
            .unwrap()
            .replace_all(s, "_")
            .into_owned()
    }
}

// Note: java.util.Properties has no std counterpart and is not on the approved crate list;
// LoginStore uses only new/setProperty/getProperty/getProperty(key,default)/store(Writer,comment)/
// load(Reader), so that subset is ported here with Java's file format, escapes and the malformed
// \u IllegalArgumentException that load turns into null. The Hashtable is an insertion-ordered Vec;
// store sorts by key, as the JDK's store does.
struct Properties {
    entries: Vec<(String, String)>,
}

impl Properties {
    // Note: new Properties() is an empty table.
    fn new() -> Properties {
        Properties {
            entries: Vec::new(),
        }
    }

    // Note: Properties.setProperty is Hashtable.put: a repeated key replaces its value.
    fn set_property(&mut self, key: &str, value: &str) {
        if let Some(entry) = self.entries.iter_mut().find(|(k, _)| k == key) {
            entry.1 = value.to_string();
        } else {
            self.entries.push((key.to_string(), value.to_string()));
        }
    }

    // Note: Properties.getProperty(key) returns the value or null.
    fn get_property(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    // Note: Properties.getProperty(key, defaultValue) returns the value or the default.
    fn get_property_or(&self, key: &str, default: &str) -> String {
        self.get_property(key).unwrap_or(default).to_string()
    }

    // Note: Properties.store(Writer, comment) writes the comment, the date comment, then
    // key=value lines; entrySet order, unspecified in Java, is sorted by key here like the JDK.
    fn store<W: Write>(&self, w: &mut W, comment: &str) -> io::Result<()> {
        // Note: writeComments writes "#" and the comment, escaping only characters above
        // \u00ff and newlines; the one caller passes a plain ASCII sentence.
        writeln!(w, "#{}", comment)?;
        // Note: writeDateComment writes "#" and new Date(); Java's Date.toString is
        // "EEE MMM dd HH:mm:ss zzz yyyy" in the default zone, which chrono's Local formats.
        // chrono's %Z for Local is the numeric offset where Java prints the zone abbreviation;
        // the line is a comment and is never read back.
        writeln!(
            w,
            "#{}",
            chrono::Local::now().format("%a %b %d %H:%M:%S %Z %Y")
        )?;
        let mut ordered: Vec<&(String, String)> = self.entries.iter().collect();
        ordered.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        for (key, value) in ordered {
            writeln!(
                w,
                "{}={}",
                escape_property(key, true),
                escape_property(value, false)
            )?;
        }
        // Note: store0 ends with bw.flush().
        w.flush()
    }

    // Note: Properties.load(Reader) reads logical lines and splits each at the first
    // unescaped '=', ':' or whitespace; this is that parser over the decoded file text.
    fn load(&mut self, text: &str) -> io::Result<()> {
        for line in logical_lines(text) {
            let limit = line.len();
            let mut key_len = 0usize;
            let mut value_start = limit;
            let mut has_sep = false;
            let mut preceding_backslash = false;
            while key_len < limit {
                let c = line[key_len];
                if (c == '=' || c == ':') && !preceding_backslash {
                    value_start = key_len + 1;
                    has_sep = true;
                    break;
                } else if (c == ' ' || c == '\t' || c == '\u{c}') && !preceding_backslash {
                    value_start = key_len + 1;
                    break;
                }
                preceding_backslash = if c == '\\' {
                    !preceding_backslash
                } else {
                    false
                };
                key_len += 1;
            }
            while value_start < limit {
                let c = line[value_start];
                if c != ' ' && c != '\t' && c != '\u{c}' {
                    if !has_sep && (c == '=' || c == ':') {
                        has_sep = true;
                    } else {
                        break;
                    }
                }
                value_start += 1;
            }
            let key = unescape_property(&line[0..key_len])?;
            let value = unescape_property(&line[value_start..limit])?;
            self.set_property(&key, &value);
        }
        Ok(())
    }
}

// Note: Properties.LineReader builds one logical line per call, skipping comments, blank
// lines and the leading whitespace of continuation lines; this collects the same logical lines.
fn logical_lines(text: &str) -> Vec<Vec<char>> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines: Vec<Vec<char>> = Vec::new();
    let mut line: Vec<char> = Vec::new();
    let mut i = 0usize;
    let mut skip_white_space = true;
    let mut appended_line_begin = false;
    let mut preceding_backslash = false;
    loop {
        if i >= chars.len() {
            if line.is_empty() {
                break;
            }
            if preceding_backslash {
                line.pop();
            }
            lines.push(line);
            break;
        }
        let c = chars[i];
        i += 1;
        if skip_white_space {
            if c == ' ' || c == '\t' || c == '\u{c}' {
                continue;
            }
            if !appended_line_begin && (c == '\r' || c == '\n') {
                continue;
            }
            skip_white_space = false;
            appended_line_begin = false;
        }
        if line.is_empty() && (c == '#' || c == '!') {
            // Note: LineReader's commentLoop consumes this physical line to its end; a
            // backslash in a comment is not a continuation.
            while i < chars.len() {
                let d = chars[i];
                i += 1;
                if d == '\r' || d == '\n' {
                    break;
                }
            }
            skip_white_space = true;
            continue;
        }
        if c != '\n' && c != '\r' {
            line.push(c);
            preceding_backslash = if c == '\\' {
                !preceding_backslash
            } else {
                false
            };
        } else {
            if line.is_empty() {
                skip_white_space = true;
                continue;
            }
            if i >= chars.len() {
                if preceding_backslash {
                    line.pop();
                }
                lines.push(line);
                break;
            }
            if preceding_backslash {
                line.pop();
                skip_white_space = true;
                appended_line_begin = true;
                preceding_backslash = false;
                if c == '\r' && chars[i] == '\n' {
                    i += 1;
                }
            } else {
                lines.push(std::mem::take(&mut line));
                skip_white_space = true;
                appended_line_begin = false;
                preceding_backslash = false;
            }
        }
    }
    lines
}

// Note: Properties.loadConvert decodes \t, \r, \n, \f, \uXXXX and a backslash before any
// other character; it iterates UTF-16 units so an escaped surrogate pair stays a pair.
fn unescape_property(chars: &[char]) -> io::Result<String> {
    let mut out: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c != '\\' {
            let mut units = [0u16; 2];
            out.extend_from_slice(c.encode_utf16(&mut units));
            continue;
        }
        // Note: LineReader excludes an unescaped backslash at the end of a logical line;
        // the guard keeps a malformed tail an error rather than a panic.
        if i >= chars.len() {
            return Err(malformed_escape());
        }
        let escaped = chars[i];
        i += 1;
        if escaped == 'u' {
            if i + 4 > chars.len() {
                return Err(malformed_escape());
            }
            let mut value: u16 = 0;
            for _ in 0..4 {
                let digit = chars[i];
                i += 1;
                value = match digit {
                    '0'..='9' => (value << 4) + (digit as u16 - '0' as u16),
                    'a'..='f' => (value << 4) + 10 + (digit as u16 - 'a' as u16),
                    'A'..='F' => (value << 4) + 10 + (digit as u16 - 'A' as u16),
                    _ => return Err(malformed_escape()),
                };
            }
            out.push(value);
        } else {
            let decoded = match escaped {
                't' => '\t',
                'r' => '\r',
                'n' => '\n',
                'f' => '\u{c}',
                _ => escaped,
            };
            let mut units = [0u16; 2];
            out.extend_from_slice(decoded.encode_utf16(&mut units));
        }
    }
    // Note: Java Strings can hold an unpaired surrogate and Rust strings cannot;
    // from_utf16_lossy replaces one with U+FFFD instead of failing the load.
    Ok(String::from_utf16_lossy(&out))
}

// Note: Properties.saveConvert escapes one key or value; keys escape every space, values
// only a leading one, and store(Writer, ...) escapes every non-ASCII unit as \uXXXX.
fn escape_property(s: &str, escape_space: bool) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for (x, unit) in s.encode_utf16().enumerate() {
        if unit > 61 && unit < 127 {
            if unit == b'\\' as u16 {
                out.push('\\');
                out.push('\\');
            } else {
                out.push(char::from_u32(unit as u32).unwrap());
            }
            continue;
        }
        match unit {
            u if u == b' ' as u16 => {
                if x == 0 || escape_space {
                    out.push('\\');
                }
                out.push(' ');
            }
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x0c => out.push_str("\\f"),
            u if u == b'=' as u16
                || u == b':' as u16
                || u == b'#' as u16
                || u == b'!' as u16 =>
            {
                out.push('\\');
                out.push(char::from_u32(u as u32).unwrap());
            }
            u => {
                if u < 0x0020 || u > 0x007e {
                    out.push_str(&format!("\\u{:04X}", u));
                } else {
                    out.push(char::from_u32(u as u32).unwrap());
                }
            }
        }
    }
    out
}

// Note: Files.createTempFile(dir(), "login-", ".new") has no std equivalent; a random
// name in the same directory with create_new gives the same exclusive creation, retrying on
// AlreadyExists like the JDK helper does, and creates it owner-only where POSIX modes exist.
fn create_temp_file(d: &Path) -> io::Result<PathBuf> {
    loop {
        let candidate = d.join(format!("login-{}.new", rand::random::<u64>()));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&candidate)
        };
        #[cfg(not(unix))]
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate);
        match created {
            Ok(_) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

// Note: the IllegalArgumentException Properties throws for a broken escape, mapped to
// InvalidData so load can report it without panicking.
fn malformed_escape() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Malformed \\uxxxx encoding.")
}
