//! The scripts of one kind in the library folder: their names, files and text.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// One script file: its name (the file name without `.java`), where it is, and when and how large it was last.
///
/// Java record `Entry(String name, Path file, long modified, long size)`.
// Note: Java's record generates equals/hashCode; PartialEq/Eq give the component-wise value
// equality over the same components in the same order.
#[derive(PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub file: PathBuf,
    pub modified: i64,
    pub size: i64,
}

/// The scripts of one kind in the library folder: their names, files and text.
pub struct ScriptLibrary {
    dir: PathBuf,
}

impl ScriptLibrary {
    pub fn new(dir: &Path) -> ScriptLibrary {
        ScriptLibrary {
            dir: dir.to_path_buf(),
        }
    }

    /// The script files, by name. A missing folder or a file that went away while it was listed gives fewer, not an error.
    pub fn entries(&self) -> Vec<Entry> {
        let mut out: Vec<Entry> = Vec::new();
        if !self.dir.is_dir() {
            return out;
        }
        match fs::read_dir(&self.dir) {
            Ok(ds) => {
                for p in ds {
                    // Note: Java's catch (IOException | RuntimeException ignored) skips an
                    // entry the listing fails to hand over; a Rust Err is skipped the same way.
                    let Ok(p) = p else { continue };
                    let file_name = p.file_name();
                    // Note: Files.newDirectoryStream(dir, "*.java") keeps the file names
                    // that end in ".java" (`*` matches no separator and is not dot-shy).
                    let shown = file_name.to_string_lossy();
                    let Some(name) = shown.strip_suffix(".java") else {
                        continue;
                    };
                    let file = p.path();
                    // Note: Java's catch (IOException | RuntimeException ignored) around
                    // getLastModifiedTime and size skips a file that changed or went away while
                    // listed; a failed metadata/modified here skips it the same way.
                    let Ok(md) = fs::metadata(&file) else {
                        continue;
                    };
                    let Ok(modified) = md.modified() else {
                        continue;
                    };
                    out.push(Entry {
                        name: name.to_string(),
                        file,
                        modified: to_millis(modified),
                        size: md.len() as i64,
                    });
                }
            }
            // Note: Java's catch (IOException ignored) around newDirectoryStream keeps the
            // empty list when the folder went away; a Rust Err returns the same empty list.
            Err(_) => {}
        }
        // Note: Java sorts with String.compareTo (UTF-16 code units); Rust's String Ord
        // compares UTF-8 bytes. The two agree for every BMP character and differ only between a
        // supplementary character and one in U+E000..U+FFFF, which file names do not reach here.
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Every script's text, by name.
    pub fn scripts(&self) -> BTreeMap<String, String> {
        // Note: Java's TreeMap<String, String> orders by String.compareTo; BTreeMap orders
        // by Rust's String Ord, the same order as entries() above.
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for e in self.entries() {
            // Note: Java's catch (IOException | RuntimeException ignored) skips a file that
            // changed or was removed while read; read_to_string's Err (including invalid UTF-8,
            // which Files.readString reports as MalformedInputException) is skipped the same way.
            if let Ok(text) = fs::read_to_string(&e.file) {
                out.insert(e.name, text);
            }
        }
        out
    }

    /// A number that changes when a script is added, removed or written: cheap to ask, with no file read.
    pub fn stamp(&self) -> i64 {
        let mut h: i64 = 17;
        for e in self.entries() {
            // Note: Java's long arithmetic wraps; wrapping_ keeps the same 64-bit value.
            h = 31i64
                .wrapping_mul(
                    31i64
                        .wrapping_mul(31i64.wrapping_mul(h).wrapping_add(hash_code(&e.name) as i64))
                        .wrapping_add(e.modified),
                )
                .wrapping_add(e.size);
        }
        h
    }
}

// Note: FileTime.toMillis is epoch seconds * 1000 + nanos / 1_000_000, which floors the
// milliseconds; SystemTime's duration before the epoch rounds up, so the negative case floors too.
fn to_millis(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(((e.duration().as_nanos() + 999_999) / 1_000_000) as i64),
    }
}

// Note: String.hashCode is a 32-bit hash over UTF-16 code units, s[0]*31^(n-1) + ... +
// s[n-1], and the int is widened to long at the call site; the 32-bit wrap and the sign are kept.
fn hash_code(s: &str) -> i32 {
    let mut h: i32 = 0;
    for unit in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(unit as i32);
    }
    h
}
