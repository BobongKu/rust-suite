use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustsuite_core::script::script_library::ScriptLibrary;

/// The library folder: what is in it, and a cheap way to tell that it changed.

fn write(dir: &Path, name: &str, text: &str, modified: u64) {
    // Note: Java's catch (IOException e) { throw new AssertionError(e); } becomes the
    // unwrap panic that Rust's test runner reports for the same failed write or time set.
    let f = dir.join(format!("{}.java", name));
    fs::write(&f, text).unwrap();
    let file = File::options().write(true).open(&f).unwrap();
    let t = UNIX_EPOCH + Duration::from_millis(modified);
    file.set_times(FileTimes::new().set_modified(t)).unwrap();
}

// Note: Files.createTempDirectory("lib-") has no std equivalent; the same prefix is used
// under the process temp directory with a unique suffix.
fn temp_dir() -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("lib-{}-{}-{}", std::process::id(), nanos, n));
    fs::create_dir(&p).unwrap();
    p
}

// Note: System.nanoTime has no std equivalent; epoch nanoseconds give the same unique suffix.
fn a_name_that_is_not_there() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("no-such-folder-{}", nanos)
}

#[test]
fn a_missing_folder_is_an_empty_library() {
    let lib = ScriptLibrary::new(&std::env::temp_dir().join(a_name_that_is_not_there()));
    let n = lib.entries().len();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(n == 0, "no entries: expected <0> but was <{}>", n);
    let n = lib.scripts().len();
    assert!(n == 0, "no scripts: expected <0> but was <{}>", n);
}

#[test]
fn entries_are_the_java_files_by_name_with_their_text_readable() {
    let dir = temp_dir();
    write(&dir, "b", "two", 2000);
    write(&dir, "a", "one", 1000);
    fs::write(dir.join("notes.txt"), "not a script").unwrap();
    let lib = ScriptLibrary::new(&dir);
    let names: Vec<String> = lib.entries().into_iter().map(|e| e.name).collect();
    let expected = ["a".to_string(), "b".to_string()];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // a Java List prints as [a, b], the same join used here.
    assert!(
        names == expected,
        "sorted, scripts only: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        names.join(", ")
    );
    let modified = lib.entries()[0].modified;
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        modified == 1000,
        "modified: expected <1000> but was <{}>",
        modified
    );
    let text = lib.scripts().get("b").cloned();
    assert!(
        text.as_deref() == Some("two"),
        "text: expected <two> but was <{}>",
        text.as_deref().unwrap_or("null")
    );
}

#[test]
fn the_stamp_changes_when_a_script_is_added_written_or_removed_and_not_otherwise() {
    let dir = temp_dir();
    write(&dir, "a", "one", 1000);
    let lib = ScriptLibrary::new(&dir);
    let first = lib.stamp();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message;
    // Expect.isTrue's "expected <what>" is the same text.
    let now = lib.stamp();
    assert!(now == first, "unchanged: expected <{}> but was <{}>", first, now);
    write(&dir, "b", "two", 1000);
    let added = lib.stamp();
    assert!(added != first, "expected added");
    write(&dir, "b", "two", 2000);
    let written = lib.stamp();
    assert!(written != added, "expected written later");
    write(&dir, "b", "longer text", 2000);
    let resized = lib.stamp();
    assert!(resized != written, "expected a different size");
    fs::remove_file(dir.join("b.java")).unwrap();
    let removed = lib.stamp();
    assert!(
        removed == first,
        "removed again: as it was: expected <{}> but was <{}>",
        first,
        removed
    );
}
