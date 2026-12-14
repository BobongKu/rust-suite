use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsuite_core::core::bytes::{self, bytes};
use rustsuite_core::core::project_store::{ProjectStore, Visitor, ENTRY, FRAME, SNAPSHOT};

// Note: Files.createTempFile(prefix, suffix) and deleteOnExit have no std equivalent; the
// same prefix and suffix are used under the process temp directory, created and deleted as Java
// does so the store creates it fresh.
fn temp_file(prefix: &str, suffix: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "{}{}-{}-{}{}",
        prefix,
        std::process::id(),
        nanos,
        n,
        suffix
    ));
    File::create(&p).unwrap();
    std::fs::remove_file(&p).unwrap();
    p
}

// Note: Java's lambda `(type, offset, data) -> seen.add(Bytes.str(data))` is a Visitor
// implementation here, because scan takes the Visitor interface.
struct Seen<'a> {
    seen: &'a mut Vec<String>,
}

impl Visitor for Seen<'_> {
    fn record(&mut self, _type: u8, _offset: i64, data: Option<&[u8]>) {
        self.seen.push(bytes::str(data));
    }
}

#[test]
fn records_after_one_corrupt_index_record_survive_opening_the_project() {
    let p = temp_file("midcorrupt-", ".store");
    let s = ProjectStore::new(&p, 1024 * 1024).unwrap();
    let first = s.append(ENTRY, &bytes(Some("entry-1"))).unwrap();
    s.append(ENTRY, &bytes(Some("entry-2"))).unwrap();
    s.append(ENTRY, &bytes(Some("entry-3"))).unwrap();
    s.append(SNAPSHOT, &bytes(Some("snapshot"))).unwrap();
    s.close().unwrap();
    drop(s);
    let size_before = std::fs::metadata(&p).unwrap().len();

    // One flipped bit inside the first record's data (bit rot, or a
    // reordered write lost in a power cut): its frame is intact.
    {
        let mut raf = OpenOptions::new().read(true).write(true).open(&p).unwrap();
        let at = first + FRAME as i64 + 2;
        raf.seek(SeekFrom::Start(at as u64)).unwrap();
        let mut one = [0u8; 1];
        raf.read_exact(&mut one).unwrap();
        raf.seek(SeekFrom::Start(at as u64)).unwrap();
        raf.write_all(&[one[0] ^ 0x01]).unwrap();
    }

    let mut seen: Vec<String> = Vec::new();
    {
        let mut vis = Seen { seen: &mut seen };
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        r.scan(Some(&mut vis)).unwrap();
        r.close().unwrap();
    }

    let seen_str = format!("[{}]", seen.join(", "));
    assert!(
        seen.iter().any(|s| s.as_str() == "entry-3"),
        "expected a later entry is still read; saw {}",
        seen_str
    );
    assert!(
        seen.iter().any(|s| s.as_str() == "snapshot"),
        "expected the session snapshot after it is still read; saw {}",
        seen_str
    );
    let size_after = std::fs::metadata(&p).unwrap().len();
    assert!(
        size_after == size_before,
        "the file on disk is not cut short at the damaged record: expected <{}> but was <{}>",
        size_before,
        size_after
    );
    let _ = std::fs::remove_file(&p);
}

#[test]
fn a_flipped_bit_in_a_records_length_field_loses_only_that_record_and_appends_land_after_the_rest() {
    let p = temp_file("midcorrupt-", ".store");
    let s = ProjectStore::new(&p, 1024 * 1024).unwrap();
    let first = s.append(ENTRY, &bytes(Some("entry-1"))).unwrap();
    s.append(ENTRY, &bytes(Some("entry-2"))).unwrap();
    s.append(ENTRY, &bytes(Some("entry-3"))).unwrap();
    s.close().unwrap();
    drop(s);
    let size_before = std::fs::metadata(&p).unwrap().len();
    {
        let mut raf = OpenOptions::new().read(true).write(true).open(&p).unwrap();
        raf.seek(SeekFrom::Start((first + 3) as u64)).unwrap(); // low byte of the length
        let mut one = [0u8; 1];
        raf.read_exact(&mut one).unwrap();
        raf.seek(SeekFrom::Start((first + 3) as u64)).unwrap();
        raf.write_all(&[one[0] ^ 0x02]).unwrap();
    }
    let mut seen: Vec<String> = Vec::new();
    {
        let mut vis = Seen { seen: &mut seen };
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        r.scan_with(Some(&mut vis), false).unwrap();
        let size_after = std::fs::metadata(&p).unwrap().len();
        assert!(
            size_after == size_before,
            "a read-only scan does not change the file: expected <{}> but was <{}>",
            size_before,
            size_after
        );
        r.close().unwrap();
    }
    let seen_str = format!("[{}]", seen.join(", "));
    assert!(
        seen_str == "[entry-2, entry-3]",
        "the records after the damaged one are found: expected <[entry-2, entry-3]> but was <{}>",
        seen_str
    );

    seen.clear();
    {
        let mut vis = Seen { seen: &mut seen };
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        r.scan(Some(&mut vis)).unwrap();
        r.append(ENTRY, &bytes(Some("entry-4"))).unwrap();
        r.close().unwrap();
    }
    let want = size_before + FRAME as u64 + 1 + 7;
    let size_after = std::fs::metadata(&p).unwrap().len();
    assert!(
        size_after == want,
        "nothing was cut and the append went to the end: expected <{}> but was <{}>",
        want,
        size_after
    );
    seen.clear();
    {
        let mut vis = Seen { seen: &mut seen };
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        r.scan(Some(&mut vis)).unwrap();
        r.close().unwrap();
    }
    let seen_str = format!("[{}]", seen.join(", "));
    assert!(
        seen_str == "[entry-2, entry-3, entry-4]",
        "the appended record is read back: expected <[entry-2, entry-3, entry-4]> but was <{}>",
        seen_str
    );
    let _ = std::fs::remove_file(&p);
}
