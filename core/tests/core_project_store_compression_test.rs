use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsuite_core::core::bytes::{self, bytes};
use rustsuite_core::core::project_store::{ProjectStore, Visitor, BODY, SNAPSHOT};

// Note: Files.createTempDirectory("ostest") has no std equivalent; the same prefix is used
// under the process temp directory with a unique suffix.
fn temp_dir() -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("ostest-{}-{}-{}", std::process::id(), nanos, n));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn a_text_body_takes_far_less_room_than_its_length() {
    let dir = temp_dir();
    let file = dir.join("p.osuite");
    let page = bytes(Some(
        &("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_string()
            + "<p>the same paragraph again</p>\n".repeat(2000).as_str()),
    ));
    let small = bytes(Some("GET / HTTP/1.1\r\n\r\n"));
    {
        let s = ProjectStore::new(&file, 0).unwrap();
        let _off_page = s.append(BODY, &page).unwrap();
        let _off_small = s.append(BODY, &small).unwrap();
        let size = s.size();
        assert!(
            size < (page.len() / 5) as i64,
            "expected stored {} bytes for {}",
            size,
            page.len()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unchanged_snapshot_is_written_once() {
    let dir = temp_dir();
    let file = dir.join("p.osuite");
    let page = bytes(Some(
        &("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_string()
            + "<p>the same paragraph again</p>\n".repeat(2000).as_str()),
    ));
    let small = bytes(Some("GET / HTTP/1.1\r\n\r\n"));
    let snap = bytes(Some(&("settings ".to_string() + "issue text ".repeat(5000).as_str())));
    {
        let s = ProjectStore::new(&file, 0).unwrap();
        let _off_page = s.append(BODY, &page).unwrap();
        let _off_small = s.append(BODY, &small).unwrap();
        let first = s.append_snapshot(&snap).unwrap();
        let again = s.append_snapshot(&snap.clone()).unwrap();
        let changed = s.append_snapshot(&bytes(Some("changed"))).unwrap();
        assert!(first, "expected the first is written");
        assert!(!again, "expected the same again is not");
        assert!(changed, "expected a changed one is");
        assert!(
            s.dead_snapshot_bytes() > 0,
            "expected the replaced one is counted as dead space"
        );
        s.sync().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn everything_reads_back_as_it_was_written() {
    let dir = temp_dir();
    let file = dir.join("p.osuite");
    let page = bytes(Some(
        &("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_string()
            + "<p>the same paragraph again</p>\n".repeat(2000).as_str()),
    ));
    let small = bytes(Some("GET / HTTP/1.1\r\n\r\n"));
    let snap = bytes(Some(&("settings ".to_string() + "issue text ".repeat(5000).as_str())));
    let (off_page, off_small) = {
        let s = ProjectStore::new(&file, 0).unwrap();
        let off_page = s.append(BODY, &page).unwrap();
        let off_small = s.append(BODY, &small).unwrap();
        s.append_snapshot(&snap).unwrap();
        s.append_snapshot(&snap.clone()).unwrap();
        s.append_snapshot(&bytes(Some("changed"))).unwrap();
        s.sync().unwrap();
        (off_page, off_small)
    };
    // Note: Java's lambda over mutable holders is a Visitor implementation here, because
    // scan takes the Visitor interface.
    struct LastSnapshotAndBodies<'a> {
        last_snap: &'a mut Option<Vec<u8>>,
        bodies: &'a mut i32,
    }
    impl Visitor for LastSnapshotAndBodies<'_> {
        fn record(&mut self, type_: u8, _offset: i64, data: Option<&[u8]>) {
            if type_ == SNAPSHOT {
                *self.last_snap = data.map(|d| d.to_vec());
            }
            if type_ == BODY {
                *self.bodies += 1;
            }
        }
    }
    {
        let s = ProjectStore::new(&file, 0).unwrap();
        let mut last_snap: Option<Vec<u8>> = None;
        let mut bodies: i32 = 0;
        {
            let mut vis = LastSnapshotAndBodies {
                last_snap: &mut last_snap,
                bodies: &mut bodies,
            };
            s.scan(Some(&mut vis)).unwrap();
        }
        let got_page = s.read_body(off_page, page.len() as i32).unwrap();
        let got_small = s.read_body(off_small, small.len() as i32).unwrap();
        assert!(got_page == page, "expected the compressed body");
        assert!(got_small == small, "expected the small body, kept plain");
        assert!(
            bodies == 2,
            "both bodies are seen when the file is opened: expected <2> but was <{}>",
            bodies
        );
        let last = bytes::str(last_snap.as_deref());
        assert!(
            last == "changed",
            "the latest snapshot: expected <changed> but was <{}>",
            last
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
