use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsuite_core::core::bytes::bytes;
use rustsuite_core::core::project_store::{ProjectStore, BODY, HEADER};

// Note: Files.createTempFile("bodystore-test-", ".store") and deleteOnExit have no std
// equivalent; the same prefix and suffix are used under the process temp directory, created and
// deleted as Java does so the store creates it fresh.
fn temp() -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "bodystore-test-{}-{}-{}.store",
        std::process::id(),
        nanos,
        n
    ));
    File::create(&p).unwrap();
    std::fs::remove_file(&p).unwrap(); // let the store create it fresh
    p
}

fn pattern(n: i32) -> Vec<u8> {
    let mut b = vec![0u8; n as usize];
    for i in 0..n {
        b[i as usize] = ((i * 31 + 7) & 0xFF) as u8;
    }
    b
}

#[test]
fn bytes_read_back_equal_bytes_written_across_sizes_and_content() {
    let p = temp();
    let s = ProjectStore::new(&p, 8 * 1024 * 1024).unwrap();
    let empty: Vec<u8> = vec![0u8; 0];
    let small = bytes(Some("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"));
    let framed = bytes(Some("HTTP/1.1 200 OK\r\n\r\nbody\r\n\r\nwith blank lines"));
    let binary = pattern(1_000_000); // every byte value, past the cache
    let o_empty = s.append(BODY, &empty).unwrap();
    let o_small = s.append(BODY, &small).unwrap();
    let o_framed = s.append(BODY, &framed).unwrap();
    let o_bin = s.append(BODY, &binary).unwrap();
    assert!(
        s.read_body(o_empty, 0).unwrap() == empty,
        "expected empty body round-trips"
    );
    assert!(
        s.read_body(o_small, small.len() as i32).unwrap() == small,
        "expected request round-trips"
    );
    assert!(
        s.read_body(o_framed, framed.len() as i32).unwrap() == framed,
        "expected blank lines preserved"
    );
    assert!(
        s.read_body(o_bin, binary.len() as i32).unwrap() == binary,
        "expected 1 MB binary round-trips"
    );
    s.close().unwrap();
    drop(s);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn reopening_a_clean_store_reads_every_record_and_appends_after_them() {
    let p = temp();
    {
        let s = ProjectStore::new(&p, 1024 * 1024).unwrap();
        let a = bytes(Some("alpha"));
        let b = pattern(50_000);
        let oa = s.append(BODY, &a).unwrap();
        let ob = s.append(BODY, &b).unwrap();
        s.close().unwrap();
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        r.scan(None).unwrap(); // the open path recovers the append point
        assert!(
            r.read_body(oa, a.len() as i32).unwrap() == a,
            "expected first record survives a reopen"
        );
        assert!(
            r.read_body(ob, b.len() as i32).unwrap() == b,
            "expected second record survives a reopen"
        );
        let c = bytes(Some("gamma"));
        let oc = r.append(BODY, &c).unwrap();
        assert!(
            oc >= ob,
            "expected a new record appends after the recovered ones"
        );
        assert!(
            r.read_body(oc, c.len() as i32).unwrap() == c,
            "expected and reads back"
        );
        r.close().unwrap();
    }
    let _ = std::fs::remove_file(&p);
}

#[test]
fn a_torn_tail_from_a_crash_is_dropped_intact_records_kept() {
    let p = temp();
    {
        let s = ProjectStore::new(&p, 1024 * 1024).unwrap();
        let a = pattern(2000);
        let b = pattern(3000);
        let c = pattern(4000);
        let oa = s.append(BODY, &a).unwrap();
        let ob = s.append(BODY, &b).unwrap();
        let oc = s.append(BODY, &c).unwrap();
        s.close().unwrap();
        // Simulate a crash part-way through writing the third record: chop
        // the last few bytes of its payload so its frame no longer fits.
        let size = std::fs::metadata(&p).unwrap().len();
        {
            let raf = OpenOptions::new().write(true).open(&p).unwrap();
            raf.set_len(size - 5).unwrap();
        }
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        r.scan(None).unwrap(); // the open path detects the torn tail and truncates it
        assert!(
            r.read_body(oa, a.len() as i32).unwrap() == a,
            "expected record before the tear is intact"
        );
        assert!(
            r.read_body(ob, b.len() as i32).unwrap() == b,
            "expected second record before the tear is intact"
        );
        // The torn record's slot is now reused by the next append.
        let d = pattern(1500);
        let od = r.append(BODY, &d).unwrap();
        assert!(
            od == oc,
            "the torn record's offset is reclaimed: expected <{}> but was <{}>",
            oc,
            od
        );
        assert!(
            r.read_body(od, d.len() as i32).unwrap() == d,
            "expected the reclaimed slot reads back the new record"
        );
        r.close().unwrap();
    }
    let _ = std::fs::remove_file(&p);
}

#[test]
fn a_flipped_byte_is_caught_by_the_checksum_not_returned_silently() {
    let p = temp();
    {
        let s = ProjectStore::new(&p, 1024 * 1024).unwrap();
        let a = pattern(1000);
        let oa = s.append(BODY, &a).unwrap();
        s.close().unwrap();
        // Corrupt a byte well inside the payload (past the 8 byte frame).
        {
            let mut raf = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            let at = oa + HEADER as i64; // somewhere in the payload
            raf.seek(SeekFrom::Start(at as u64)).unwrap();
            let mut one = [0u8; 1];
            raf.read_exact(&mut one).unwrap();
            raf.seek(SeekFrom::Start(at as u64)).unwrap();
            raf.write_all(&[one[0] ^ 0xFF]).unwrap();
        }
        let r = ProjectStore::new(&p, 1024 * 1024).unwrap();
        let threw = r.read_body(oa, a.len() as i32).is_err();
        assert!(
            threw,
            "expected a corrupt record is reported, not served as if intact"
        );
        r.close().unwrap();
    }
    let _ = std::fs::remove_file(&p);
}
