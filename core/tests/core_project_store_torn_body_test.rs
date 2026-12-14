use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crc32fast::Hasher;

use rustsuite_core::core::bytes::{self, bytes};
use rustsuite_core::core::project_store::{ProjectStore, Visitor, BODY, ENTRY, FRAME, SNAPSHOT};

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

/// A record as the store frames one: length, checksum, type, data.
fn frame(type_: u8, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; FRAME as usize + 1 + data.len()];
    b[FRAME as usize] = type_;
    b[FRAME as usize + 1..].copy_from_slice(data);
    let mut c = Hasher::new();
    c.update(&b[FRAME as usize..]);
    b[0..4].copy_from_slice(&((1 + data.len()) as i32).to_be_bytes());
    b[4..8].copy_from_slice(&(c.finalize() as i32).to_be_bytes());
    b
}

// Note: `new java.util.Random(seed).nextBytes` has no std equivalent; the JDK's 48-bit LCG
// is reproduced here so the test's noise is the same bytes the original test used.
struct JavaRandom {
    seed: u64,
}

impl JavaRandom {
    fn new(seed: u64) -> JavaRandom {
        JavaRandom {
            seed: (seed ^ 0x5DEECE66D) & ((1u64 << 48) - 1),
        }
    }

    fn next(&mut self, bits: u32) -> i32 {
        self.seed = (self.seed.wrapping_mul(0x5DEECE66D).wrapping_add(0xB)) & ((1u64 << 48) - 1);
        (self.seed >> (48 - bits)) as i32
    }

    fn next_bytes(&mut self, bytes: &mut [u8]) {
        let mut i = 0usize;
        while i < bytes.len() {
            let mut rnd = self.next(32);
            let mut n = std::cmp::min(bytes.len() - i, 4);
            while n > 0 {
                bytes[i] = (rnd & 0xFF) as u8;
                i += 1;
                rnd >>= 8;
                n -= 1;
            }
        }
    }
}

#[test]
fn a_crash_inside_a_body_does_not_read_a_record_the_website_put_in_it() {
    let p = temp_file("tornbody-", ".store");
    let mut noise = vec![0u8; 1500];
    let mut more = vec![0u8; 1500];
    JavaRandom::new(7).next_bytes(&mut noise); // will not compress, so it is kept as sent
    JavaRandom::new(8).next_bytes(&mut more);
    let forged = frame(SNAPSHOT, &bytes(Some("forged by the website")));
    let mut body = vec![0u8; noise.len() + forged.len() + more.len()];
    body[0..noise.len()].copy_from_slice(&noise);
    body[noise.len()..noise.len() + forged.len()].copy_from_slice(&forged);
    body[noise.len() + forged.len()..].copy_from_slice(&more);

    let at;
    {
        let s = ProjectStore::new(&p, 1024 * 1024).unwrap();
        s.append(ENTRY, &bytes(Some("entry-1"))).unwrap();
        at = s.append(BODY, &body).unwrap();
        s.close().unwrap();
    }
    // The crash: the body's record is cut after the forged record, before its own end.
    let cut = at + FRAME as i64 + 1 + noise.len() as i64 + forged.len() as i64 + 100;
    {
        let raf = OpenOptions::new().write(true).open(&p).unwrap();
        raf.set_len(cut as u64).unwrap();
    }

    // Note: Java's lambda `(type, offset, data) -> seen.add(...)` is a Visitor
    // implementation here, because scan takes the Visitor interface.
    struct Seen<'a> {
        seen: &'a mut Vec<String>,
    }
    impl Visitor for Seen<'_> {
        fn record(&mut self, type_: u8, _offset: i64, data: Option<&[u8]>) {
            self.seen.push(format!(
                "{}:{}",
                type_,
                if let Some(d) = data {
                    bytes::str(Some(d))
                } else {
                    String::new()
                }
            ));
        }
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
        !seen_str.contains("forged"),
        "expected not the website's record is not read; saw {}",
        seen_str
    );
    let entry_seen = format!("{}:entry-1", ENTRY);
    assert!(
        seen.iter().any(|s| s.as_str() == entry_seen),
        "expected the record before the cut is kept; saw {}",
        seen_str
    );
    let size_after = std::fs::metadata(&p).unwrap().len();
    assert!(
        size_after == at as u64,
        "the torn record is cut off: expected <{}> but was <{}>",
        at,
        size_after
    );
    let _ = std::fs::remove_file(&p);
}
