//! The one-line preview kept for every WebSocket frame, which the history shows
//! and a project file carries. A frame may be megabytes, and the preview is 120
//! characters, so the rest of the payload must not be turned into text: hexing a
//! whole 2 MB binary frame allocates hundreds of times its size in garbage, on
//! the single offload thread that every other frame waits behind.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rustsuite_core::core::bytes::{slice, to_hex};
use rustsuite_core::core::project_store::ProjectStore;
use rustsuite_core::core::web_socket_message::{Direction, Op, WebSocketMessage};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

// Note: com.sun.management.ThreadMXBean.getCurrentThreadAllocatedBytes has no std
// equivalent; this counting allocator records the bytes each thread asks the heap for, which is
// what allocatedMb measures, so the same bound is checked the same way. It is local to this
// test binary.
thread_local! {
    static ALLOCATED: Cell<u64> = const { Cell::new(0) };
}

struct CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        if !p.is_null() {
            ALLOCATED.with(|a| a.set(a.get() + layout.size() as u64));
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(layout);
        if !p.is_null() {
            ALLOCATED.with(|a| a.set(a.get() + layout.size() as u64));
        }
        p
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = System.realloc(ptr, layout, new_size);
        if !p.is_null() {
            ALLOCATED.with(|a| a.set(a.get() + new_size as u64));
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn frame(op: Op, payload: &[u8]) -> WebSocketMessage {
    WebSocketMessage::new(
        1,
        Some("example.com".to_string()),
        Direction::S2c,
        op,
        Some(payload.to_vec()),
        false,
    )
}

// Note: `new java.util.Random(3).nextBytes` → rand (the approved java.util.Random mapping);
// the seed is the original's. The assertions read only the preview and the allocation bound, not
// the payload's bytes.
fn random(bytes: usize) -> Vec<u8> {
    let mut p = vec![0u8; bytes];
    let mut r = StdRng::seed_from_u64(3);
    r.fill_bytes(&mut p);
    p
}

/// Heap allocated on this thread by the body, in MB.
fn allocated_mb(body: impl FnOnce()) -> i64 {
    let before = ALLOCATED.with(|a| a.get());
    body();
    ((ALLOCATED.with(|a| a.get()) - before) >> 20) as i64
}

// Note: Files.createTempDirectory("ws-preview-") and deleteOnExit have no std equivalent;
// the same prefix is used under the process temp directory, created fresh and removed at the end.
fn temp_dir() -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "ws-preview-{}-{}-{}",
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir(&p).unwrap();
    p
}

#[test]
fn a_binary_frame_s_preview_is_the_first_120_characters_of_its_hex_then_an_ellipsis() {
    let mut p = vec![0u8; 1000];
    for i in 0..p.len() {
        p[i] = (i & 0xFF) as u8;
    }
    let expected = to_hex(&slice(Some(&p), 0, 60)) + "...";
    let actual = frame(Op::Binary, &p).preview();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == expected,
        "hex preview: expected <{}> but was <{}>",
        expected,
        actual
    );
}

#[test]
fn a_binary_frame_shorter_than_the_preview_is_shown_whole_with_no_ellipsis() {
    let p: [u8; 4] = [0x00, 0x01, 0x7F, 0xFF];
    let actual = frame(Op::Binary, &p).preview();
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        actual == "00017fff",
        "short hex preview: expected <00017fff> but was <{}>",
        actual
    );
}

#[test]
fn previewing_a_2_mb_binary_frame_allocates_a_bounded_amount() {
    let m = frame(Op::Binary, &random(2 << 20));
    let mut preview = String::new();
    let mb = allocated_mb(|| preview = m.preview());
    // Note: Java's String.length() counts UTF-16 code units; the preview is hex and an
    // ellipsis, so bytes and code units are the same here.
    assert!(
        preview.len() == 123,
        "120 characters and an ellipsis: expected <123> but was <{}>",
        preview.len()
    );
    // 2 MB in; a copy of the bytes the preview can show is fine, one
    // formatted string per payload byte is not.
    assert!(
        mb < 32,
        "expected allocated {} MB to preview a 2 MB frame",
        mb
    );
}

#[test]
fn offloading_a_2_mb_binary_frame_allocates_a_bounded_amount() {
    let dir = temp_dir();
    let store = Arc::new(ProjectStore::new(&dir.join("frames.store"), 8 * 1024 * 1024).unwrap());
    let m = frame(Op::Binary, &random(2 << 20));
    let mb = allocated_mb(|| {
        m.offload(&store).unwrap();
    });
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(m.offloaded(), "expected the payload moved to disk");
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        m.preview().len() == 123,
        "120 characters and an ellipsis from the snapshot: expected <123> but was <{}>",
        m.preview().len()
    );
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(
        mb < 48,
        "expected allocated {} MB to offload a 2 MB frame",
        mb
    );
    store.close().unwrap();
    let _ = std::fs::remove_file(dir.join("frames.store"));
    let _ = std::fs::remove_dir(&dir);
}
