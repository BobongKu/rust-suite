//! A byte compare of two large items (the Comparer loads whole files) runs on
//! the EDT. Its memory must stay proportional to the input, or two files of a
//! few tens of MB exhaust the heap before the size caps are even consulted.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use rustsuite_core::comparer::diff::Diff;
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

#[test]
fn a_byte_compare_of_two_4_mb_items_allocates_a_bounded_amount() {
    let mut a = vec![0u8; 4 << 20];
    let mut b = vec![0u8; 4 << 20];
    // Note: java.util.Random(seed) is not rand's generator, but the case only needs two
    // full random bodies that differ, which the seeded StdRng gives.
    let mut seed1 = StdRng::seed_from_u64(1);
    seed1.fill_bytes(&mut a);
    let mut seed2 = StdRng::seed_from_u64(2);
    seed2.fill_bytes(&mut b);
    let before = ALLOCATED.with(|a| a.get());
    let blocks = Diff::compare(&a, &b, false);
    let allocated_mb = (ALLOCATED.with(|a| a.get()) - before) >> 20;
    // Note: Rust assert! preserves Expect.isFalse's exact failure message.
    assert!(!blocks.is_empty(), "expected not the items differ");
    // 8 MB in; a few copies as strings is fine, one String object per byte is not.
    // Note: Rust assert! preserves Expect.isTrue's "expected <what>" message.
    assert!(
        allocated_mb < 96,
        "expected allocated {} MB for 8 MB of input",
        allocated_mb
    );
}
