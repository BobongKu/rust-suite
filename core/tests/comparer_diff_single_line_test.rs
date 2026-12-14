//! A large item with no line breaks must still be compared, not shown whole as
//! changed.
//!
//! <p>Past the token cap both inputs become line tokens. When neither side holds
//! a line break that leaves one token each, so the line diff can only answer
//! "this token changed" and every byte of the item is coloured, even where the
//! two sides agree. The prefix/suffix split is the fallback the class documents
//! for exactly this case, and it is never reached, because the single line token
//! always fits the cell budget. A 20,000-byte body is compared byte by byte; one
//! byte more and the whole body is reported as modified.

use rustsuite_core::comparer::diff::{Block, Diff, Kind};
use rustsuite_core::core::bytes::bytes;

const RUN: usize = 30_000;

#[test]
fn a_large_single_line_keeps_the_bytes_both_sides_share() {
    let x = "a".repeat(RUN) + "X" + "b".repeat(RUN).as_str();
    let y = "a".repeat(RUN) + "Y" + "b".repeat(RUN).as_str();

    let blocks = Diff::compare(&bytes(Some(&x)), &bytes(Some(&y)), false);

    assert!(
        blocks.len() == 3,
        "blocks of a one-byte change in a large single line: expected <3> but was <{}>",
        blocks.len()
    );
    assert!(
        blocks[0].kind() == Kind::SAME,
        "the block holding the shared prefix: expected <SAME> but was <{:?}>",
        blocks[0].kind()
    );
    assert!(
        blocks[0].left().len() == RUN,
        "the length of the shared prefix: expected <{}> but was <{}>",
        RUN,
        blocks[0].left().len()
    );
    assert!(
        blocks[1].kind() == Kind::MODIFIED,
        "the block holding the changed byte: expected <MODIFIED> but was <{:?}>",
        blocks[1].kind()
    );
    assert!(
        blocks[1].left() == "X",
        "the changed byte on the left: expected <X> but was <{}>",
        blocks[1].left()
    );
    assert!(
        blocks[1].right() == "Y",
        "the changed byte on the right: expected <Y> but was <{}>",
        blocks[1].right()
    );
    assert!(
        blocks[2].kind() == Kind::SAME,
        "the block holding the shared suffix: expected <SAME> but was <{:?}>",
        blocks[2].kind()
    );
    assert!(
        blocks[2].left().len() == RUN,
        "the length of the shared suffix: expected <{}> but was <{}>",
        RUN,
        blocks[2].left().len()
    );
    assert!(
        left(&blocks) == x,
        "the left pane text: expected <{}> but was <{}>",
        x,
        left(&blocks)
    );
    assert!(
        right(&blocks) == y,
        "the right pane text: expected <{}> but was <{}>",
        y,
        right(&blocks)
    );
}

#[test]
fn a_word_changed_on_a_large_single_line_colours_only_that_word() {
    let mut x = String::new();
    let mut y = String::new();
    for i in 0..12_000 {
        x.push('w');
        x.push_str(&i.to_string());
        x.push(' ');
        if i == 6_000 {
            y.push_str("changed");
        } else {
            y.push('w');
            y.push_str(&i.to_string());
        }
        y.push(' ');
    }

    let blocks = Diff::compare(&bytes(Some(&x)), &bytes(Some(&y)), true);

    assert!(
        blocks.len() == 3,
        "blocks of a one-word change in a large single line: expected <3> but was <{}>",
        blocks.len()
    );
    assert!(
        blocks[1].kind() == Kind::MODIFIED,
        "the block holding the changed word: expected <MODIFIED> but was <{:?}>",
        blocks[1].kind()
    );
    assert!(
        blocks[1].left() == "w6000",
        "the changed word on the left: expected <w6000> but was <{}>",
        blocks[1].left()
    );
    assert!(
        blocks[1].right() == "changed",
        "the changed word on the right: expected <changed> but was <{}>",
        blocks[1].right()
    );
    assert!(
        left(&blocks) == x,
        "the left pane text: expected <{}> but was <{}>",
        x,
        left(&blocks)
    );
    assert!(
        right(&blocks) == y,
        "the right pane text: expected <{}> but was <{}>",
        y,
        right(&blocks)
    );
}

#[test]
fn the_same_change_under_the_cap_is_already_shown_byte_by_byte() {
    // 18,001 bytes: under the 20,000-token cap, so the byte diff runs.
    let x = "a".repeat(9_000) + "X" + "b".repeat(9_000).as_str();
    let y = "a".repeat(9_000) + "Y" + "b".repeat(9_000).as_str();

    let blocks = Diff::compare(&bytes(Some(&x)), &bytes(Some(&y)), false);

    assert!(
        blocks.len() == 3,
        "blocks of a one-byte change under the cap: expected <3> but was <{}>",
        blocks.len()
    );
    assert!(
        blocks[1].left() == "X",
        "the changed byte on the left: expected <X> but was <{}>",
        blocks[1].left()
    );
}

#[test]
fn a_large_multi_line_pair_is_still_aligned_by_line() {
    let mut x = String::new();
    let mut y = String::new();
    for i in 0..2_000 {
        if i == 1_000 {
            y.push_str("inserted line\n");
        }
        let line = format!("line {} of a body large enough to pass the byte cap\n", i);
        x.push_str(&line);
        y.push_str(&line);
    }

    let blocks = Diff::compare(&bytes(Some(&x)), &bytes(Some(&y)), false);

    assert!(
        blocks.len() == 3,
        "blocks of one inserted line in a large multi-line body: expected <3> but was <{}>",
        blocks.len()
    );
    assert!(
        blocks[1].kind() == Kind::ADDED,
        "the block holding the inserted line: expected <ADDED> but was <{:?}>",
        blocks[1].kind()
    );
    assert!(
        blocks[1].right() == "inserted line\n",
        "the inserted line: expected <inserted line\n> but was <{}>",
        blocks[1].right()
    );
    assert!(
        left(&blocks) == x,
        "the left pane text: expected <{}> but was <{}>",
        x,
        left(&blocks)
    );
    assert!(
        right(&blocks) == y,
        "the right pane text: expected <{}> but was <{}>",
        y,
        right(&blocks)
    );
}

fn left(blocks: &[Block]) -> String {
    let mut out = String::new();
    for b in blocks {
        out.push_str(b.left());
    }
    out
}

fn right(blocks: &[Block]) -> String {
    let mut out = String::new();
    for b in blocks {
        out.push_str(b.right());
    }
    out
}
