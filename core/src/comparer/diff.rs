//! The token diff behind a compare window. Modest inputs get a real LCS over
//! words or bytes; past the cap the tokens become lines, and past that a
//! prefix/suffix split, so two large responses can never hang the window.

use std::collections::HashMap;

use crate::core::bytes;

// Note: Rust has no nested type declarations; Java's Diff.Kind is this module-level Kind.
// Note: Java enum values are immutable singletons; Copy/PartialEq/Eq give the same value use.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    SAME,
    DELETED,
    ADDED,
    MODIFIED,
}

/// One aligned span. An empty side means that pane shows nothing here.
// Note: Java's record Block has private fields and String accessors; the accessors below
// borrow the String instead of returning a copy.
pub struct Block {
    kind: Kind,
    left: String,
    right: String,
}

impl Block {
    fn new(kind: Kind, left: String, right: String) -> Block {
        Block { kind, left, right }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn left(&self) -> &str {
        &self.left
    }

    pub fn right(&self) -> &str {
        &self.right
    }
}

/// Tokens per side above which words and bytes give way to lines.
const MAX_TOKENS: usize = 20_000;

/// Cells the LCS table may use; beyond it the tokens are made coarser.
const CELL_BUDGET: i64 = 4_000_000;

const SAME_OP: u8 = 0;
const DELETE_OP: u8 = 1;
const INSERT_OP: u8 = 2;

const DIAGONAL: u8 = 0;
const UP: u8 = 1;
const LEFT: u8 = 2;

// Note: Java's private Diff() {} constructor has no Rust counterpart; the type has no state.
pub struct Diff;

impl Diff {
    pub fn compare(a: &[u8], b: &[u8], words: bool) -> Vec<Block> {
        let left = bytes::str(Some(a));
        let right = bytes::str(Some(b));

        // count before splitting: one String per byte of a big input is the memory cost
        let mut blocks: Option<Vec<Block>> = None;
        if Diff::token_count(&left, words) <= MAX_TOKENS
            && Diff::token_count(&right, words) <= MAX_TOKENS
        {
            blocks = if words {
                Diff::token_diff(&Diff::split_words(&left), &Diff::split_words(&right))
            } else {
                Diff::token_diff(&Diff::split_bytes(&left), &Diff::split_bytes(&right))
            };
        }
        if blocks.is_none() {
            let left_lines = Diff::split_lines(&left);
            let right_lines = Diff::split_lines(&right);
            // One line on each side is one token each, which can only say the whole
            // item changed. Leave that to the prefix/suffix split below.
            if left_lines.len() > 1 || right_lines.len() > 1 {
                blocks = Diff::token_diff(&left_lines, &right_lines);
            }
        }
        match blocks {
            Some(blocks) => blocks,
            None => Diff::coarse(&left, &right),
        }
    }

    pub fn differences(blocks: &[Block]) -> i32 {
        let mut n = 0;
        for b in blocks {
            if b.kind() != Kind::SAME {
                n += 1;
            }
        }
        n
    }

    // ---- tokenising ----

    /// How many tokens the split would give, stopping once it is past the cap.
    fn token_count(s: &str, words: bool) -> usize {
        // Note: Java measures the UTF-16 length; text here comes from Bytes.str, one
        // BMP character per byte, so the character count is the same.
        if !words {
            return s.chars().count();
        }
        let mut count = 0usize;
        let mut space = false;
        let mut i = 0usize;
        while i < s.len() && count <= MAX_TOKENS {
            let c = s[i..].chars().next().unwrap();
            let now = is_whitespace(c);
            if i == 0 || now != space {
                count += 1;
            }
            space = now;
            i += c.len_utf8();
        }
        count
    }

    /// Words and the whitespace between them, each run its own token.
    fn split_words(s: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < s.len() {
            let first = s[i..].chars().next().unwrap();
            let space = is_whitespace(first);
            let mut j = i + first.len_utf8();
            while j < s.len() {
                let c = s[j..].chars().next().unwrap();
                if is_whitespace(c) != space {
                    break;
                }
                j += c.len_utf8();
            }
            out.push(s[i..j].to_string());
            i = j;
        }
        out
    }

    fn split_bytes(s: &str) -> Vec<String> {
        // Note: Java builds one token per UTF-16 code unit; text here comes from Bytes.str,
        // one BMP character per byte, so one token per character is the same split.
        let mut out: Vec<String> = Vec::new();
        for c in s.chars() {
            out.push(c.to_string());
        }
        out
    }

    fn split_lines(s: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut start = 0usize;
        for (i, c) in s.char_indices() {
            if c == '\n' {
                out.push(s[start..i + 1].to_string());
                start = i + 1;
            }
        }
        if start < s.len() {
            out.push(s[start..].to_string());
        }
        out
    }

    // ---- diffing ----

    /// Null when the differing core is too big for an LCS over these tokens.
    fn token_diff(a: &[String], b: &[String]) -> Option<Vec<Block>> {
        let mut head = 0usize;
        while head < a.len() && head < b.len() && a[head] == b[head] {
            head += 1;
        }
        let mut tail = 0usize;
        while tail < a.len() - head
            && tail < b.len() - head
            && a[a.len() - 1 - tail] == b[b.len() - 1 - tail]
        {
            tail += 1;
        }

        let n = a.len() - head - tail;
        let m = b.len() - head - tail;
        if n as i64 * m as i64 > CELL_BUDGET {
            return None;
        }

        let mut out: Vec<Block> = Vec::new();
        if head > 0 {
            Diff::add_same(&mut out, &Diff::join(a, 0, head));
        }
        out.extend(Diff::core(a, head, n, b, head, m));
        if tail > 0 {
            Diff::add_same(&mut out, &Diff::join(a, a.len() - tail, a.len()));
        }
        Some(out)
    }

    fn core(a: &[String], a_from: usize, n: usize, b: &[String], b_from: usize, m: usize) -> Vec<Block> {
        if n == 0 && m == 0 {
            return Vec::new();
        }
        if n == 0 {
            return vec![Block::new(
                Kind::ADDED,
                String::new(),
                Diff::join(b, b_from, b_from + m),
            )];
        }
        if m == 0 {
            return vec![Block::new(
                Kind::DELETED,
                Diff::join(a, a_from, a_from + n),
                String::new(),
            )];
        }

        // intern the tokens so the inner loop only ever compares ints
        let mut ids: HashMap<String, usize> = HashMap::new();
        let mut x = vec![0usize; n];
        let mut y = vec![0usize; m];
        for i in 0..n {
            x[i] = Diff::id(&mut ids, &a[a_from + i]);
        }
        for j in 0..m {
            y[j] = Diff::id(&mut ids, &b[b_from + j]);
        }

        let mut from = vec![vec![0u8; m + 1]; n + 1];
        let mut previous = vec![0usize; m + 1];
        let mut current = vec![0usize; m + 1];
        for i in 1..=n {
            for j in 1..=m {
                if x[i - 1] == y[j - 1] {
                    current[j] = previous[j - 1] + 1;
                    from[i][j] = DIAGONAL;
                } else if previous[j] >= current[j - 1] {
                    current[j] = previous[j];
                    from[i][j] = UP;
                } else {
                    current[j] = current[j - 1];
                    from[i][j] = LEFT;
                }
            }
            std::mem::swap(&mut previous, &mut current);
        }

        let mut ops: Vec<(u8, usize)> = Vec::new();
        let mut i = n;
        let mut j = m;
        while i > 0 || j > 0 {
            if i > 0 && j > 0 && from[i][j] == DIAGONAL {
                ops.push((SAME_OP, a_from + i - 1));
                i -= 1;
                j -= 1;
            } else if j == 0 || (i > 0 && from[i][j] == UP) {
                ops.push((DELETE_OP, a_from + i - 1));
                i -= 1;
            } else {
                ops.push((INSERT_OP, b_from + j - 1));
                j -= 1;
            }
        }
        ops.reverse();
        Diff::blocks(&ops, a, b)
    }

    /// Group the edit script into coloured spans. A deletion that runs straight
    /// into an insertion is a replacement, which both panes show as modified.
    fn blocks(ops: &[(u8, usize)], a: &[String], b: &[String]) -> Vec<Block> {
        let mut out: Vec<Block> = Vec::new();
        let mut k = 0usize;
        while k < ops.len() {
            if ops[k].0 == SAME_OP {
                let mut same = String::new();
                while k < ops.len() && ops[k].0 == SAME_OP {
                    same.push_str(&a[ops[k].1]);
                    k += 1;
                }
                Diff::add_same(&mut out, &same);
            } else {
                let mut deleted = String::new();
                let mut added = String::new();
                while k < ops.len() && ops[k].0 != SAME_OP {
                    let op = ops[k];
                    k += 1;
                    if op.0 == DELETE_OP {
                        deleted.push_str(&a[op.1]);
                    } else {
                        added.push_str(&b[op.1]);
                    }
                }
                if !deleted.is_empty() && !added.is_empty() {
                    out.push(Block::new(Kind::MODIFIED, deleted, added));
                } else if !deleted.is_empty() {
                    out.push(Block::new(Kind::DELETED, deleted, String::new()));
                } else {
                    out.push(Block::new(Kind::ADDED, String::new(), added));
                }
            }
        }
        out
    }

    /// Last resort for inputs too big to tokenise: one modified middle.
    fn coarse(a: &str, b: &str) -> Vec<Block> {
        let a_len = a.chars().count();
        let b_len = b.chars().count();
        let mut head = 0usize;
        for (ca, cb) in a.chars().zip(b.chars()) {
            if ca != cb {
                break;
            }
            head += 1;
        }
        let mut tail = 0usize;
        for (ca, cb) in a.chars().rev().zip(b.chars().rev()) {
            if tail >= a_len - head || tail >= b_len - head {
                break;
            }
            if ca != cb {
                break;
            }
            tail += 1;
        }

        let mut out: Vec<Block> = Vec::new();
        if head > 0 {
            Diff::add_same(&mut out, &char_slice(a, 0, head));
        }
        let middle_left = char_slice(a, head, a_len - tail);
        let middle_right = char_slice(b, head, b_len - tail);
        if !middle_left.is_empty() && !middle_right.is_empty() {
            out.push(Block::new(Kind::MODIFIED, middle_left, middle_right));
        } else if !middle_left.is_empty() {
            out.push(Block::new(Kind::DELETED, middle_left, String::new()));
        } else if !middle_right.is_empty() {
            out.push(Block::new(Kind::ADDED, String::new(), middle_right));
        }
        if tail > 0 {
            Diff::add_same(&mut out, &char_slice(a, a_len - tail, a_len));
        }
        out
    }

    fn add_same(out: &mut Vec<Block>, text: &str) {
        if !text.is_empty() {
            out.push(Block::new(Kind::SAME, text.to_string(), text.to_string()));
        }
    }

    fn id(ids: &mut HashMap<String, usize>, token: &str) -> usize {
        if let Some(&known) = ids.get(token) {
            return known;
        }
        let next = ids.len();
        ids.insert(token.to_string(), next);
        next
    }

    fn join(tokens: &[String], from: usize, to: usize) -> String {
        let mut sb = String::new();
        for i in from..to {
            sb.push_str(&tokens[i]);
        }
        sb
    }
}

// Note: Character.isWhitespace's set differs from Rust's char::is_whitespace: Java counts
// U+001C..U+001F as whitespace and does not count U+0085, U+00A0, U+2007 or U+202F. This copies
// Java's set so the word split is byte-for-byte the original's.
fn is_whitespace(c: char) -> bool {
    match c {
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{1C}' | '\u{1D}' | '\u{1E}' | '\u{1F}' => true,
        '\u{85}' | '\u{A0}' | '\u{2007}' | '\u{202F}' => false,
        _ => c.is_whitespace(),
    }
}

// Note: Java's String.substring counts UTF-16 units; this counts the characters Bytes.str
// produces, one per byte, which is the same split.
fn char_slice(s: &str, from: usize, to: usize) -> String {
    s.chars().skip(from).take(to - from).collect()
}
