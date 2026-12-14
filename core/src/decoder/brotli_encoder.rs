//! Compresses bytes to the brotli format (RFC 7932).
//!
//! Deliberately small: repeated runs are found with hash chains, and each
//! block of the input gets one prefix code for literals, one for commands and
//! one for distances. It does not use the format's built-in dictionary or
//! context modelling, so the output is larger than a full encoder's, and any
//! brotli decoder reads it.

use std::cmp::Ordering;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::LazyLock;

const WINDOW_BITS: i32 = 22;
const MAX_DISTANCE: i32 = (1 << WINDOW_BITS) - 16;
const BLOCK: i32 = 1 << 18;
const MIN_MATCH: i32 = 4;
const HASH_BITS: i32 = 16;
const MAX_CHAIN: i32 = 32;

const LITERALS: usize = 256;
const COMMANDS: usize = 704;
const DISTANCES: usize = 64;

static INSERT_EXTRA: [i32; 24] = [
    0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24,
];
static COPY_EXTRA: [i32; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24,
];
static INSERT_BASE: LazyLock<Vec<i32>> = LazyLock::new(|| BrotliEncoder::bases(0, &INSERT_EXTRA));
static COPY_BASE: LazyLock<Vec<i32>> = LazyLock::new(|| BrotliEncoder::bases(2, &COPY_EXTRA));

/// Which group of 64 command symbols holds an insert and a copy code, by their top bits.
static CELL: [[i32; 3]; 3] = [[2, 3, 6], [4, 5, 8], [7, 9, 10]];

/// The order code length code lengths are written in, and how each length is written.
static LENGTH_ORDER: [i32; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
static LENGTH_CODE: [i32; 6] = [0, 7, 3, 2, 1, 15];
static LENGTH_CODE_BITS: [i32; 6] = [2, 4, 3, 2, 2, 4];

struct Command {
    literals_at: i32,
    insert: i32,
    copy: i32,
    distance: i32,
}

struct Code {
    length: Vec<i32>,
    bits: Vec<i32>,
}

// Note: the Java field `in` is `input` because `in` is a Rust keyword.
pub struct BrotliEncoder<'a> {
    input: &'a [u8],
    out: Vec<u8>,
    pending: i64,
    pending_bits: i32,

    head: Vec<i32>,
    previous: Vec<i32>,
}

impl<'a> BrotliEncoder<'a> {
    fn new(input: &'a [u8]) -> BrotliEncoder<'a> {
        BrotliEncoder {
            input,
            out: Vec::new(),
            pending: 0,
            pending_bits: 0,
            head: vec![-1; 1 << HASH_BITS],
            previous: vec![0; input.len()],
        }
    }

    pub fn encode(data: &[u8]) -> Vec<u8> {
        BrotliEncoder::new(data).run()
    }

    fn run(&mut self) -> Vec<u8> {
        self.write(((WINDOW_BITS - 17) << 1) | 1, 4);
        let mut last_distance = 4; // the format's starting value
        let mut at = 0;
        while at < self.input.len() as i32 {
            last_distance = self.block(
                at,
                std::cmp::min(self.input.len() as i32, at + BLOCK),
                last_distance,
            );
            at += BLOCK;
        }
        self.write(3, 2); // last block, and empty
        if self.pending_bits > 0 {
            self.out.push(self.pending as u8);
        }
        self.out.clone()
    }

    fn block(&mut self, from: i32, to: i32, last_distance: i32) -> i32 {
        let commands = self.commands(from, to);

        let mut literal_count = vec![0; LITERALS];
        let mut command_count = vec![0; COMMANDS];
        let mut distance_count = vec![0; DISTANCES];
        let mut last = last_distance;
        for c in &commands {
            command_count[Self::symbol(c) as usize] += 1;
            for i in 0..c.insert {
                literal_count[(self.input[(c.literals_at + i) as usize] as i32 & 0xff) as usize] +=
                    1;
            }
            if c.distance > 0 {
                distance_count[Self::distance_symbol(c.distance, last) as usize] += 1;
                last = c.distance;
            }
        }

        self.write(0, 1); // not the last block
        let length = to - from - 1;
        let nibbles = if length < 1 << 16 { 4 } else { 5 };
        self.write(nibbles - 4, 2);
        self.write(length, nibbles * 4);
        self.write(0, 1); // compressed
        self.write(0, 3); // one block type for each of the three kinds
        self.write(0, 6); // no postfix bits, no direct distances
        self.write(0, 2); // literal context mode, unused with a single code
        self.write(0, 2); // one literal code, one distance code
        let literal = self.write_code(&literal_count);
        let command = self.write_code(&command_count);
        let distance = self.write_code(&distance_count);

        last = last_distance;
        for c in &commands {
            self.write_symbol(&command, Self::symbol(c) as usize);
            let insert = Self::code_of(&INSERT_BASE, c.insert);
            let copy = Self::code_of(&COPY_BASE, c.copy);
            self.write(
                c.insert - INSERT_BASE[insert as usize],
                INSERT_EXTRA[insert as usize],
            );
            self.write(c.copy - COPY_BASE[copy as usize], COPY_EXTRA[copy as usize]);
            for i in 0..c.insert {
                self.write_symbol(
                    &literal,
                    (self.input[(c.literals_at + i) as usize] as i32 & 0xff) as usize,
                );
            }
            if c.distance > 0 {
                self.write_symbol(&distance, Self::distance_symbol(c.distance, last) as usize);
                if c.distance != last {
                    let d = c.distance + 3;
                    let bits = Self::extra_bits(c.distance);
                    self.write(d & ((1 << bits) - 1), bits);
                }
                last = c.distance;
            }
        }
        last
    }

    // ---- finding repeats ----

    fn commands(&mut self, from: i32, to: i32) -> Vec<Command> {
        let mut commands = Vec::new();
        let mut literals = from;
        let mut at = from;
        while at < to {
            let mut best = 0;
            let mut distance = 0;
            if at + MIN_MATCH <= to {
                let mut candidate = self.head[self.hash(at) as usize];
                let mut n = 0;
                while n < MAX_CHAIN && candidate >= 0 && at - candidate <= MAX_DISTANCE {
                    let length = self.matching(candidate, at, to);
                    if length > best {
                        best = length;
                        distance = at - candidate;
                    }
                    candidate = self.previous[candidate as usize];
                    n += 1;
                }
            }
            if best >= MIN_MATCH {
                commands.push(Command {
                    literals_at: literals,
                    insert: at - literals,
                    copy: best,
                    distance,
                });
                let end = at + best;
                while at < end {
                    self.remember(at);
                    at += 1;
                }
                literals = at;
            } else {
                self.remember(at);
                at += 1;
            }
        }
        // What is left over: the copy is never reached, as the block ends first.
        if literals < to {
            commands.push(Command {
                literals_at: literals,
                insert: to - literals,
                copy: 2,
                distance: 0,
            });
        }
        commands
    }

    fn remember(&mut self, at: i32) {
        if at + MIN_MATCH > self.input.len() as i32 {
            return;
        }
        let h = self.hash(at) as usize;
        self.previous[at as usize] = self.head[h];
        self.head[h] = at;
    }

    fn hash(&self, at: i32) -> i32 {
        let v = (self.input[at as usize] as i32 & 0xff)
            | (self.input[at as usize + 1] as i32 & 0xff) << 8
            | (self.input[at as usize + 2] as i32 & 0xff) << 16
            | (self.input[at as usize + 3] as i32) << 24;
        ((v.wrapping_mul(0x9E3779B1u32 as i32) as u32) >> (32 - HASH_BITS) as u32) as i32
    }

    fn matching(&self, a: i32, b: i32, to: i32) -> i32 {
        let mut n = 0;
        while b + n < to && self.input[(a + n) as usize] == self.input[(b + n) as usize] {
            n += 1;
        }
        n
    }

    // ---- symbols ----

    fn bases(first: i32, extra: &[i32]) -> Vec<i32> {
        let mut base = vec![0; extra.len()];
        let mut first = first;
        for i in 0..extra.len() {
            base[i] = first;
            first += 1 << extra[i];
        }
        base
    }

    fn code_of(base: &[i32], value: i32) -> i32 {
        let mut i = base.len() as i32 - 1;
        while base[i as usize] > value {
            i -= 1;
        }
        i
    }

    fn symbol(c: &Command) -> i32 {
        let insert = Self::code_of(&INSERT_BASE, c.insert);
        let copy = Self::code_of(&COPY_BASE, c.copy);
        CELL[(insert >> 3) as usize][(copy >> 3) as usize] * 64 + ((insert & 7) << 3) + (copy & 7)
    }

    fn extra_bits(distance: i32) -> i32 {
        30 - (distance + 3).leading_zeros() as i32
    }

    fn distance_symbol(distance: i32, last: i32) -> i32 {
        if distance == last {
            return 0;
        }
        let bits = Self::extra_bits(distance);
        16 + 2 * (bits - 1) + (((distance + 3) >> bits) & 1)
    }

    // ---- prefix codes ----

    /// Builds the prefix code for the counts and writes its description.
    fn write_code(&mut self, count: &[i32]) -> Code {
        let mut used: Vec<i32> = (0..count.len() as i32)
            .filter(|&i| count[i as usize] > 0)
            .collect();
        if used.is_empty() {
            used = vec![0];
        }
        let mut length = vec![0; count.len()];
        if used.len() > 4 {
            length = Self::lengths(count, 15);
            self.write_lengths(&length);
        } else {
            // Up to four symbols are listed, and how many there are gives their lengths.
            let shape: [[i32; 4]; 4] = [[0, 0, 0, 0], [1, 1, 0, 0], [1, 2, 2, 0], [2, 2, 2, 2]];
            self.write(1, 2);
            self.write(used.len() as i32 - 1, 2);
            let symbol_bits = 32 - (count.len() as i32 - 1).leading_zeros() as i32;
            for i in 0..used.len() {
                length[used[i] as usize] = shape[used.len() - 1][i];
                self.write(used[i], symbol_bits);
            }
            if used.len() == 4 {
                self.write(0, 1);
            }
        }
        let bits = Self::canonical(&length);
        Code { length, bits }
    }

    fn write_lengths(&mut self, length: &[i32]) {
        let mut end = length.len();
        while length[end - 1] == 0 {
            end -= 1;
        }
        // Pairs of a symbol and its extra bits. Runs of zeros are kept apart by a plain zero, as two runs in a row would multiply.
        let mut items: Vec<[i32; 2]> = Vec::new();
        let mut i = 0;
        while i < end {
            let mut zeros = 0;
            while i + zeros < end && length[i + zeros] == 0 && zeros < 10 {
                zeros += 1;
            }
            let after_run = !items.is_empty() && items[items.len() - 1][0] == 17;
            if zeros >= 3 && !after_run {
                items.push([17, zeros as i32 - 3]);
                i += zeros;
            } else {
                items.push([length[i], 0]);
                i += 1;
            }
        }
        let mut count = [0; 18];
        for item in &items {
            count[item[0] as usize] += 1;
        }
        let mut item_length = Self::lengths(&count, 5);
        let single = count.iter().filter(|&&c| c > 0).count() == 1;
        if single {
            for i in 0..18 {
                if count[i] > 0 {
                    item_length[i] = 1;
                }
            }
        }

        self.write(0, 2); // no lengths skipped
        let mut space = 32;
        for s in LENGTH_ORDER {
            self.write(
                LENGTH_CODE[item_length[s as usize] as usize],
                LENGTH_CODE_BITS[item_length[s as usize] as usize],
            );
            if item_length[s as usize] > 0 {
                space -= 32 >> item_length[s as usize];
            }
            if space <= 0 {
                break;
            }
        }
        // A lone symbol takes no bits.
        let code = Code {
            length: if single {
                vec![0; 18]
            } else {
                item_length.clone()
            },
            bits: Self::canonical(&item_length),
        };
        for item in &items {
            self.write_symbol(&code, item[0] as usize);
            if item[0] == 17 {
                self.write(item[1], 3);
            }
        }
    }

    /// Huffman code lengths no longer than the limit, by evening out the counts until they fit.
    fn lengths(count: &[i32], limit: i32) -> Vec<i32> {
        let mut floor = 1;
        loop {
            let mut length = vec![0; count.len()];
            let mut queue: BinaryHeap<Reverse<Node>> = BinaryHeap::new();
            for i in 0..count.len() {
                if count[i] > 0 {
                    queue.push(Reverse(Node {
                        weight: std::cmp::max(count[i], floor) as i64,
                        symbol: i as i32,
                        left: None,
                        right: None,
                    }));
                }
            }
            let mut next = count.len() as i32;
            while queue.len() > 1 {
                let Reverse(a) = queue.pop().unwrap();
                let Reverse(b) = queue.pop().unwrap();
                queue.push(Reverse(Node {
                    weight: a.weight + b.weight,
                    symbol: next,
                    left: Some(Box::new(a)),
                    right: Some(Box::new(b)),
                }));
                next += 1;
            }
            let mut longest = 0;
            let mut level: Vec<Node> = if queue.is_empty() {
                Vec::new()
            } else {
                vec![queue.pop().unwrap().0]
            };
            let mut depth = 0;
            while !level.is_empty() {
                let mut below: Vec<Node> = Vec::new();
                for n in level {
                    if n.left.is_none() {
                        length[n.symbol as usize] = depth;
                        longest = depth;
                    } else {
                        below.push(*n.left.unwrap());
                        below.push(*n.right.unwrap());
                    }
                }
                level = below;
                depth += 1;
            }
            if longest <= limit {
                return length;
            }
            floor = floor.wrapping_mul(2);
        }
    }

    /// The bits of each symbol, reversed because the stream is filled from its lowest bit.
    fn canonical(length: &[i32]) -> Vec<i32> {
        let mut bits = vec![0; length.len()];
        let mut code = 0u32;
        for n in 1..=15 {
            for i in 0..length.len() {
                if length[i] == n {
                    bits[i] = (code.reverse_bits() >> (32 - n) as u32) as i32;
                    code += 1;
                }
            }
            code <<= 1;
        }
        bits
    }

    // ---- bits ----

    // Note: Java's write(Code,int) overload is write_symbol; Rust has no overloading.
    fn write_symbol(&mut self, code: &Code, symbol: usize) {
        self.write(code.bits[symbol], code.length[symbol]);
    }

    fn write(&mut self, value: i32, bits: i32) {
        if bits == 0 {
            return;
        }
        self.pending |= (value as i64) << self.pending_bits;
        self.pending_bits += bits;
        while self.pending_bits >= 8 {
            self.out.push(self.pending as u8);
            self.pending = ((self.pending as u64) >> 8) as i64;
            self.pending_bits -= 8;
        }
    }
}

struct Node {
    weight: i64,
    symbol: i32,
    left: Option<Box<Node>>,
    right: Option<Box<Node>>,
}

impl PartialEq for Node {
    fn eq(&self, other: &Node) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Node {}

impl PartialOrd for Node {
    fn partial_cmp(&self, other: &Node) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Node {
    fn cmp(&self, other: &Node) -> Ordering {
        self.weight
            .cmp(&other.weight)
            .then(self.symbol.cmp(&other.symbol))
    }
}
