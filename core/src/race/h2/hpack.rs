//! HPACK (RFC 7541), the header compression HTTP/2 uses.
//!
//! The encoder writes every field as a literal header field without indexing
//! (section 6.2.2): one 0x00 byte, the name and the value. It never adds to the
//! dynamic table and never uses the Huffman code; both are legal HPACK and keep
//! the encoder small, which is all a request needs. The decoder is the complete
//! one a client needs for the answers it gets: the static table, a dynamic table
//! with the size updates and eviction rules of section 4, all four field
//! representations, and the Huffman code of Appendix B.
//!
//! A header field is a two-element array, `[name, value]`, and the order
//! given to [`Encoder::encode`] is the order [`Decoder::decode`] returns.
//! Strings are treated as octets (ISO-8859-1), so a value of any byte round-trips
//! unchanged through either direction.
//!
//! What it deliberately does not do: it does not check HTTP/2's rules for
//! header fields themselves (pseudo-headers first, no duplicates, no uppercase,
//! field sizes against SETTINGS_MAX_HEADER_LIST_SIZE). Those belong to the
//! connection layer that calls this codec.

use std::fmt;
use std::sync::OnceLock;

/// RFC 7541 Appendix A, index 1 first; an entry with no value has "".
const STATIC_TABLE: [[&str; 2]; 61] = [
    [":authority", ""],
    [":method", "GET"],
    [":method", "POST"],
    [":path", "/"],
    [":path", "/index.html"],
    [":scheme", "http"],
    [":scheme", "https"],
    [":status", "200"],
    [":status", "204"],
    [":status", "206"],
    [":status", "304"],
    [":status", "400"],
    [":status", "404"],
    [":status", "500"],
    ["accept-charset", ""],
    ["accept-encoding", "gzip, deflate"],
    ["accept-language", ""],
    ["accept-ranges", ""],
    ["accept", ""],
    ["access-control-allow-origin", ""],
    ["age", ""],
    ["allow", ""],
    ["authorization", ""],
    ["cache-control", ""],
    ["content-disposition", ""],
    ["content-encoding", ""],
    ["content-language", ""],
    ["content-length", ""],
    ["content-location", ""],
    ["content-range", ""],
    ["content-type", ""],
    ["cookie", ""],
    ["date", ""],
    ["etag", ""],
    ["expect", ""],
    ["expires", ""],
    ["from", ""],
    ["host", ""],
    ["if-match", ""],
    ["if-modified-since", ""],
    ["if-none-match", ""],
    ["if-range", ""],
    ["if-unmodified-since", ""],
    ["last-modified", ""],
    ["link", ""],
    ["location", ""],
    ["max-forwards", ""],
    ["proxy-authenticate", ""],
    ["proxy-authorization", ""],
    ["range", ""],
    ["referer", ""],
    ["refresh", ""],
    ["retry-after", ""],
    ["server", ""],
    ["set-cookie", ""],
    ["strict-transport-security", ""],
    ["transfer-encoding", ""],
    ["user-agent", ""],
    ["vary", ""],
    ["via", ""],
    ["www-authenticate", ""],
];

// Note: Rust has no nested classes, so Java's Hpack.HpackException, Hpack.Encoder,
// Hpack.Decoder and Hpack.Huffman are the module-level items below, in the same order;
// Java's private Hpack() constructor has no Rust counterpart.

/// A header list that cannot be encoded, or a block that is not valid HPACK.
// Note: Java's checked `HpackException` (serialVersionUID 1L) is this struct; the
// message passed to super(message) is the Display text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpackException {
    message: String,
}

impl HpackException {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for HpackException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HpackException {}

/// Writes a header list as literal fields without indexing.
pub struct Encoder {
    /// The largest dynamic table the peer allows. Nothing here is indexed, so
    /// no size update is ever sent and the field is not read; it is kept so
    /// that the indexing encoder this may grow into starts from the same
    /// ceiling the caller declared.
    // Note: Java keeps this field unread; Rust warns about fields it never reads.
    #[allow(dead_code)]
    max_table_size: i32,
}

impl Encoder {
    // Note: Java throws IllegalArgumentException for a negative size; Rust panics, with the
    // same message.
    pub fn new(max_table_size: i32) -> Self {
        if max_table_size < 0 {
            panic!("maxTableSize < 0");
        }
        Self { max_table_size }
    }

    /// The header list as one HPACK block, in order. Every field is a literal
    /// header field without indexing: a 0x00 byte, the name and the value, both
    /// as plain string literals.
    // Note: a `[String; 2]` field cannot be null or have another length, so Java's
    // "no header list", "a header field is a name and a value" and "null value for <name>"
    // checks are unrepresentable in Rust.
    pub fn encode(&self, headers: &[[String; 2]]) -> Result<Vec<u8>, HpackException> {
        let mut out: Vec<u8> = Vec::new();
        for field in headers {
            let name = &field[0];
            let value = &field[1];
            check_name(name)?;
            check_value(name, value)?;
            out.push(0x00); // 0000 xxxx: literal without indexing, new name
            write_string(&mut out, name);
            write_string(&mut out, value);
        }
        Ok(out)
    }
}

/// Reads header blocks, keeping the dynamic table between them.
pub struct Decoder {
    /// The largest table this decoder allows; the peer may not signal more.
    max_table_size: i32,
    /// The ceiling the peer last signalled, at most maxTableSize.
    table_max_size: i32,
    /// The octets the entries take, each name and value plus the overhead.
    table_size: i32,
    /// Newest first: an HPACK index of 62 is entry 0.
    dynamic: Vec<[String; 2]>,
}

impl Decoder {
    /// The 32 octets of overhead each entry costs (RFC 7541 section 4.1).
    const ENTRY_OVERHEAD: i32 = 32;

    // Note: Java throws IllegalArgumentException for a negative size; Rust panics, with the
    // same message.
    pub fn new(max_table_size: i32) -> Self {
        if max_table_size < 0 {
            panic!("maxTableSize < 0");
        }
        Self {
            max_table_size,
            table_max_size: max_table_size,
            table_size: 0,
            dynamic: Vec::new(),
        }
    }

    /// The fields of one header block, in the order they were encoded. The
    /// dynamic table carries over to the next block, as a connection needs.
    ///
    /// A block that fails may already have changed the table as far as it
    /// got; the connection is broken at that point anyway.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<[String; 2]>, HpackException> {
        let mut out: Vec<[String; 2]> = Vec::new();
        let mut at = 0usize;
        let mut field_seen = false;
        while at < block.len() {
            let first = block[at];
            if (first & 0x80) != 0 {
                // 1xxxxxxx: indexed header field, prefix 7.
                let field = self.field(read_integer(block, &mut at, 7)?)?;
                out.push(Self::copy(field));
                field_seen = true;
            } else if (first & 0x40) != 0 {
                // 01xxxxxx: literal with incremental indexing, prefix 6.
                let name_index = read_integer(block, &mut at, 6)?;
                let name = if name_index == 0 {
                    read_string(block, &mut at)?
                } else {
                    self.field(name_index)?[0].to_string()
                };
                let value = read_string(block, &mut at)?;
                out.push([name.clone(), value.clone()]);
                self.add(&name, &value);
                field_seen = true;
            } else if (first & 0x20) != 0 {
                // 001xxxxx: dynamic table size update, prefix 5, only before fields.
                if field_seen {
                    return Err(HpackException::new(
                        "table size update after the first header field",
                    ));
                }
                let size = read_integer(block, &mut at, 5)?;
                if size > self.max_table_size {
                    return Err(HpackException::new(format!(
                        "table size {} is above the allowed {}",
                        size, self.max_table_size
                    )));
                }
                self.table_max_size = size;
                self.evict_to(size);
            } else {
                // 0000xxxx without indexing, 0001xxxx never indexed: prefix 4.
                let name_index = read_integer(block, &mut at, 4)?;
                let name = if name_index == 0 {
                    read_string(block, &mut at)?
                } else {
                    self.field(name_index)?[0].to_string()
                };
                let value = read_string(block, &mut at)?;
                out.push([name, value]);
                field_seen = true;
            }
        }
        Ok(out)
    }

    /// The field at an HPACK index: 1 to 61 the static table, 62 on the dynamic one.
    fn field(&self, index: i32) -> Result<[&str; 2], HpackException> {
        if index == 0 {
            return Err(HpackException::new("header index 0"));
        }
        if index <= STATIC_TABLE.len() as i32 {
            return Ok(STATIC_TABLE[(index - 1) as usize]);
        }
        let i = (index - STATIC_TABLE.len() as i32 - 1) as usize;
        if i >= self.dynamic.len() {
            return Err(HpackException::new(format!(
                "header index {} is past the table",
                index
            )));
        }
        Ok([self.dynamic[i][0].as_str(), self.dynamic[i][1].as_str()])
    }

    /// A new entry, evicting the oldest ones until it fits (RFC 7541 section 4.4).
    fn add(&mut self, name: &str, value: &str) {
        // Note: Java's String.length() counts UTF-16 code units; every string here is one
        // char per ISO-8859-1 octet, so the char count is that same length.
        let size =
            name.chars().count() as i32 + value.chars().count() as i32 + Self::ENTRY_OVERHEAD;
        if size > self.table_max_size {
            self.dynamic.clear(); // an entry larger than the table empties it
            self.table_size = 0;
            return;
        }
        self.evict_to(self.table_max_size - size);
        self.dynamic.insert(0, [name.to_string(), value.to_string()]);
        self.table_size += size;
    }

    /// Drop the oldest entries until the table is no larger than `limit`.
    fn evict_to(&mut self, limit: i32) {
        while self.table_size > limit && !self.dynamic.is_empty() {
            let last = self.dynamic.pop().unwrap();
            self.table_size -= last[0].chars().count() as i32
                + last[1].chars().count() as i32
                + Self::ENTRY_OVERHEAD;
        }
    }

    /// The table's arrays are never handed out, so a caller cannot damage it.
    fn copy(field: [&str; 2]) -> [String; 2] {
        [field[0].to_string(), field[1].to_string()]
    }
}

/// RFC 7541 section 5.1: a value below the prefix's maximum fits in the
/// prefix's low bits; otherwise those bits are all ones and the rest follows
/// seven bits at a time, the high bit set on every octet but the last.
fn write_integer(out: &mut Vec<u8>, mask: i32, prefix_bits: i32, value: i32) {
    let max = (1 << prefix_bits) - 1;
    if value < max {
        out.push((mask | value) as u8);
        return;
    }
    out.push((mask | max) as u8);
    let mut value = value - max;
    while value >= 128 {
        out.push(((value & 0x7f) | 0x80) as u8);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A string literal: no Huffman bit, the length in a 7-bit prefix, then the octets.
fn write_string(out: &mut Vec<u8>, text: &str) {
    // Note: std has no ISO-8859-1 encoder, so getBytes(ISO_8859_1) is the per-char
    // mapping below, including its '?' for a char above 0xff.
    let octets: Vec<u8> = text
        .chars()
        .map(|c| if (c as u32) > 0xff { b'?' } else { c as u8 })
        .collect();
    write_integer(out, 0x00, 7, octets.len() as i32);
    out.extend_from_slice(&octets);
}

fn check_name(name: &str) -> Result<(), HpackException> {
    if name.is_empty() {
        return Err(HpackException::new("empty header name"));
    }
    for c in name.chars() {
        if (c as u32) > 0xff {
            return Err(HpackException::new(format!(
                "header name is not a byte string: {}",
                name
            )));
        }
        if c >= 'A' && c <= 'Z' {
            return Err(HpackException::new(format!(
                "header name is not lowercase: {}",
                name
            )));
        }
        if c == '\0' || c == '\r' || c == '\n' {
            return Err(HpackException::new(format!(
                "header name has a control character: {}",
                name
            )));
        }
    }
    Ok(())
}

fn check_value(name: &str, value: &str) -> Result<(), HpackException> {
    for c in value.chars() {
        if (c as u32) > 0xff {
            return Err(HpackException::new(format!(
                "value of {} is not a byte string",
                name
            )));
        }
        if c == '\0' || c == '\r' || c == '\n' {
            return Err(HpackException::new(format!(
                "value of {} has a control character",
                name
            )));
        }
    }
    Ok(())
}

/// RFC 7541 section 5.1, reading the first byte's low bits and any continuation octets.
fn read_integer(block: &[u8], at: &mut usize, prefix_bits: i32) -> Result<i32, HpackException> {
    if *at >= block.len() {
        return Err(HpackException::new("truncated integer"));
    }
    let max = (1 << prefix_bits) - 1;
    let mut value = (block[*at] as i32 & max) as i64;
    *at += 1;
    if value < max as i64 {
        return Ok(value as i32);
    }
    let mut shift = 0;
    loop {
        if *at >= block.len() {
            return Err(HpackException::new("truncated integer"));
        }
        let next = block[*at];
        *at += 1;
        value += ((next & 0x7f) as i64) << shift;
        if value > i32::MAX as i64 {
            return Err(HpackException::new("integer too large"));
        }
        if (next & 0x80) == 0 {
            return Ok(value as i32);
        }
        shift += 7;
        if shift > 28 {
            return Err(HpackException::new("integer too large"));
        }
    }
}

/// A string literal: an optional Huffman bit, the length, then that many octets.
fn read_string(block: &[u8], at: &mut usize) -> Result<String, HpackException> {
    if *at >= block.len() {
        return Err(HpackException::new("truncated string"));
    }
    let huffman = (block[*at] & 0x80) != 0;
    let length = read_integer(block, at, 7)?;
    let left = block.len() - *at;
    if length as usize > left {
        return Err(HpackException::new(format!(
            "truncated string: {} octets asked for, {} left",
            length, left
        )));
    }
    let from = *at;
    *at += length as usize;
    if huffman {
        Huffman::decode(block, from, length as usize)
    } else {
        // Note: new String(bytes, ISO_8859_1) is the per-octet char below.
        Ok(block[from..from + length as usize]
            .iter()
            .map(|&b| b as char)
            .collect())
    }
}

/// The Huffman code of RFC 7541 Appendix B, decoded through a binary tree: one
/// node per bit of every code, the symbol at the leaf. The arrays are the
/// standard table: codes and code lengths for the octets 0 to 255 and for EOS.
struct Huffman;

impl Huffman {
    const EOS: i32 = 256;

    const CODES: [i32; 257] = [
        8184, 8388568, 268435426, 268435427, 268435428, 268435429, 268435430, 268435431,
        268435432, 16777194, 1073741820, 268435433, 268435434, 1073741821, 268435435, 268435436,
        268435437, 268435438, 268435439, 268435440, 268435441, 268435442, 1073741822, 268435443,
        268435444, 268435445, 268435446, 268435447, 268435448, 268435449, 268435450, 268435451,
        20, 1016, 1017, 4090, 8185, 21, 248, 2042,
        1018, 1019, 249, 2043, 250, 22, 23, 24,
        0, 1, 2, 25, 26, 27, 28, 29,
        30, 31, 92, 251, 32764, 32, 4091, 1020,
        8186, 33, 93, 94, 95, 96, 97, 98,
        99, 100, 101, 102, 103, 104, 105, 106,
        107, 108, 109, 110, 111, 112, 113, 114,
        252, 115, 253, 8187, 524272, 8188, 16380, 34,
        32765, 3, 35, 4, 36, 5, 37, 38,
        39, 6, 116, 117, 40, 41, 42, 7,
        43, 118, 44, 8, 9, 45, 119, 120,
        121, 122, 123, 32766, 2044, 16381, 8189, 268435452,
        1048550, 4194258, 1048551, 1048552, 4194259, 4194260, 4194261, 8388569,
        4194262, 8388570, 8388571, 8388572, 8388573, 8388574, 16777195, 8388575,
        16777196, 16777197, 4194263, 8388576, 16777198, 8388577, 8388578, 8388579,
        8388580, 2097116, 4194264, 8388581, 4194265, 8388582, 8388583, 16777199,
        4194266, 2097117, 1048553, 4194267, 4194268, 8388584, 8388585, 2097118,
        8388586, 4194269, 4194270, 16777200, 2097119, 4194271, 8388587, 8388588,
        2097120, 2097121, 4194272, 2097122, 8388589, 4194273, 8388590, 8388591,
        1048554, 4194274, 4194275, 4194276, 8388592, 4194277, 4194278, 8388593,
        67108832, 67108833, 1048555, 524273, 4194279, 8388594, 4194280, 33554412,
        67108834, 67108835, 67108836, 134217694, 134217695, 67108837, 16777201, 33554413,
        524274, 2097123, 67108838, 134217696, 134217697, 67108839, 134217698, 16777202,
        2097124, 2097125, 67108840, 67108841, 268435453, 134217699, 134217700, 134217701,
        1048556, 16777203, 1048557, 2097126, 4194281, 2097127, 2097128, 8388595,
        4194282, 4194283, 33554414, 33554415, 16777204, 16777205, 67108842, 8388596,
        67108843, 134217702, 67108844, 67108845, 134217703, 134217704, 134217705, 134217706,
        134217707, 268435454, 134217708, 134217709, 134217710, 134217711, 134217712, 67108846,
        1073741823,
    ];

    const LENGTHS: [u8; 257] = [
        13, 23, 28, 28, 28, 28, 28, 28,
        28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28,
        28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11,
        10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6,
        6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7,
        8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6,
        6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7,
        7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23,
        22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23,
        23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21,
        23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23,
        20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25,
        26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24,
        21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23,
        22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27,
        27, 28, 27, 27, 27, 27, 27, 26,
        30,
    ];

    /// The text of `length` Huffman-coded octets from `from`.
    fn decode(data: &[u8], from: usize, length: usize) -> Result<String, HpackException> {
        let table = tree();
        let mut text = String::with_capacity(length);
        let mut node = 0usize;
        let mut bits = 0;
        let mut ones = true;
        for i in from..from + length {
            let octet = data[i];
            for shift in (0..8).rev() {
                let bit = (octet >> shift) & 1;
                let next = if bit == 0 {
                    table.zero[node]
                } else {
                    table.one[node]
                };
                if next < 0 {
                    return Err(HpackException::new("invalid Huffman code"));
                }
                node = next as usize;
                bits += 1;
                ones &= bit == 1;
                let symbol = table.symbol[node];
                if symbol >= 0 {
                    if symbol == Huffman::EOS {
                        return Err(HpackException::new("Huffman code for EOS in a string"));
                    }
                    text.push(symbol as u8 as char);
                    node = 0;
                    bits = 0;
                    ones = true;
                }
            }
        }
        // What is left must be at most 7 one-bits: a prefix of the EOS code.
        if node != 0 && (bits > 7 || !ones) {
            return Err(HpackException::new(
                "Huffman padding is not a prefix of EOS",
            ));
        }
        Ok(text)
    }
}

/// Children for a 0 bit and a 1 bit; -1 where there is no code.
struct Tree {
    zero: Vec<i32>,
    one: Vec<i32>,
    /// The symbol at a leaf, -1 at an inner node.
    symbol: Vec<i32>,
}

// Note: Java fills ZERO/ONE/SYMBOL in a static initialiser at class load; Rust has no
// static blocks, so the same build runs once behind a std::sync::OnceLock.
static TREE: OnceLock<Tree> = OnceLock::new();

fn tree() -> &'static Tree {
    TREE.get_or_init(|| {
        let mut bits = 0i32;
        for length in Huffman::LENGTHS {
            bits += length as i32;
        }
        let mut zero = vec![-1i32; 1 + bits as usize];
        let mut one = vec![-1i32; 1 + bits as usize];
        let mut symbol = vec![-1i32; 1 + bits as usize];
        let mut nodes = 1i32;
        for sym in 0..=Huffman::EOS as usize {
            let mut node = 0usize;
            for bit in (0..Huffman::LENGTHS[sym] as i32).rev() {
                let child = if ((Huffman::CODES[sym] >> bit) & 1) == 0 {
                    &mut zero
                } else {
                    &mut one
                };
                if child[node] < 0 {
                    child[node] = nodes;
                    nodes += 1;
                }
                node = child[node] as usize;
            }
            symbol[node] = sym as i32;
        }
        Tree { zero, one, symbol }
    })
}
