//! Byte-array helpers. Everything here works on raw bytes; HTTP is not text.

pub const CRLF: [u8; 2] = [13, 10];
pub const CRLF2: [u8; 4] = [13, 10, 13, 10];

pub fn index_of(data: Option<&[u8]>, pattern: Option<&[u8]>, from: i32) -> i32 {
    if data.is_none() || pattern.is_none() {
        return -1;
    }
    let data = data.unwrap();
    let pattern = pattern.unwrap();
    if pattern.len() == 0 {
        return -1;
    }
    'outer: for i in std::cmp::max(0, from)..=(data.len() as i32 - pattern.len() as i32) {
        for j in 0..pattern.len() {
            if data[i as usize + j] != pattern[j] {
                continue 'outer;
            }
        }
        return i;
    }
    -1
}

// Note: Java overload indexOf(byte[], byte[]); Rust has no overloading by arity.
pub fn index_of_from_start(data: Option<&[u8]>, pattern: Option<&[u8]>) -> i32 {
    index_of(data, pattern, 0)
}

/// Case-insensitive ASCII search.
pub fn index_of_ignore_case(data: Option<&[u8]>, pattern: Option<&[u8]>, from: i32) -> i32 {
    if data.is_none() || pattern.is_none() {
        return -1;
    }
    let data = data.unwrap();
    let pattern = pattern.unwrap();
    if pattern.len() == 0 {
        return -1;
    }
    'outer: for i in std::cmp::max(0, from)..=(data.len() as i32 - pattern.len() as i32) {
        for j in 0..pattern.len() {
            if lower(data[i as usize + j]) != lower(pattern[j]) {
                continue 'outer;
            }
        }
        return i;
    }
    -1
}

fn lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

pub fn concat(parts: &[Option<&[u8]>]) -> Vec<u8> {
    let mut n = 0usize;
    for p in parts {
        if let Some(p) = p {
            n += p.len();
        }
    }
    let mut out = vec![0u8; n];
    let mut o = 0usize;
    for p in parts {
        if let Some(p) = p {
            out[o..o + p.len()].copy_from_slice(p);
            o += p.len();
        }
    }
    out
}

pub fn slice(data: Option<&[u8]>, from: i32, to: i32) -> Vec<u8> {
    let data = match data {
        Some(data) => data,
        None => return Vec::new(),
    };
    let a = std::cmp::max(0, std::cmp::min(from, data.len() as i32));
    let b = std::cmp::max(a, std::cmp::min(to, data.len() as i32));
    let mut out = vec![0u8; (b - a) as usize];
    out.copy_from_slice(&data[a as usize..b as usize]);
    out
}

/// ISO-8859-1 keeps a 1:1 byte/char mapping, so round-trips are lossless.
pub fn str(b: Option<&[u8]>) -> String {
    match b {
        None => String::new(),
        Some(b) => b.iter().map(|&x| x as char).collect(),
    }
}

pub fn bytes(s: Option<&str>) -> Vec<u8> {
    match s {
        None => Vec::new(),
        Some(s) => s
            .chars()
            .map(|c| if (c as u32) <= 0xff { c as u8 } else { b'?' })
            .collect(),
    }
}

/// Split on CRLF or bare LF, preserving empty lines.
pub fn lines(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        if c == '\n' {
            let mut end = i;
            if end > start && s[..end].ends_with('\r') {
                end -= 1;
            }
            out.push(s[start..end].to_string());
            start = i + 1;
        }
    }
    if start < s.len() {
        out.push(s[start..].to_string());
    }
    out
}

pub fn is_printable_text(data: Option<&[u8]>, limit: i32) -> bool {
    let data = match data {
        Some(data) => data,
        None => return true,
    };
    let n = std::cmp::min(data.len() as i32, limit);
    for i in 0..n {
        let v = (data[i as usize] & 0xff) as i32;
        if v == 9 || v == 10 || v == 13 {
            continue;
        }
        if v < 32 || v > 126 {
            return false;
        }
    }
    true
}

pub fn to_hex(b: &[u8]) -> String {
    let mut sb = String::with_capacity(b.len() * 2);
    for &x in b {
        sb.push_str(&format!("{:02x}", x));
    }
    sb
}
