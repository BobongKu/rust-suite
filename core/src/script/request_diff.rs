use crate::core::http_message::HttpMessage;

/// What changed between two versions of a request, so an action's change is
/// never silent: headers added (`+ Name`), changed (`~ Name`) and
/// removed (`- Name`), then the body's size before and after.
// Note: Java's `private RequestDiff() {}` has no Rust counterpart; the unit struct is
// never constructed.
pub struct RequestDiff;

impl RequestDiff {
    pub fn summarise(before: &HttpMessage, after: &HttpMessage) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if before.raw() == after.raw() {
            return out;
        }
        if before.start_line() != after.start_line() {
            out.push("~ request line".to_string());
        }

        let was = headers(before);
        let now = headers(after);
        for (key, value) in now.iter() {
            if !was.iter().any(|(k, _)| k == key) {
                out.push(format!("+ {}", value.name));
            }
        }
        for (key, value) in now.iter() {
            let old = was.iter().find(|(k, _)| k == key).map(|(_, h)| h);
            if let Some(old) = old {
                if old.values != value.values {
                    out.push(format!("~ {}", value.name));
                }
            }
        }
        for (key, value) in was.iter() {
            if !now.iter().any(|(k, _)| k == key) {
                out.push(format!("- {}", value.name));
            }
        }
        let b = before.body();
        let a = after.body();
        if b != a {
            out.push(format!("body {} -> {} bytes", b.len(), a.len()));
        }
        out
    }
}

/// A header as first spelled, with every value it has, in order.
struct Header {
    name: String,
    values: Vec<String>,
}

// Note: Java's LinkedHashMap keeps insertion order; a Vec of (lower-cased name, Header)
// pairs keeps the same order with the same containsKey/get lookups.
fn headers(m: &HttpMessage) -> Vec<(String, Header)> {
    let mut map: Vec<(String, Header)> = Vec::new();
    for l in m.header_lines() {
        let c = match l.find(':') {
            Some(i) => i as i32,
            None => -1,
        };
        if c <= 0 {
            continue;
        }
        let name = l[..c as usize].trim().to_string();
        let key = name.to_lowercase();
        let value = l[c as usize + 1..].trim().to_string();
        match map.iter().position(|(k, _)| *k == key) {
            Some(i) => map[i].1.values.push(value),
            None => map.push((
                key,
                Header {
                    name,
                    values: vec![value],
                },
            )),
        }
    }
    map
}
