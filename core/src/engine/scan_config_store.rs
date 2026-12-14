//! Named scan configurations saved on disk, one properties file each under
//! `~/.opensuite/scan-configs`. The New scan wizard saves and loads them,
//! and Settings > Configuration library lists and removes them.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use regex::Regex;

use super::scan_config::{Options, ScanConfig, Skip};

// Note: Java's `private ScanConfigStore() {}` constructor has no Rust counterpart; the type
// has no state.
pub struct ScanConfigStore;

const EXT: &str = ".properties";

impl ScanConfigStore {
    // Note: Java's package-private static; the class and its tests live in one package, which
    // is the crate here.
    pub(crate) fn dir() -> PathBuf {
        // Note: JDK `System.getProperty("user.home")` has no std equivalent; HOME (or
        // USERPROFILE on Windows) is the same directory. Java's Path.of would throw
        // NullPointerException when the property is absent, so a missing home panics rather than
        // inventing a directory.
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .expect("user.home");
        Path::new(&home).join(".opensuite").join("scan-configs")
    }

    /// A file-safe form of the name, keeping it readable.
    fn file_name(name: &str) -> String {
        // Note: Java's String.replaceAll compiles the same pattern on each call; the pattern
        // and the replacement are unchanged. Java's regex works on code points, as the regex crate
        // does.
        Regex::new("[^A-Za-z0-9 ._-]")
            .unwrap()
            .replace_all(java_trim(name), "_")
            .into_owned()
            + EXT
    }

    /// The saved names, sorted, ignoring case.
    pub fn names() -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let d = Self::dir();
        if !d.is_dir() {
            return out;
        }
        // Note: Files.list plus the `catch (IOException ignored)` becomes read_dir with its
        // error swallowed; names are decoded lossily, as Path.toString replaces undecodable bytes.
        if let Ok(entries) = std::fs::read_dir(&d) {
            for entry in entries.flatten() {
                let n = entry.file_name().to_string_lossy().into_owned();
                if n.ends_with(EXT) {
                    out.push(n[..n.len() - EXT.len()].to_string());
                }
            }
        }
        out.sort_by(|a, b| case_insensitive_order(a, b));
        out
    }

    pub fn exists(name: &str) -> bool {
        Self::dir().join(Self::file_name(name)).exists()
    }

    pub fn save(name: &str, c: &ScanConfig) -> io::Result<()> {
        std::fs::create_dir_all(Self::dir())?;
        let mut p = Properties::new();
        p.set_property("name", java_trim(name));
        p.set_property("crawlDepth", &c.crawl_depth.to_string());
        p.set_property("crawlDurationMin", &c.crawl_duration_min.to_string());
        p.set_property("submitForms", &c.submit_forms.to_string());
        p.set_property("ajaxSpider", &c.ajax_spider.to_string());
        p.set_property("ajaxMaxDurationMin", &c.ajax_max_duration_min.to_string());
        p.set_property("ajaxMaxDepth", &c.ajax_max_depth.to_string());
        p.set_property("ajaxMaxStates", &c.ajax_max_states.to_string());
        p.set_property("attackStrength", &c.attack_strength);
        p.set_property("alertThreshold", &c.alert_threshold);
        p.set_property("injectableMask", &c.injectable_mask.to_string());
        p.set_property("rpcMask", &c.rpc_mask.to_string());
        p.set_property("delayMs", &c.delay_ms.to_string());
        p.set_property("scanDurationMin", &c.scan_duration_min.to_string());
        let o = &c.more;
        p.set_property("robots", &o.robots.to_string());
        p.set_property("sitemap", &o.sitemap.to_string());
        p.set_property("hiddenLinks", &o.hidden_links.to_string());
        p.set_property("clickAll", &o.click_all.to_string());
        p.set_property("userAgent", &o.user_agent);
        p.set_property("crawlTimeoutSecs", &o.crawl_timeout_secs.to_string());
        p.set_property("auditTimeoutSecs", &o.audit_timeout_secs.to_string());
        p.set_property("maxLocations", &o.max_locations.to_string());
        p.set_property("maxRequests", &o.max_requests.to_string());
        p.set_property("graphqlCommon", &o.graphql_common.to_string());
        p.set_property("sitemapMax", &o.sitemap_max.to_string());
        p.set_property("apiDefinitions", &o.api_definitions.to_string());
        p.set_property("wsdl", &o.wsdl.to_string());
        p.set_property("graphql", &o.graphql.to_string());
        if let Some(skips) = &o.skips {
            p.set_property("skips", &skips.len().to_string());
            for (i, s) in skips.iter().enumerate() {
                // Note: Java's string concatenation renders a null component as "null", so
                // the same text is written for an absent name here.
                p.set_property(
                    &format!("skip.{}", i),
                    &format!(
                        "{}\t{}\t{}\t{}",
                        s.all_tests,
                        s.parameter.as_deref().unwrap_or("null"),
                        s.match_type.as_deref().unwrap_or("null"),
                        s.expression.as_deref().unwrap_or("null")
                    ),
                );
            }
        }
        // Note: try-with-resources closes the stream after store; the File is dropped at the
        // end of this function, and store flushes last.
        let mut out = std::fs::File::create(Self::dir().join(Self::file_name(name)))?;
        p.store(&mut out, "Open Suite scan configuration")
    }

    pub fn load(name: &str) -> io::Result<ScanConfig> {
        let mut p = Properties::new();
        // Note: Files.newInputStream plus Properties.load(InputStream) reads the file as
        // ISO-8859-1, one byte per char, before the same parser runs.
        let bytes = std::fs::read(Self::dir().join(Self::file_name(name)))?;
        let text: String = bytes.iter().map(|b| *b as char).collect();
        if let Err(damaged) = p.load(&text) {
            // A broken escape in the file is reported by Properties as an
            // IllegalArgumentException; the callers expect a file that will not
            // read to be an IOException, and let anything else through.
            // Note: java.io.IOException(String, Throwable) becomes InvalidData with the same
            // message; io::Error carries no separate cause, so the original text is part of it.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the saved configuration is damaged: {}", damaged),
            ));
        }
        let d = ScanConfig::preset(Some("Balanced")); // defaults for anything missing
        Ok(ScanConfig::new_with_more(
            p.get_property_or("name", name),
            Self::num(&p, "crawlDepth", d.crawl_depth),
            Self::num(&p, "crawlDurationMin", d.crawl_duration_min),
            Self::bool(&p, "submitForms", d.submit_forms),
            Self::bool(&p, "ajaxSpider", d.ajax_spider),
            Self::num(&p, "ajaxMaxDurationMin", d.ajax_max_duration_min),
            Self::num(&p, "ajaxMaxDepth", d.ajax_max_depth),
            Self::num(&p, "ajaxMaxStates", d.ajax_max_states),
            p.get_property_or("attackStrength", &d.attack_strength),
            p.get_property_or("alertThreshold", &d.alert_threshold),
            Self::num(&p, "injectableMask", d.injectable_mask),
            Self::num(&p, "rpcMask", d.rpc_mask),
            Self::num(&p, "delayMs", d.delay_ms),
            Self::num(&p, "scanDurationMin", d.scan_duration_min),
            Some(Self::options(&p)),
        ))
    }

    fn options(p: &Properties) -> Options {
        let d = Options::default_options();
        let mut skips: Option<Vec<Skip>> = None;
        if p.get_property("skips").is_some() {
            let mut list: Vec<Skip> = Vec::new();
            // Each skipped parameter is a line of its own, so the file cannot hold
            // more than it has lines; a damaged count past that would otherwise
            // be a loop of up to two billion lookups with the window frozen.
            let mut i: i32 = 0;
            let n = std::cmp::min(Self::num(p, "skips", 0), p.size() as i32);
            while i < n {
                let value = p.get_property_or(&format!("skip.{}", i), "");
                // Note: Java's String.split("\t", 4) keeps trailing empty fields because the
                // limit is positive, which splitn(4, ...) does too.
                let f: Vec<&str> = value.splitn(4, '\t').collect();
                if f.len() == 4 {
                    list.push(Skip {
                        parameter: Some(f[1].to_string()),
                        match_type: Some(f[2].to_string()),
                        expression: Some(f[3].to_string()),
                        all_tests: java_parse_boolean(f[0]),
                    });
                }
                i += 1;
            }
            skips = Some(list);
        }
        Options::new(
            Self::bool(p, "robots", d.robots),
            Self::bool(p, "sitemap", d.sitemap),
            Self::bool(p, "hiddenLinks", d.hidden_links),
            Self::bool(p, "clickAll", d.click_all),
            Some(p.get_property_or("userAgent", &d.user_agent)),
            Self::num(p, "crawlTimeoutSecs", d.crawl_timeout_secs),
            Self::num(p, "auditTimeoutSecs", d.audit_timeout_secs),
            Self::num(p, "maxLocations", d.max_locations),
            Self::num(p, "maxRequests", d.max_requests),
            skips,
            Self::bool(p, "graphqlCommon", d.graphql_common),
            Self::num(p, "sitemapMax", d.sitemap_max),
            Self::bool(p, "apiDefinitions", d.api_definitions),
            Self::bool(p, "wsdl", d.wsdl),
            Self::bool(p, "graphql", d.graphql),
        )
    }

    pub fn delete(name: &str) -> bool {
        // Note: Files.deleteIfExists reports whether it removed the file; the IOException
        // branch is the false here.
        std::fs::remove_file(Self::dir().join(Self::file_name(name))).is_ok()
    }

    fn num(p: &Properties, k: &str, def: i32) -> i32 {
        // Note: Integer.parseInt over the trimmed value; NumberFormatException keeps the
        // default. Rust's i32 parse accepts the same leading sign and ASCII digits.
        match java_trim(&p.get_property_or(k, &def.to_string())).parse::<i32>() {
            Ok(v) => v,
            Err(_) => def,
        }
    }

    fn bool(p: &Properties, k: &str, def: bool) -> bool {
        java_parse_boolean(java_trim(&p.get_property_or(
            k,
            if def { "true" } else { "false" },
        )))
    }
}

// Note: Java's String.trim() strips every char <= U+0020, where str::trim strips Unicode
// whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

// Note: Boolean.parseBoolean is "true".equalsIgnoreCase(trimmed); the target is ASCII, so
// ASCII folding is the same comparison.
fn java_parse_boolean(s: &str) -> bool {
    s.eq_ignore_ascii_case("true")
}

// Note: String.CASE_INSENSITIVE_ORDER compares code unit by code unit, trying toUpperCase then
// toLowerCase, and falls back to the length difference; this is that comparator.
fn case_insensitive_order(a: &str, b: &str) -> std::cmp::Ordering {
    let au: Vec<u16> = a.encode_utf16().collect();
    let bu: Vec<u16> = b.encode_utf16().collect();
    let min = std::cmp::min(au.len(), bu.len());
    for i in 0..min {
        let (mut c1, mut c2) = (au[i], bu[i]);
        if c1 != c2 {
            c1 = java_upper(c1);
            c2 = java_upper(c2);
            if c1 != c2 {
                c1 = java_lower(c1);
                c2 = java_lower(c2);
                if c1 != c2 {
                    return c1.cmp(&c2);
                }
            }
        }
    }
    au.len().cmp(&bu.len())
}

// Note: Character.toUpperCase(char) is the Unicode simple mapping; the first char of Rust's
// full uppercase mapping is the same mapping for the names a scan configuration can have.
fn java_upper(unit: u16) -> u16 {
    let Some(c) = char::from_u32(u32::from(unit)) else {
        return unit;
    };
    c.to_uppercase()
        .next()
        .and_then(|u| u16::try_from(u32::from(u)).ok())
        .unwrap_or(unit)
}

// Note: Character.toLowerCase(char) is the Unicode simple mapping; the first char of Rust's
// full lowercase mapping is the same mapping for the names a scan configuration can have.
fn java_lower(unit: u16) -> u16 {
    let Some(c) = char::from_u32(u32::from(unit)) else {
        return unit;
    };
    c.to_lowercase()
        .next()
        .and_then(|u| u16::try_from(u32::from(u)).ok())
        .unwrap_or(unit)
}

// Note: java.util.Properties has no std counterpart and is not on the approved crate list.
// ScanConfigStore uses only new/setProperty/getProperty/getProperty(key, default)/size/
// store(OutputStream, comment)/load(InputStream), so that subset is ported here with Java's file
// format, escapes and the malformed \u IllegalArgumentException that load reports. The same subset
// stands in LoginStore, as every module depends on the JDK class it uses rather than on another
// class. The table is insertion-ordered and a repeated key replaces its value, as Hashtable.put
// does.
struct Properties {
    entries: Vec<(String, String)>,
}

impl Properties {
    // Note: new Properties() is an empty table.
    fn new() -> Properties {
        Properties {
            entries: Vec::new(),
        }
    }

    // Note: Properties.setProperty is Hashtable.put: a repeated key replaces its value.
    fn set_property(&mut self, key: &str, value: &str) {
        if let Some(entry) = self.entries.iter_mut().find(|(k, _)| k == key) {
            entry.1 = value.to_string();
        } else {
            self.entries.push((key.to_string(), value.to_string()));
        }
    }

    // Note: Properties.getProperty(key) returns the value or null.
    fn get_property(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    // Note: Properties.getProperty(key, defaultValue) returns the value or the default.
    fn get_property_or(&self, key: &str, default: &str) -> String {
        self.get_property(key).unwrap_or(default).to_string()
    }

    // Note: Properties.size() is the number of keys in the table; there are no defaults.
    fn size(&self) -> usize {
        self.entries.len()
    }

    // Note: Properties.store(OutputStream, comment) writes the comment, the date comment, then
    // key=value lines over ISO-8859-1; every non-ASCII unit is escaped, so the bytes are ASCII and
    // a UTF-8 writer produces the same file. Java's entry order is unspecified; sorted by key here,
    // and load does not depend on the order.
    fn store<W: Write>(&self, w: &mut W, comment: &str) -> io::Result<()> {
        writeln!(w, "#{}", comment)?;
        // Note: writeDateComment writes "#" and new Date(); Java's Date.toString is
        // "EEE MMM dd HH:mm:ss zzz yyyy" in the default zone, which chrono's Local formats. The
        // line is a comment and is never read back.
        writeln!(
            w,
            "#{}",
            chrono::Local::now().format("%a %b %d %H:%M:%S %Z %Y")
        )?;
        let mut ordered: Vec<&(String, String)> = self.entries.iter().collect();
        ordered.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        for (key, value) in ordered {
            writeln!(
                w,
                "{}={}",
                escape_property(key, true),
                escape_property(value, false)
            )?;
        }
        // Note: store0 ends with bw.flush().
        w.flush()
    }

    // Note: Properties.load(Reader) reads logical lines and splits each at the first unescaped
    // '=', ':' or whitespace; this is that parser over the decoded file text.
    fn load(&mut self, text: &str) -> Result<(), String> {
        for line in logical_lines(text) {
            let limit = line.len();
            let mut key_len = 0usize;
            let mut value_start = limit;
            let mut has_sep = false;
            let mut preceding_backslash = false;
            while key_len < limit {
                let c = line[key_len];
                if (c == '=' || c == ':') && !preceding_backslash {
                    value_start = key_len + 1;
                    has_sep = true;
                    break;
                } else if (c == ' ' || c == '\t' || c == '\u{c}') && !preceding_backslash {
                    value_start = key_len + 1;
                    break;
                }
                preceding_backslash = if c == '\\' {
                    !preceding_backslash
                } else {
                    false
                };
                key_len += 1;
            }
            while value_start < limit {
                let c = line[value_start];
                if c != ' ' && c != '\t' && c != '\u{c}' {
                    if !has_sep && (c == '=' || c == ':') {
                        has_sep = true;
                    } else {
                        break;
                    }
                }
                value_start += 1;
            }
            let key = unescape_property(&line[0..key_len])?;
            let value = unescape_property(&line[value_start..limit])?;
            self.set_property(&key, &value);
        }
        Ok(())
    }
}

// Note: Properties.LineReader builds one logical line per call, skipping comments, blank lines
// and the leading whitespace of continuation lines; this collects the same logical lines.
fn logical_lines(text: &str) -> Vec<Vec<char>> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines: Vec<Vec<char>> = Vec::new();
    let mut line: Vec<char> = Vec::new();
    let mut i = 0usize;
    let mut skip_white_space = true;
    let mut appended_line_begin = false;
    let mut preceding_backslash = false;
    loop {
        if i >= chars.len() {
            if line.is_empty() {
                break;
            }
            if preceding_backslash {
                line.pop();
            }
            lines.push(line);
            break;
        }
        let c = chars[i];
        i += 1;
        if skip_white_space {
            if c == ' ' || c == '\t' || c == '\u{c}' {
                continue;
            }
            if !appended_line_begin && (c == '\r' || c == '\n') {
                continue;
            }
            skip_white_space = false;
            appended_line_begin = false;
        }
        if line.is_empty() && (c == '#' || c == '!') {
            // Note: LineReader's commentLoop consumes this physical line to its end; a
            // backslash in a comment is not a continuation.
            while i < chars.len() {
                let d = chars[i];
                i += 1;
                if d == '\r' || d == '\n' {
                    break;
                }
            }
            skip_white_space = true;
            continue;
        }
        if c != '\n' && c != '\r' {
            line.push(c);
            preceding_backslash = if c == '\\' {
                !preceding_backslash
            } else {
                false
            };
        } else {
            if line.is_empty() {
                skip_white_space = true;
                continue;
            }
            if i >= chars.len() {
                if preceding_backslash {
                    line.pop();
                }
                lines.push(line);
                break;
            }
            if preceding_backslash {
                line.pop();
                skip_white_space = true;
                appended_line_begin = true;
                preceding_backslash = false;
                if c == '\r' && chars[i] == '\n' {
                    i += 1;
                }
            } else {
                lines.push(std::mem::take(&mut line));
                skip_white_space = true;
                appended_line_begin = false;
                preceding_backslash = false;
            }
        }
    }
    lines
}

// Note: Properties.loadConvert decodes \t, \r, \n, \f, \uXXXX and a backslash before any other
// character; it iterates UTF-16 units so an escaped surrogate pair stays a pair. A broken escape is
// the IllegalArgumentException message Properties.load throws.
fn unescape_property(chars: &[char]) -> Result<String, String> {
    let mut out: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c != '\\' {
            let mut units = [0u16; 2];
            out.extend_from_slice(c.encode_utf16(&mut units));
            continue;
        }
        // Note: LineReader excludes an unescaped backslash at the end of a logical line; the
        // guard keeps a malformed tail an error rather than a panic.
        if i >= chars.len() {
            return Err(malformed_escape());
        }
        let escaped = chars[i];
        i += 1;
        if escaped == 'u' {
            if i + 4 > chars.len() {
                return Err(malformed_escape());
            }
            let mut value: u16 = 0;
            for _ in 0..4 {
                let digit = chars[i];
                i += 1;
                value = match digit {
                    '0'..='9' => (value << 4) + (digit as u16 - '0' as u16),
                    'a'..='f' => (value << 4) + 10 + (digit as u16 - 'a' as u16),
                    'A'..='F' => (value << 4) + 10 + (digit as u16 - 'A' as u16),
                    _ => return Err(malformed_escape()),
                };
            }
            out.push(value);
        } else {
            let decoded = match escaped {
                't' => '\t',
                'r' => '\r',
                'n' => '\n',
                'f' => '\u{c}',
                _ => escaped,
            };
            let mut units = [0u16; 2];
            out.extend_from_slice(decoded.encode_utf16(&mut units));
        }
    }
    // Note: Java Strings can hold an unpaired surrogate and Rust strings cannot;
    // from_utf16_lossy replaces one with U+FFFD instead of failing the load.
    Ok(String::from_utf16_lossy(&out))
}

// Note: Properties.saveConvert escapes one key or value; keys escape every space, values only a
// leading one, and store(OutputStream, ...) escapes every non-ASCII unit as \uXXXX.
fn escape_property(s: &str, escape_space: bool) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for (x, unit) in s.encode_utf16().enumerate() {
        if unit > 61 && unit < 127 {
            if unit == b'\\' as u16 {
                out.push('\\');
                out.push('\\');
            } else {
                out.push(char::from_u32(unit as u32).unwrap());
            }
            continue;
        }
        match unit {
            u if u == b' ' as u16 => {
                if x == 0 || escape_space {
                    out.push('\\');
                }
                out.push(' ');
            }
            0x09 => out.push_str("\\t"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x0c => out.push_str("\\f"),
            u if u == b'=' as u16
                || u == b':' as u16
                || u == b'#' as u16
                || u == b'!' as u16 =>
            {
                out.push('\\');
                out.push(char::from_u32(u as u32).unwrap());
            }
            u => {
                if u < 0x0020 || u > 0x007e {
                    out.push_str(&format!("\\u{:04X}", u));
                } else {
                    out.push(char::from_u32(u as u32).unwrap());
                }
            }
        }
    }
    out
}

// Note: the IllegalArgumentException message Properties.load throws for a broken escape.
fn malformed_escape() -> String {
    "Malformed \\uxxxx encoding.".to_string()
}
