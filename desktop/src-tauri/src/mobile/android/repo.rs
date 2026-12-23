//! Pure-Rust Android SDK Repository v2-3 manifest parser, AOSP license hashing,
//! SHA-1-verified streaming downloads, and atomic ZIP extraction.

use super::avd;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const REPO_BASE_URL: &str = "https://dl.google.com/android/repository/";
pub const REPOSITORY_XML_URL: &str = "https://dl.google.com/android/repository/repository2-3.xml";
const MAX_XML_BYTES: u64 = 32 * 1024 * 1024;
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
const EXTRACT_CANCEL_CHECK_INTERVAL: usize = 1024 * 1024;

pub const SYS_IMG_FEEDS: &[(&str, &str)] = &[
    (
        "google_apis",
        "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml",
    ),
    (
        "default",
        "https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml",
    ),
    (
        "aosp_atd",
        "https://dl.google.com/android/repository/sys-img/aosp_atd/sys-img2-3.xml",
    ),
    (
        "google_apis_playstore",
        "https://dl.google.com/android/repository/sys-img/google_apis_playstore/sys-img2-3.xml",
    ),
];

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Revision {
    pub major: u32,
    pub minor: u32,
    pub micro: u32,
    pub preview: u32,
}

impl Revision {
    pub fn display_string(&self) -> String {
        let mut s = if self.micro > 0 {
            format!("{}.{}.{}", self.major, self.minor, self.micro)
        } else if self.minor > 0 {
            format!("{}.{}", self.major, self.minor)
        } else {
            self.major.to_string()
        };
        if self.preview > 0 {
            s.push_str(&format!(" rc{}", self.preview));
        }
        s
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoArchive {
    pub host_os: Option<String>,
    pub host_arch: Option<String>,
    pub size: u64,
    pub sha1: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoPackage {
    pub path: String,
    pub display_name: String,
    pub revision: Revision,
    pub channel: String,
    pub license_id: Option<String>,
    pub archives: Vec<RepoArchive>,
}

#[derive(Clone, Debug, Default)]
pub struct RepoManifest {
    pub licenses: HashMap<String, String>,
    pub packages: Vec<RepoPackage>,
}

pub fn host_repo_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macosx",
        "windows" => "windows",
        "linux" => "linux",
        other => other,
    }
}

pub fn host_repo_arch() -> &'static str {
    match avd::host_arch() {
        "aarch64" => "aarch64",
        "x86_64" => "x64",
        "x86" => "x86",
        other => other,
    }
}

pub fn host_supports_env_setup() -> bool {
    matches!(
        (host_repo_os(), host_repo_arch()),
        ("macosx", "aarch64" | "x64") | ("linux", "x64") | ("windows", "x64")
    )
}

pub fn base_url_for_manifest(manifest_url: &str) -> &str {
    manifest_url
        .rsplit_once('/')
        .map(|(dir, _)| &manifest_url[..dir.len() + 1])
        .unwrap_or(REPO_BASE_URL)
}

fn local_tag_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn attr_value(start: &BytesStart<'_>, name: &str) -> Option<String> {
    start
        .attributes()
        .with_checks(false)
        .flatten()
        .find(|a| local_tag_name(a.key.as_ref()) == name)
        .and_then(|a| {
            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|s| s.into_owned())
        })
}

fn is_valid_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_archive_url(raw_url: &str, base_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Empty archive URL in Android SDK manifest.".to_owned());
    }
    if trimmed.starts_with("https://") {
        if !trimmed.starts_with("https://dl.google.com/") {
            return Err(format!("Disallowed Android SDK archive host: {trimmed}"));
        }
        return Ok(trimmed.to_owned());
    }
    if trimmed.starts_with("http://") || trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(format!("Disallowed Android SDK archive URL: {trimmed}"));
    }
    if trimmed.split('/').any(|seg| seg == ".." || seg.is_empty()) {
        return Err(format!("Invalid relative archive URL: {trimmed}"));
    }
    let prefix = if base_url.ends_with('/') {
        base_url.to_owned()
    } else {
        format!("{base_url}/")
    };
    let full = format!("{prefix}{trimmed}");
    if !full.starts_with("https://dl.google.com/") {
        return Err(format!("Disallowed Android SDK archive host: {full}"));
    }
    Ok(full)
}

fn append_general_ref(target: &mut String, r: &quick_xml::events::BytesRef<'_>) {
    match r.as_ref() {
        "amp" => target.push('&'),
        "lt" => target.push('<'),
        "gt" => target.push('>'),
        "quot" => target.push('"'),
        "apos" => target.push('\''),
        _ => {
            if let Ok(Some(ch)) = r.resolve_char_ref() {
                target.push(ch);
            } else {
                target.push('&');
                target.push_str(r.as_ref());
                target.push(';');
            }
        }
    }
}

pub fn parse_manifest(xml: &str, base_url: &str) -> Result<RepoManifest, String> {
    let mut reader = Reader::from_str(xml);
    let mut manifest = RepoManifest::default();

    let mut current_license: Option<(String, String)> = None;
    let mut current_package: Option<RepoPackage> = None;
    let mut current_archive: Option<RepoArchive> = None;
    let mut in_revision = false;
    let mut in_complete = false;
    let mut active_checksum_is_sha1 = false;
    let mut text_field: Option<String> = None;

    let push_text = |text: &str,
                     current_license: &mut Option<(String, String)>,
                     current_package: &mut Option<RepoPackage>,
                     current_archive: &mut Option<RepoArchive>,
                     in_revision: bool,
                     in_complete: bool,
                     active_checksum_is_sha1: bool,
                     text_field: &Option<String>| {
        if let Some((_, ref mut buf)) = current_license {
            buf.push_str(text);
            return;
        }
        let Some(field) = text_field.as_deref() else {
            return;
        };
        if in_complete {
            if let Some(ref mut ar) = current_archive {
                match field {
                    "size" => {
                        if let Ok(v) = text.trim().parse::<u64>() {
                            ar.size = v;
                        }
                    }
                    "checksum" if active_checksum_is_sha1 => {
                        ar.sha1.push_str(text.trim());
                    }
                    "url" => {
                        ar.url.push_str(text.trim());
                    }
                    _ => {}
                }
            }
            return;
        }
        if let Some(ref mut ar) = current_archive {
            match field {
                "host-os" => {
                    let s = text.trim();
                    if !s.is_empty() {
                        ar.host_os = Some(s.to_owned());
                    }
                }
                "host-arch" => {
                    let s = text.trim();
                    if !s.is_empty() {
                        ar.host_arch = Some(s.to_owned());
                    }
                }
                _ => {}
            }
            return;
        }
        if let Some(ref mut pkg) = current_package {
            if in_revision {
                let Ok(v) = text.trim().parse::<u32>() else {
                    return;
                };
                match field {
                    "major" => pkg.revision.major = v,
                    "minor" => pkg.revision.minor = v,
                    "micro" => pkg.revision.micro = v,
                    "preview" => pkg.revision.preview = v,
                    _ => {}
                }
            } else if field == "display-name" {
                pkg.display_name.push_str(text);
            }
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                match name {
                    "license" => {
                        if let Some(id) = attr_value(&e, "id") {
                            current_license = Some((id, String::new()));
                        }
                    }
                    "remotePackage" => {
                        if let Some(path) = attr_value(&e, "path") {
                            current_package = Some(RepoPackage {
                                path,
                                display_name: String::new(),
                                revision: Revision::default(),
                                channel: String::new(),
                                license_id: None,
                                archives: Vec::new(),
                            });
                        }
                    }
                    "uses-license" => {
                        if let Some(ref mut pkg) = current_package {
                            pkg.license_id = attr_value(&e, "ref");
                        }
                    }
                    "channelRef" => {
                        if let Some(ref mut pkg) = current_package {
                            if let Some(r) = attr_value(&e, "ref") {
                                pkg.channel = r;
                            }
                        }
                    }
                    "revision" if current_package.is_some() => in_revision = true,
                    "display-name" if current_package.is_some() => {
                        text_field = Some("display-name".to_owned());
                    }
                    "major" | "minor" | "micro" | "preview" if in_revision => {
                        text_field = Some(name.to_owned());
                    }
                    "archive" if current_package.is_some() => {
                        current_archive = Some(RepoArchive {
                            host_os: None,
                            host_arch: None,
                            size: 0,
                            sha1: String::new(),
                            url: String::new(),
                        });
                    }
                    "host-os" | "host-arch" if current_archive.is_some() => {
                        text_field = Some(name.to_owned());
                    }
                    "complete" if current_archive.is_some() => in_complete = true,
                    "size" | "url" if in_complete => {
                        text_field = Some(name.to_owned());
                    }
                    "checksum" if in_complete => {
                        let typ = attr_value(&e, "type").unwrap_or_default();
                        active_checksum_is_sha1 = typ.eq_ignore_ascii_case("sha1");
                        text_field = Some("checksum".to_owned());
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                if let Some(ref mut pkg) = current_package {
                    match name {
                        "uses-license" => {
                            pkg.license_id = attr_value(&e, "ref");
                        }
                        "channelRef" => {
                            if let Some(r) = attr_value(&e, "ref") {
                                pkg.channel = r;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::Text(t)) => {
                push_text(
                    t.as_ref(),
                    &mut current_license,
                    &mut current_package,
                    &mut current_archive,
                    in_revision,
                    in_complete,
                    active_checksum_is_sha1,
                    &text_field,
                );
            }
            Ok(Event::CData(c)) => {
                push_text(
                    c.as_ref(),
                    &mut current_license,
                    &mut current_package,
                    &mut current_archive,
                    in_revision,
                    in_complete,
                    active_checksum_is_sha1,
                    &text_field,
                );
            }
            Ok(Event::GeneralRef(r)) => {
                let mut decoded = String::new();
                append_general_ref(&mut decoded, &r);
                push_text(
                    &decoded,
                    &mut current_license,
                    &mut current_package,
                    &mut current_archive,
                    in_revision,
                    in_complete,
                    active_checksum_is_sha1,
                    &text_field,
                );
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let name = local_tag_name(qname.as_ref());
                match name {
                    "license" => {
                        if let Some((id, text)) = current_license.take() {
                            manifest.licenses.insert(id, text);
                        }
                    }
                    "remotePackage" => {
                        if let Some(mut pkg) = current_package.take() {
                            pkg.display_name = pkg.display_name.trim().to_owned();
                            manifest.packages.push(pkg);
                        }
                        in_revision = false;
                        in_complete = false;
                        current_archive = None;
                        text_field = None;
                    }
                    "revision" => in_revision = false,
                    "archive" => {
                        if let Some(mut ar) = current_archive.take() {
                            ar.sha1 = ar.sha1.trim().to_ascii_lowercase();
                            if is_valid_sha1_hex(&ar.sha1) && !ar.url.is_empty() {
                                if let Ok(resolved) = resolve_archive_url(&ar.url, base_url) {
                                    ar.url = resolved;
                                    if let Some(ref mut pkg) = current_package {
                                        pkg.archives.push(ar);
                                    }
                                }
                            }
                        }
                        in_complete = false;
                        active_checksum_is_sha1 = false;
                    }
                    "complete" => {
                        in_complete = false;
                        active_checksum_is_sha1 = false;
                    }
                    "checksum" => {
                        active_checksum_is_sha1 = false;
                        text_field = None;
                    }
                    "display-name" | "major" | "minor" | "micro" | "preview" | "host-os"
                    | "host-arch" | "size" | "url" => {
                        text_field = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("Failed parsing Android SDK XML manifest: {e}")),
            _ => {}
        }
    }

    Ok(manifest)
}

fn archive_match_score(ar: &RepoArchive, os: &str, arch: &str) -> Option<u8> {
    let os_score = match ar.host_os.as_deref() {
        Some(v) if v == os => 2,
        None => 1,
        Some(_) => return None,
    };
    let arch_score = match ar.host_arch.as_deref() {
        Some(v) if v == arch => 2,
        None => 1,
        Some(_) => return None,
    };
    Some(os_score * 4 + arch_score)
}

pub fn select_archive<'a>(
    pkg: &'a RepoPackage,
    os: &str,
    arch: &str,
) -> Option<&'a RepoArchive> {
    pkg.archives
        .iter()
        .filter(|ar| is_valid_sha1_hex(&ar.sha1))
        .filter_map(|ar| archive_match_score(ar, os, arch).map(|score| (score, ar)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, ar)| ar)
}

pub fn select_latest_stable<'a>(
    manifest: &'a RepoManifest,
    path: &str,
    os: &str,
    arch: &str,
) -> Option<(&'a RepoPackage, &'a RepoArchive)> {
    manifest
        .packages
        .iter()
        .filter(|pkg| pkg.path == path && pkg.channel == "channel-0")
        .filter_map(|pkg| select_archive(pkg, os, arch).map(|ar| (pkg, ar)))
        .max_by(|(a, _), (b, _)| a.revision.cmp(&b.revision))
}

/// Exact AOSP license text normalization and SHA-1 hashing (`24333f8a63b6825ea9c5514f83c2829b004d1fee`
/// for `android-sdk-license`).
pub fn aosp_license_hash(raw_text: &str) -> String {
    let normalized_nl = raw_text.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed_lines: Vec<&str> = normalized_nl
        .split('\n')
        .map(|line| line.trim_matches(|c| c == ' ' || c == '\t'))
        .collect();
    let joined = trimmed_lines.join("\n");
    let bytes = joined.as_bytes();
    let mut single_nl_to_space = String::with_capacity(joined.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let prev_nl = i > 0 && bytes[i - 1] == b'\n';
            let next_nl = i + 1 < bytes.len() && bytes[i + 1] == b'\n';
            if !prev_nl && !next_nl {
                single_nl_to_space.push(' ');
            } else {
                single_nl_to_space.push('\n');
            }
            i += 1;
        } else {
            let ch = joined[i..].chars().next().unwrap();
            single_nl_to_space.push(ch);
            i += ch.len_utf8();
        }
    }
    let mut collapsed = String::with_capacity(single_nl_to_space.len());
    let mut prev_space = false;
    for ch in single_nl_to_space.chars() {
        if ch == ' ' {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    let final_text = collapsed.trim();
    let digest = Sha1::digest(final_text.as_bytes());
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn valid_license_id(id: &str) -> Result<&str, String> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!("Invalid Android SDK license ID '{id}'."));
    }
    Ok(id)
}

pub fn format_license_prompt(license_id: &str, raw_text: &str) -> String {
    format!("License {license_id}:\n\n{}", raw_text.trim())
}

pub fn is_license_accepted(sdk_root: &Path, license_id: &str, hash: &str) -> bool {
    let Ok(id) = valid_license_id(license_id) else {
        return false;
    };
    let Ok(content) = fs::read_to_string(sdk_root.join("licenses").join(id)) else {
        return false;
    };
    content
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(hash))
}

pub fn record_license_acceptance(
    sdk_root: &Path,
    license_id: &str,
    hash: &str,
) -> Result<(), String> {
    let id = valid_license_id(license_id)?;
    if !is_valid_sha1_hex(hash) {
        return Err("Invalid Android SDK license hash.".to_owned());
    }
    let dir = sdk_root.join("licenses");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating licenses directory: {e}"))?;
    let path = dir.join(id);
    let mut existing = fs::read_to_string(&path).unwrap_or_default();
    if existing
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(hash))
    {
        return Ok(());
    }
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    if existing.is_empty() {
        existing.push('\n');
    }
    existing.push_str(&hash.to_ascii_lowercase());
    existing.push('\n');
    fs::write(&path, existing).map_err(|e| format!("Failed saving license acceptance: {e}"))
}

pub fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .redirects(5)
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(120))
        .build()
}

pub fn fetch_xml(url: &str) -> Result<String, String> {
    if !url.starts_with("https://dl.google.com/") {
        return Err(format!("Disallowed Android SDK manifest host: {url}"));
    }
    let response = http_agent()
        .get(url)
        .call()
        .map_err(|e| format!("Failed fetching Android SDK manifest ({url}): {e}"))?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(MAX_XML_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed reading Android SDK manifest: {e}"))?;
    if bytes.len() as u64 > MAX_XML_BYTES {
        return Err("Android SDK manifest exceeded size limit.".to_owned());
    }
    String::from_utf8(bytes).map_err(|e| format!("Android SDK manifest is not valid UTF-8: {e}"))
}

pub fn fetch_core_manifest() -> Result<RepoManifest, String> {
    let xml = fetch_xml(REPOSITORY_XML_URL)?;
    parse_manifest(&xml, base_url_for_manifest(REPOSITORY_XML_URL))
}

pub fn fetch_sys_img_manifest(url: &str) -> Result<RepoManifest, String> {
    let xml = fetch_xml(url)?;
    parse_manifest(&xml, base_url_for_manifest(url))
}

/// Streams an official Android SDK archive to `dest_path`, computing SHA-1 incrementally.
/// Returns `Ok(false)` if cancelled via `is_cancelled`.
pub fn download_verified_zip(
    url: &str,
    expected_sha1: &str,
    expected_size: u64,
    dest_path: &Path,
    is_cancelled: &dyn Fn() -> bool,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<bool, String> {
    if !url.starts_with("https://dl.google.com/") {
        return Err(format!("Disallowed Android SDK archive host: {url}"));
    }
    if !is_valid_sha1_hex(expected_sha1) {
        return Err("Invalid expected SHA-1 checksum for archive.".to_owned());
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let response = http_agent()
        .get(url)
        .call()
        .map_err(|e| format!("Failed downloading Android SDK archive: {e}"))?;
    let total = response
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(expected_size);

    let mut file = File::create(dest_path)
        .map_err(|e| format!("Failed creating temporary archive file: {e}"))?;
    let mut reader = response.into_reader();
    let mut hasher = Sha1::new();
    let mut buf = vec![0u8; DOWNLOAD_CHUNK_BYTES];
    let mut downloaded: u64 = 0;
    let mut last_report: Option<Instant> = None;
    let mut last_percent: Option<u8> = None;

    let res = (|| -> Result<bool, String> {
        loop {
            if is_cancelled() {
                return Ok(false);
            }
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("Download interrupted: {e}"))?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n])
                .map_err(|e| format!("Failed writing archive to disk: {e}"))?;
            hasher.update(&buf[..n]);
            downloaded += n as u64;
            let percent = (total > 0).then(|| ((downloaded.saturating_mul(100)) / total).min(100) as u8);
            if percent != last_percent
                || last_report.is_none_or(|t| t.elapsed() >= Duration::from_millis(120))
            {
                last_percent = percent;
                last_report = Some(Instant::now());
                on_progress(downloaded, total);
            }
        }
        file.flush()
            .map_err(|e| format!("Failed flushing archive to disk: {e}"))?;
        let actual_sha1 = hex_lower(&hasher.finalize());
        if !actual_sha1.eq_ignore_ascii_case(expected_sha1) {
            return Err(format!(
                "Archive SHA-1 checksum mismatch (got {actual_sha1}, expected {expected_sha1})."
            ));
        }
        on_progress(downloaded, total.max(downloaded));
        Ok(true)
    })();

    drop(file);
    if !matches!(res, Ok(true)) {
        let _ = fs::remove_file(dest_path);
    }
    res
}

struct RemoveDirOnDrop(Option<PathBuf>);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn validate_safe_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("Archive entry contains NUL byte.".to_owned());
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(format!("Refusing absolute path inside archive: {raw}"));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Refusing unsafe path inside archive: {raw}"));
            }
        }
    }
    Ok(out)
}

fn detect_single_top_dir(paths: &[PathBuf]) -> Option<std::ffi::OsString> {
    let mut top_dirs = HashSet::new();
    let mut has_nested = false;
    for path in paths {
        let mut comps = path.components();
        let Some(Component::Normal(first)) = comps.next() else {
            continue;
        };
        if comps.next().is_some() {
            has_nested = true;
        }
        top_dirs.insert(first.to_os_string());
        if top_dirs.len() > 1 {
            return None;
        }
    }
    if has_nested && top_dirs.len() == 1 {
        top_dirs.into_iter().next()
    } else {
        None
    }
}

#[cfg(unix)]
fn is_symlink_target_safe(link_path: &Path, stage_root: &Path, target: &str) -> bool {
    if target.is_empty() || target.contains('\0') || target.starts_with('/') {
        return false;
    }
    let Some(parent) = link_path.parent() else {
        return false;
    };
    let mut resolved_parts: Vec<std::ffi::OsString> = Vec::new();
    let rel_parent = match parent.strip_prefix(stage_root) {
        Ok(r) => r,
        Err(_) => return false,
    };
    for c in rel_parent.components() {
        if let Component::Normal(p) = c {
            resolved_parts.push(p.to_os_string());
        }
    }
    for c in Path::new(target).components() {
        match c {
            Component::Normal(p) => resolved_parts.push(p.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved_parts.pop().is_none() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

/// Safely extracts `zip_path` into a staging directory under `temp_root`, strips a single
/// shared top-level directory (e.g. `platform-tools/`, `emulator/`, `arm64-v8a/`), preserves
/// Unix permissions and validated relative symlinks, and atomically swaps into `target_dir`.
pub fn extract_zip_atomically(
    zip_path: &Path,
    target_dir: &Path,
    temp_root: &Path,
    is_cancelled: &dyn Fn() -> bool,
    mut on_progress: impl FnMut(u8),
) -> Result<bool, String> {
    fs::create_dir_all(temp_root)
        .map_err(|e| format!("Failed creating temp extraction directory: {e}"))?;
    let zip_file = File::open(zip_path).map_err(|e| format!("Failed opening archive: {e}"))?;
    let mut archive =
        zip::ZipArchive::new(zip_file).map_err(|e| format!("Failed reading ZIP archive: {e}"))?;

    let mut safe_paths = Vec::with_capacity(archive.len());
    let mut total_uncompressed: u64 = 0;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| format!("Failed inspecting ZIP entry {i}: {e}"))?;
        let rel = validate_safe_rel_path(entry.name())?;
        if !entry.is_dir() {
            total_uncompressed = total_uncompressed.saturating_add(entry.size());
        }
        safe_paths.push(rel);
    }
    let strip_prefix = detect_single_top_dir(&safe_paths);

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stage_dir = temp_root.join(format!("stage-{ts}-{}", std::process::id()));
    fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("Failed creating staging directory: {e}"))?;
    let mut stage_guard = RemoveDirOnDrop(Some(stage_dir.clone()));

    let mut extracted_bytes: u64 = 0;
    let mut last_percent: Option<u8> = None;
    let mut buf = vec![0u8; 64 * 1024];

    for i in 0..archive.len() {
        if is_cancelled() {
            return Ok(false);
        }
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading ZIP entry {i}: {e}"))?;
        let mut rel = safe_paths[i].clone();
        if let Some(ref prefix) = strip_prefix {
            rel = match rel.strip_prefix(prefix) {
                Ok(stripped) => stripped.to_path_buf(),
                Err(_) => rel,
            };
        }
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out_path = stage_dir.join(&rel);
        #[cfg(unix)]
        let unix_mode = entry.unix_mode();

        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("Failed creating directory '{}': {e}", out_path.display()))?;
            #[cfg(unix)]
            if let Some(mode) = unix_mode {
                use std::os::unix::fs::PermissionsExt;
                let perm = (mode & 0o777) | 0o700;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(perm));
            }
            continue;
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating parent directory: {e}"))?;
        }

        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            if (mode & 0o170000) == 0o120000 {
                let mut target_bytes = Vec::new();
                entry
                    .take(4096)
                    .read_to_end(&mut target_bytes)
                    .map_err(|e| format!("Failed reading symlink entry: {e}"))?;
                let target = String::from_utf8(target_bytes)
                    .map_err(|_| "Archive symlink target is not valid UTF-8.".to_owned())?;
                if !is_symlink_target_safe(&out_path, &stage_dir, &target) {
                    return Err(format!("Refusing unsafe symlink target inside archive: {target}"));
                }
                let _ = fs::remove_file(&out_path);
                std::os::unix::fs::symlink(&target, &out_path).map_err(|e| {
                    format!("Failed creating symlink '{}': {e}", out_path.display())
                })?;
                continue;
            }
        }

        let mut out_file = File::create(&out_path)
            .map_err(|e| format!("Failed creating file '{}': {e}", out_path.display()))?;
        let mut since_cancel_check = 0usize;
        loop {
            let n = entry
                .read(&mut buf)
                .map_err(|e| format!("Failed decompressing entry '{}': {e}", rel.display()))?;
            if n == 0 {
                break;
            }
            out_file
                .write_all(&buf[..n])
                .map_err(|e| format!("Failed writing file '{}': {e}", out_path.display()))?;
            extracted_bytes = extracted_bytes.saturating_add(n as u64);
            since_cancel_check += n;
            if since_cancel_check >= EXTRACT_CANCEL_CHECK_INTERVAL {
                since_cancel_check = 0;
                if is_cancelled() {
                    return Ok(false);
                }
                if total_uncompressed > 0 {
                    let pct = ((extracted_bytes.saturating_mul(100)) / total_uncompressed).min(100) as u8;
                    if last_percent != Some(pct) {
                        last_percent = Some(pct);
                        on_progress(pct);
                    }
                }
            }
        }
        drop(out_file);

        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            let perm = (mode & 0o777) | 0o600;
            let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(perm));
        }
        if total_uncompressed > 0 {
            let pct = ((extracted_bytes.saturating_mul(100)) / total_uncompressed).min(100) as u8;
            if last_percent != Some(pct) {
                last_percent = Some(pct);
                on_progress(pct);
            }
        }
    }

    if let Some(parent) = target_dir.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating target parent: {e}"))?;
    }

    let backup_dir = temp_root.join(format!("backup-{ts}-{}", std::process::id()));
    let had_existing = target_dir.exists();
    if had_existing {
        rename_dir_with_retry(target_dir, &backup_dir).map_err(|e| {
            format!(
                "Failed moving existing directory '{}' aside: {e}",
                target_dir.display()
            )
        })?;
    }

    match rename_dir_with_retry(&stage_dir, target_dir) {
        Ok(()) => {
            stage_guard.0 = None;
            if had_existing {
                let _ = fs::remove_dir_all(&backup_dir);
            }
            on_progress(100);
            Ok(true)
        }
        Err(e) => {
            if had_existing {
                let _ = rename_dir_with_retry(&backup_dir, target_dir);
            }
            Err(format!(
                "Failed finalizing extracted directory '{}': {e}",
                target_dir.display()
            ))
        }
    }
}

fn rename_dir_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        for attempt in 0..15 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e)
                    if attempt < 14
                        && (e.kind() == io::ErrorKind::PermissionDenied
                            || matches!(
                                e.raw_os_error(),
                                Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                            )) =>
                {
                    std::thread::sleep(Duration::from_millis(150));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fs::rename(src, dst)
}

pub fn ensure_sdk_layout(sdk_root: &Path) -> Result<PathBuf, String> {
    let temp_dir = sdk_root.join(".temp");
    let platforms_dir = sdk_root.join("platforms");
    fs::create_dir_all(&temp_dir).map_err(|e| format!("Failed creating SDK .temp dir: {e}"))?;
    fs::create_dir_all(&platforms_dir)
        .map_err(|e| format!("Failed creating SDK platforms dir: {e}"))?;
    Ok(temp_dir)
}

#[allow(dead_code)]
fn _io_err(e: io::Error) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    #[test]
    fn parses_manifest_with_entities_and_selects_latest_stable_archive() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<sdk:sdk-repository xmlns:sdk="http://schemas.android.com/sdk/android/repo/repository2/03">
  <license id="android-sdk-license" type="text">Terms &amp; Conditions &lt;v1&gt; &#169; Google</license>
  <remotePackage path="emulator">
    <revision><major>35</major><minor>1</minor><micro>0</micro></revision>
    <display-name>Android Emulator</display-name>
    <uses-license ref="android-sdk-license"/>
    <channelRef ref="channel-0"/>
    <archives>
      <archive>
        <complete><size>100</size><checksum type="sha1">1111111111111111111111111111111111111111</checksum><url>emu-old-mac.zip</url></complete>
        <host-os>macosx</host-os><host-arch>aarch64</host-arch>
      </archive>
    </archives>
  </remotePackage>
  <remotePackage path="emulator">
    <revision><major>36</major><minor>2</minor><micro>1</micro></revision>
    <display-name>Android Emulator</display-name>
    <uses-license ref="android-sdk-license"/>
    <channelRef ref="channel-0"/>
    <archives>
      <archive>
        <complete><size>200</size><checksum type="sha1">2222222222222222222222222222222222222222</checksum><url>emu-mac-arm.zip</url></complete>
        <host-os>macosx</host-os><host-arch>aarch64</host-arch>
      </archive>
      <archive>
        <complete><size>210</size><checksum type="sha1">3333333333333333333333333333333333333333</checksum><url>emu-mac-x64.zip</url></complete>
        <host-os>macosx</host-os><host-arch>x64</host-arch>
      </archive>
      <archive>
        <complete><size>220</size><checksum type="sha1">4444444444444444444444444444444444444444</checksum><url>emu-linux.zip</url></complete>
        <host-os>linux</host-os><host-arch>x64</host-arch>
      </archive>
      <archive>
        <complete><size>230</size><checksum type="sha1">5555555555555555555555555555555555555555</checksum><url>emu-win.zip</url></complete>
        <host-os>windows</host-os><host-arch>x64</host-arch>
      </archive>
    </archives>
  </remotePackage>
  <remotePackage path="emulator">
    <revision><major>37</major><minor>0</minor><micro>0</micro></revision>
    <display-name>Android Emulator Canary</display-name>
    <uses-license ref="android-sdk-license"/>
    <channelRef ref="channel-2"/>
    <archives>
      <archive>
        <complete><size>300</size><checksum type="sha1">6666666666666666666666666666666666666666</checksum><url>emu-canary.zip</url></complete>
        <host-os>macosx</host-os><host-arch>aarch64</host-arch>
      </archive>
    </archives>
  </remotePackage>
</sdk:sdk-repository>"#;
        let manifest = parse_manifest(xml, REPO_BASE_URL).unwrap();
        assert_eq!(
            manifest.licenses.get("android-sdk-license").map(String::as_str),
            Some("Terms & Conditions <v1> \u{00a9} Google")
        );
        for (os, arch, expected_suffix) in [
            ("macosx", "aarch64", "emu-mac-arm.zip"),
            ("macosx", "x64", "emu-mac-x64.zip"),
            ("linux", "x64", "emu-linux.zip"),
            ("windows", "x64", "emu-win.zip"),
        ] {
            let (pkg, ar) = select_latest_stable(&manifest, "emulator", os, arch).unwrap();
            assert_eq!(pkg.revision.display_string(), "36.2.1");
            assert!(ar.url.ends_with(expected_suffix), "{}", ar.url);
        }
    }

    #[test]
    fn rejects_disallowed_or_traversal_archive_urls() {
        assert!(resolve_archive_url("https://evil.example/a.zip", REPO_BASE_URL).is_err());
        assert!(resolve_archive_url("http://dl.google.com/a.zip", REPO_BASE_URL).is_err());
        assert!(resolve_archive_url("../evil.zip", REPO_BASE_URL).is_err());
        assert!(resolve_archive_url("/abs.zip", REPO_BASE_URL).is_err());
        assert_eq!(
            resolve_archive_url("platform-tools.zip", REPO_BASE_URL).unwrap(),
            "https://dl.google.com/android/repository/platform-tools.zip"
        );
    }

    #[test]
    fn license_hash_and_persistence_work() {
        let hash = aosp_license_hash("  Line one\n  line two  \n\n  Paragraph two  ");
        let expected = hex_lower(&Sha1::digest(b"Line one line two\n\nParagraph two"));
        assert_eq!(hash, expected);

        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_license_accepted(tmp.path(), "android-sdk-license", &hash));
        record_license_acceptance(tmp.path(), "android-sdk-license", &hash).unwrap();
        assert!(is_license_accepted(tmp.path(), "android-sdk-license", &hash));
        assert!(record_license_acceptance(tmp.path(), "../bad", &hash).is_err());
    }

    #[test]
    fn extracts_zip_atomically_strips_top_dir_and_preserves_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("pkg.zip");
        let target = tmp.path().join("platform-tools");
        let temp_root = tmp.path().join(".temp");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("stale"), b"old").unwrap();

        {
            let file = File::create(&zip_path).unwrap();
            let mut zip = ZipWriter::new(file);
            let opts = SimpleFileOptions::default().unix_permissions(0o755);
            zip.start_file("platform-tools/adb", opts).unwrap();
            zip.write_all(b"#!/bin/sh\necho ok\n").unwrap();
            zip.finish().unwrap();
        }

        let ok = extract_zip_atomically(&zip_path, &target, &temp_root, &|| false, |_| {}).unwrap();
        assert!(ok);
        assert!(target.join("adb").is_file());
        assert!(!target.join("stale").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = target.join("adb").metadata().unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0);
        }
    }

    #[test]
    fn rejects_zip_slip_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("evil.zip");
        let target = tmp.path().join("out");
        let temp_root = tmp.path().join(".temp");
        {
            let file = File::create(&zip_path).unwrap();
            let mut zip = ZipWriter::new(file);
            zip.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"bad").unwrap();
            zip.finish().unwrap();
        }
        assert!(extract_zip_atomically(&zip_path, &target, &temp_root, &|| false, |_| {}).is_err());
        assert!(!tmp.path().join("escape.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_escaping_symlink_in_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("symlink.zip");
        let target = tmp.path().join("out");
        let temp_root = tmp.path().join(".temp");
        {
            let file = File::create(&zip_path).unwrap();
            let mut zip = ZipWriter::new(file);
            zip.add_symlink("pkg/link", "../../etc/passwd", SimpleFileOptions::default())
                .unwrap();
            zip.finish().unwrap();
        }
        assert!(extract_zip_atomically(&zip_path, &target, &temp_root, &|| false, |_| {}).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn extracts_safe_relative_symlink_in_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("safe_symlink.zip");
        let target = tmp.path().join("out");
        let temp_root = tmp.path().join(".temp");
        {
            let file = File::create(&zip_path).unwrap();
            let mut zip = ZipWriter::new(file);
            zip.start_file("pkg/lib/libfoo.so.1", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"so").unwrap();
            zip.add_symlink("pkg/lib/libfoo.so", "libfoo.so.1", SimpleFileOptions::default())
                .unwrap();
            zip.finish().unwrap();
        }
        assert!(extract_zip_atomically(&zip_path, &target, &temp_root, &|| false, |_| {}).unwrap());
        let link = target.join("lib/libfoo.so");
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("libfoo.so.1"));
    }

    #[test]
    #[ignore = "Hits live dl.google.com repository2-3.xml"]
    fn live_core_manifest_matches_official_license_hash() {
        let manifest = fetch_core_manifest().unwrap();
        let raw = manifest.licenses.get("android-sdk-license").expect("license");
        assert_eq!(
            aosp_license_hash(raw),
            "24333f8a63b6825ea9c5514f83c2829b004d1fee"
        );
        let (pt, pt_ar) =
            select_latest_stable(&manifest, "platform-tools", host_repo_os(), host_repo_arch())
                .expect("platform-tools archive");
        eprintln!(
            "platform-tools {} ({} bytes) -> {}",
            pt.revision.display_string(),
            pt_ar.size,
            pt_ar.url
        );
        let (emu, emu_ar) =
            select_latest_stable(&manifest, "emulator", host_repo_os(), host_repo_arch())
                .expect("emulator archive");
        eprintln!(
            "emulator {} ({} bytes) -> {}",
            emu.revision.display_string(),
            emu_ar.size,
            emu_ar.url
        );
    }
}
