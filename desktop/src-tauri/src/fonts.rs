//! System font discovery for the desktop font chooser.

use crate::user_home;
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SystemFontsDto {
    ui: Vec<String>,
    mono: Vec<String>,
    all: Vec<String>,
}

fn read_be_u16(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_exact_at(file: &mut fs::File, offset: u64, len: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    if len == 0 || len > 512 * 1024 {
        return None;
    }
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn decode_opentype_name_bytes(platform_id: u16, encoding_id: u16, raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let decoded = if platform_id == 0 || (platform_id == 3 && matches!(encoding_id, 0 | 1 | 10)) {
        if raw.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()?
    } else if platform_id == 1 && encoding_id == 0 {
        raw.iter()
            .filter(|&&b| b >= 0x20 && b < 0x7f)
            .map(|&b| b as char)
            .collect()
    } else {
        return None;
    };
    let clean = decoded.trim().trim_matches('\0').to_string();
    if clean.is_empty() || clean.starts_with('.') || clean.len() > 64 {
        return None;
    }
    Some(clean)
}

fn parse_sfnt_face_from_file(file: &mut fs::File, face_offset: u64) -> Option<(String, bool)> {
    let hdr = read_exact_at(file, face_offset, 12)?;
    let tag = &hdr[0..4];
    let valid_sfnt =
        tag == [0x00, 0x01, 0x00, 0x00] || tag == b"OTTO" || tag == b"true" || tag == b"typ1";
    if !valid_sfnt {
        return None;
    }
    let num_tables = read_be_u16(&hdr, 4)? as usize;
    if num_tables == 0 || num_tables > 128 {
        return None;
    }
    let records = read_exact_at(file, face_offset + 12, num_tables * 16)?;
    let mut name_loc: Option<(u64, usize)> = None;
    let mut post_loc: Option<(u64, usize)> = None;
    for i in 0..num_tables {
        let base = i * 16;
        let t = &records[base..base + 4];
        let off = read_be_u32(&records, base + 8)? as u64;
        let len = read_be_u32(&records, base + 12)? as usize;
        if t == b"name" {
            name_loc = Some((off, len));
        } else if t == b"post" {
            post_loc = Some((off, len));
        }
    }

    let is_fixed_pitch = if let Some((post_off, post_len)) = post_loc {
        if post_len >= 16 {
            read_exact_at(file, post_off, 16)
                .and_then(|b| read_be_u32(&b, 12))
                .map(|v| v != 0)
                .unwrap_or(false)
        } else {
            false
        }
    } else {
        false
    };

    let (name_off, name_len) = name_loc?;
    let name_buf = read_exact_at(file, name_off, name_len.min(256 * 1024))?;
    if name_buf.len() < 6 {
        return None;
    }
    let count = read_be_u16(&name_buf, 2)? as usize;
    let storage_off = read_be_u16(&name_buf, 4)? as usize;

    // Prefer English Typographic Family (nameID=16) > any Typographic Family >
    // English Font Family (nameID=1) > any Font Family.
    let mut best: Option<(u8, String)> = None;
    for i in 0..count {
        let rec = 6 + i * 12;
        if rec + 12 > name_buf.len() {
            break;
        }
        let platform_id = read_be_u16(&name_buf, rec)?;
        let encoding_id = read_be_u16(&name_buf, rec + 2)?;
        let lang_id = read_be_u16(&name_buf, rec + 4)?;
        let name_id = read_be_u16(&name_buf, rec + 6)?;
        if name_id != 1 && name_id != 16 {
            continue;
        }
        let str_len = read_be_u16(&name_buf, rec + 8)? as usize;
        let str_off = read_be_u16(&name_buf, rec + 10)? as usize;
        let start = storage_off.checked_add(str_off)?;
        let end = start.checked_add(str_len)?;
        if end > name_buf.len() {
            continue;
        }
        if let Some(family) =
            decode_opentype_name_bytes(platform_id, encoding_id, &name_buf[start..end])
        {
            let is_en = (platform_id == 3 && lang_id == 0x0409)
                || (platform_id == 1 && lang_id == 0)
                || platform_id == 0;
            let score = match (name_id, is_en, platform_id == 3) {
                (16, true, true) => 8,
                (16, true, false) => 7,
                (16, false, _) => 6,
                (1, true, true) => 5,
                (1, true, false) => 4,
                _ => 3,
            };
            if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best = Some((score, family));
            }
        }
    }

    best.map(|(_, name)| (name, is_fixed_pitch))
}

fn extract_font_families(path: &Path) -> Vec<(String, bool)> {
    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let Some(magic) = read_exact_at(&mut file, 0, 12) else {
        return Vec::new();
    };
    if &magic[0..4] == b"ttcf" {
        let Some(num_fonts) = read_be_u32(&magic, 8) else {
            return Vec::new();
        };
        let count = (num_fonts as usize).min(24);
        let Some(offs_buf) = read_exact_at(&mut file, 12, count * 4) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for i in 0..count {
            if let Some(off) = read_be_u32(&offs_buf, i * 4) {
                if let Some(face) = parse_sfnt_face_from_file(&mut file, off as u64) {
                    out.push(face);
                }
            }
        }
        return out;
    }
    parse_sfnt_face_from_file(&mut file, 0)
        .into_iter()
        .collect()
}

fn collect_font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = user_home();
    #[cfg(target_os = "windows")]
    {
        if let Some(windir) = std::env::var_os("WINDIR").filter(|v| !v.is_empty()) {
            dirs.push(PathBuf::from(windir).join("Fonts"));
        } else {
            dirs.push(PathBuf::from(r"C:\Windows\Fonts"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            dirs.push(
                PathBuf::from(local)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Fonts"),
            );
        }
        dirs.push(
            home.join("AppData")
                .join("Local")
                .join("Microsoft")
                .join("Windows")
                .join("Fonts"),
        );
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/System/Library/Fonts"));
        dirs.push(PathBuf::from("/System/Library/Fonts/Supplemental"));
        dirs.push(PathBuf::from("/Library/Fonts"));
        dirs.push(home.join("Library/Fonts"));
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        dirs.push(PathBuf::from("/usr/share/fonts"));
        dirs.push(PathBuf::from("/usr/local/share/fonts"));
        dirs.push(home.join(".local/share/fonts"));
        dirs.push(home.join(".fonts"));
    }
    dirs
}

#[tauri::command]
pub(crate) fn system_fonts_list() -> SystemFontsDto {
    let mut discovered_all = std::collections::BTreeMap::<String, (String, bool)>::new();
    let mut scan_queue = collect_font_dirs();
    let mut visited = std::collections::HashSet::<PathBuf>::new();

    while let Some(dir) = scan_queue.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if path.is_dir() {
                if visited.len() < 48 {
                    scan_queue.push(path);
                }
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(ext.as_str(), "ttf" | "otf" | "ttc") {
                let faces = extract_font_families(&path);
                if !faces.is_empty() {
                    for (family, is_fixed) in faces {
                        let key = family.to_ascii_lowercase();
                        discovered_all
                            .entry(key)
                            .and_modify(|e| {
                                e.1 = e.1 || is_fixed;
                            })
                            .or_insert((family, is_fixed));
                    }
                } else if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let clean = stem
                        .split(['-', '_'])
                        .next()
                        .unwrap_or(stem)
                        .trim()
                        .to_string();
                    if !clean.is_empty() && !clean.starts_with('.') && clean.len() <= 36 {
                        let key = clean.to_ascii_lowercase();
                        discovered_all.entry(key).or_insert((clean, false));
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    let ui = vec![
        "System UI".to_string(),
        "Segoe UI".to_string(),
        "Malgun Gothic".to_string(),
        "Pretendard".to_string(),
        "Noto Sans KR".to_string(),
        "Inter".to_string(),
        "NanumGothic".to_string(),
    ];
    #[cfg(not(target_os = "windows"))]
    let ui = vec![
        "System UI".to_string(),
        "Apple SD Gothic Neo".to_string(),
        "Pretendard".to_string(),
        "Inter".to_string(),
        "Geist".to_string(),
        "Noto Sans KR".to_string(),
        "Malgun Gothic".to_string(),
        "Segoe UI".to_string(),
    ];

    #[cfg(target_os = "windows")]
    let mut mono = vec![
        "Cascadia Mono".to_string(),
        "Cascadia Code".to_string(),
        "Consolas".to_string(),
        "D2Coding".to_string(),
        "JetBrains Mono".to_string(),
        "Fira Code".to_string(),
        "NanumGothicCoding".to_string(),
    ];
    #[cfg(not(target_os = "windows"))]
    let mut mono = vec![
        "SF Mono".to_string(),
        "JetBrains Mono".to_string(),
        "D2Coding".to_string(),
        "Menlo".to_string(),
        "Monaco".to_string(),
        "Fira Code".to_string(),
        "NanumGothicCoding".to_string(),
        "Geist Mono".to_string(),
        "Cascadia Mono".to_string(),
        "Consolas".to_string(),
    ];

    for (family, is_fixed) in discovered_all.values() {
        let lower = family.to_ascii_lowercase();
        let name_is_mono = lower.contains("mono")
            || lower.contains("code")
            || lower.contains("coding")
            || lower.contains("consolas")
            || lower.contains("menlo")
            || lower.contains("courier")
            || lower.ends_with("che");
        if (*is_fixed || name_is_mono) && !mono.iter().any(|m| m.eq_ignore_ascii_case(family)) {
            mono.push(family.clone());
        }
    }
    let all: Vec<String> = discovered_all
        .into_values()
        .map(|(family, _)| family)
        .take(240)
        .collect();
    SystemFontsDto { ui, mono, all }
}

#[cfg(test)]
mod tests {
    use super::{decode_opentype_name_bytes, extract_font_families};
    use std::fs;

    #[test]
    fn desktop_font_names_preserve_multilingual_families() {
        let bytes: Vec<u8> = "  한글 Font  "
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        assert_eq!(
            decode_opentype_name_bytes(3, 1, &bytes).as_deref(),
            Some("한글 Font")
        );
        assert_eq!(decode_opentype_name_bytes(3, 1, &bytes[..3]), None);
        assert_eq!(decode_opentype_name_bytes(1, 0, b".Hidden"), None);
    }

    #[test]
    fn opentype_name_and_fixed_pitch_parser_extracts_family_names() {
        fn build_minimal_ttf(family: &str, fixed_pitch: bool) -> Vec<u8> {
            let utf16_bytes: Vec<u8> = family
                .encode_utf16()
                .flat_map(|u| u.to_be_bytes())
                .collect();
            // Name table: 6-byte header + 12-byte record + utf16 payload
            let mut name_table = Vec::new();
            name_table.extend_from_slice(&0u16.to_be_bytes()); // format
            name_table.extend_from_slice(&1u16.to_be_bytes()); // count
            name_table.extend_from_slice(&18u16.to_be_bytes()); // stringOffset
            name_table.extend_from_slice(&3u16.to_be_bytes()); // platformID=3 (Windows)
            name_table.extend_from_slice(&1u16.to_be_bytes()); // encodingID=1 (Unicode BMP)
            name_table.extend_from_slice(&0x0409u16.to_be_bytes()); // langID=en-US
            name_table.extend_from_slice(&1u16.to_be_bytes()); // nameID=1 (Font Family)
            name_table.extend_from_slice(&(utf16_bytes.len() as u16).to_be_bytes());
            name_table.extend_from_slice(&0u16.to_be_bytes()); // offset
            name_table.extend_from_slice(&utf16_bytes);

            // Post table: 16 bytes with isFixedPitch at offset 12
            let mut post_table = vec![0u8; 16];
            if fixed_pitch {
                post_table[12..16].copy_from_slice(&1u32.to_be_bytes());
            }

            let name_off: u32 = 12 + 2 * 16;
            let post_off: u32 = name_off + name_table.len() as u32;
            let mut ttf = Vec::new();
            ttf.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // TrueType sfntVersion
            ttf.extend_from_slice(&2u16.to_be_bytes()); // numTables
            ttf.extend_from_slice(&[0u8; 6]); // searchRange/entrySelector/rangeShift
                                              // name record
            ttf.extend_from_slice(b"name");
            ttf.extend_from_slice(&0u32.to_be_bytes());
            ttf.extend_from_slice(&name_off.to_be_bytes());
            ttf.extend_from_slice(&(name_table.len() as u32).to_be_bytes());
            // post record
            ttf.extend_from_slice(b"post");
            ttf.extend_from_slice(&0u32.to_be_bytes());
            ttf.extend_from_slice(&post_off.to_be_bytes());
            ttf.extend_from_slice(&(post_table.len() as u32).to_be_bytes());
            ttf.extend_from_slice(&name_table);
            ttf.extend_from_slice(&post_table);
            ttf
        }

        let temp = tempfile::tempdir().unwrap();
        let tmp = temp.path();
        let malgun = tmp.join("malgun.ttf");
        let cascadia = tmp.join("CascadiaMono.ttf");
        fs::write(&malgun, build_minimal_ttf("Malgun Gothic", false)).unwrap();
        fs::write(&cascadia, build_minimal_ttf("Cascadia Mono", true)).unwrap();

        assert_eq!(
            extract_font_families(&malgun),
            vec![("Malgun Gothic".to_string(), false)]
        );
        assert_eq!(
            extract_font_families(&cascadia),
            vec![("Cascadia Mono".to_string(), true)]
        );
    }
}
