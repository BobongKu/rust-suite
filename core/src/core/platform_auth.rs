//! Platform authentication (Settings > Network > Connections): when a
//! server answers 401 and credentials are configured for its host, the request
//! is sent again with them, as Basic, Digest or NTLMv2.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use base64::Engine as _;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Digest, Sha256};

use super::debug;
use super::http_client::Result as SendResult;
use super::http_message::HttpMessage;
use super::http_service::HttpService;
use super::network_config as net;
use super::settings::Settings;

pub const ON: &str = "auth.platform";
pub const ROWS: &str = "auth.platform.rows";
pub const PROMPT: &str = "auth.prompt";

/// One set of credentials.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub r#type: String,
    pub user: String,
    pub password: String,
    pub domain: String,
    pub workstation: String,
}

/// Asks the owner for credentials for a host; returns None when they decline.
pub trait Prompter: Send + Sync {
    // Note: helper of this port; Java had it inline or in a nested member.
    fn ask(&self, host: &str, schemes: &str) -> Option<Login>;
}

static SETTINGS: OnceLock<Mutex<Option<Arc<Settings>>>> = OnceLock::new();
static PROMPTER: OnceLock<Mutex<Option<Arc<dyn Prompter>>>> = OnceLock::new();

// Note: helper of this port; Java had it inline or in a nested member.
fn settings() -> Option<Arc<Settings>> {
    SETTINGS
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap()
        .clone()
}

/// What the owner typed when prompted, kept for the session only.
// Note: helper of this port; Java had it inline or in a nested member.
fn prompted() -> &'static Mutex<HashMap<String, Login>> {
    static PROMPTED: OnceLock<Mutex<HashMap<String, Login>>> = OnceLock::new();
    PROMPTED.get_or_init(|| Mutex::new(HashMap::new()))
}

// Note: helper of this port; Java had it inline or in a nested member.
fn declined() -> &'static Mutex<HashMap<String, bool>> {
    static DECLINED: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    DECLINED.get_or_init(|| Mutex::new(HashMap::new()))
}

pub struct PlatformAuth;

impl PlatformAuth {
    pub fn bind(s: Option<Arc<Settings>>) {
        *SETTINGS.get_or_init(|| Mutex::new(None)).lock().unwrap() = s;
        prompted().lock().unwrap().clear();
        declined().lock().unwrap().clear();
    }

    pub fn set_prompter(p: Option<Arc<dyn Prompter>>) {
        *PROMPTER
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap() = p;
    }

    /// The credentials configured for a host, or None. Rows are: enabled, host, type, username, password, domain, domain hostname.
    pub fn login_for(rows: &str, host: &str) -> Option<Login> {
        for line in rows.split('\n') {
            let c: Vec<&str> = line.split('\t').collect();
            if c.len() < 5 || c[0] == "false" || c[3].is_empty() {
                continue;
            }
            if !net::host_matches(&Some(c[1].to_string()), host) {
                continue;
            }
            return Some(Login {
                r#type: c[2].trim().to_string(),
                user: c[3].to_string(),
                password: c[4].to_string(),
                domain: if c.len() > 5 {
                    c[5].trim().to_string()
                } else {
                    String::new()
                },
                workstation: if c.len() > 6 {
                    c[6].trim().to_string()
                } else {
                    String::new()
                },
            });
        }
        None
    }

    /// The schemes a 401 offers, lower case, in the order given.
    pub fn offered(response: &HttpMessage) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for h in response.headers("WWW-Authenticate") {
            let trimmed = h.trim();
            let scheme = trimmed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !scheme.is_empty() && !out.contains(&scheme) {
                out.push(scheme);
            }
        }
        out
    }

    /// The scheme to answer with: the one the credentials name if the server offers it, else the strongest offered.
    pub fn choose(wanted: Option<&str>, offered: &[String]) -> Option<String> {
        let w = wanted.unwrap_or("").to_ascii_lowercase();
        if w.starts_with("ntlm") && offered.iter().any(|s| s == "ntlm") {
            return Some("ntlm".to_string());
        }
        if w.starts_with("digest") && offered.iter().any(|s| s == "digest") {
            return Some("digest".to_string());
        }
        if w.starts_with("basic") && offered.iter().any(|s| s == "basic") {
            return Some("basic".to_string());
        }
        for s in ["ntlm", "digest", "basic"] {
            if offered.iter().any(|o| o == s) {
                return Some(s.to_string());
            }
        }
        None
    }

    /// Answer a 401. `sender` sends one request and returns its result;
    /// for NTLM it must keep the connection between the two sends.
    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn answer(
        svc: &HttpService,
        request: &HttpMessage,
        first: SendResult,
        sender: &mut dyn FnMut(&HttpMessage) -> SendResult,
    ) -> SendResult {
        let Some(s) = settings() else {
            return first;
        };
        if !s.get_bool(ON, true)
            || !first.ok()
            || first.response.as_ref().map(|r| r.status_code()) != Some(401)
        {
            return first;
        }
        // A request that already carries credentials of its own is the tester's business.
        if request.header("Authorization").is_some() {
            return first;
        }
        let offered = Self::offered(first.response.as_ref().unwrap());
        if offered.is_empty() {
            return first;
        }
        let mut login = Self::login_for(&s.get(ROWS, ""), svc.host());
        if login.is_none() {
            login = prompted().lock().unwrap().get(svc.host()).cloned();
        }
        if login.is_none() && s.get_bool(PROMPT, false) {
            login = Self::prompt(svc.host(), &offered);
        }
        let Some(login) = login else {
            return first;
        };
        let scheme = match Self::choose(Some(&login.r#type), &offered) {
            Some(s) => s,
            None => return first,
        };
        let result = (|| -> std::result::Result<SendResult, String> {
            match scheme.as_str() {
                "basic" => {
                    let cred = base64::engine::general_purpose::STANDARD
                        .encode(format!("{}:{}", login.user, login.password));
                    Ok(sender(&Self::with(request, &format!("Basic {cred}"))))
                }
                "digest" => {
                    let mut challenge: Option<String> = None;
                    for h in first.response.as_ref().unwrap().headers("WWW-Authenticate") {
                        let v = h.trim();
                        if v.to_ascii_lowercase().starts_with("digest") {
                            challenge = Some(v[6..].to_string());
                        }
                    }
                    let cnonce = Self::hex(&Self::random(8));
                    let authorization = Self::digest(
                        challenge.as_deref().unwrap_or(""),
                        &request.method(),
                        &request.request_target(),
                        &login.user,
                        &login.password,
                        &cnonce,
                        1,
                        Some(&request.body()),
                    )?;
                    Ok(sender(&Self::with(request, &authorization)))
                }
                _ => Self::ntlm(request, &login, sender),
            }
        })();
        match result {
            Ok(r) => {
                if r.ok()
                    && r.response.as_ref().map(|x| x.status_code()) == Some(401)
                    && prompted().lock().unwrap().remove(svc.host()).is_some()
                {
                    // What was typed did not work; ask again next time rather than repeat it.
                    declined().lock().unwrap().remove(svc.host());
                }
                r
            }
            Err(e) => {
                debug::error(
                    &format!("platform authentication to {} failed", svc.host()),
                    Some(&e),
                );
                first
            }
        }
    }

    fn prompt(host: &str, offered: &[String]) -> Option<Login> {
        let p = PROMPTER
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap()
            .clone()?;
        if declined().lock().unwrap().contains_key(host) {
            return None;
        }
        let mut prompted = prompted().lock().unwrap();
        if let Some(known) = prompted.get(host) {
            return Some(known.clone());
        }
        if declined().lock().unwrap().contains_key(host) {
            return None;
        }
        let typed = p.ask(host, &offered.join(", "));
        match typed {
            None => {
                declined().lock().unwrap().insert(host.to_string(), true);
                None
            }
            Some(typed) => {
                prompted.insert(host.to_string(), typed.clone());
                Some(typed)
            }
        }
    }

    fn with(request: &HttpMessage, authorization: &str) -> HttpMessage {
        let mut m = request.copy();
        m.set_header("Authorization", authorization);
        m
    }

    // ---- Digest (RFC 7616, and the older RFC 2617 form) ----

    pub fn digest(
        challenge: &str,
        method: &str,
        uri: &str,
        user: &str,
        password: &str,
        cnonce: &str,
        count: i32,
        body: Option<&[u8]>,
    ) -> std::result::Result<String, String> {
        let c = Self::params(challenge);
        let realm = c.get("realm").cloned().unwrap_or_default();
        let nonce = c.get("nonce").cloned().unwrap_or_default();
        let opaque = c.get("opaque").cloned();
        let algorithm = c
            .get("algorithm")
            .cloned()
            .unwrap_or_else(|| "MD5".to_string());
        let hash = if algorithm.to_ascii_uppercase().starts_with("SHA-256") {
            "SHA-256"
        } else {
            "MD5"
        };
        let session = algorithm.to_ascii_lowercase().ends_with("-sess");
        let mut qop: Option<String> = None;
        if let Some(q) = c.get("qop") {
            for part in q.split(',') {
                if part.trim().eq_ignore_ascii_case("auth") {
                    qop = Some("auth".to_string());
                }
            }
            if qop.is_none() {
                for part in q.split(',') {
                    if part.trim().eq_ignore_ascii_case("auth-int") {
                        qop = Some("auth-int".to_string());
                    }
                }
            }
        }
        let nc = format!("{count:08x}");
        let mut ha1 = Self::h(hash, &format!("{user}:{realm}:{password}"))?;
        if session {
            ha1 = Self::h(hash, &format!("{ha1}:{nonce}:{cnonce}"))?;
        }
        let ha2 = if qop.as_deref() == Some("auth-int") {
            let body = body.unwrap_or(&[]);
            let body_hash = Self::hex(&Self::digest_bytes(hash, body)?);
            Self::h(hash, &format!("{method}:{uri}:{body_hash}"))?
        } else {
            Self::h(hash, &format!("{method}:{uri}"))?
        };
        let response = match &qop {
            None => Self::h(hash, &format!("{ha1}:{nonce}:{ha2}"))?,
            Some(qop) => Self::h(
                hash,
                &format!("{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}"),
            )?,
        };
        let mut sb = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\"",
            Self::quote(user),
            Self::quote(&realm),
            Self::quote(&nonce),
            Self::quote(uri),
            response
        );
        if c.contains_key("algorithm") {
            sb.push_str(", algorithm=");
            sb.push_str(&algorithm);
        }
        if let Some(opaque) = opaque {
            sb.push_str(", opaque=\"");
            sb.push_str(&Self::quote(&opaque));
            sb.push('"');
        }
        if let Some(qop) = qop {
            sb.push_str(", qop=");
            sb.push_str(&qop);
            sb.push_str(", nc=");
            sb.push_str(&nc);
            sb.push_str(", cnonce=\"");
            sb.push_str(cnonce);
            sb.push('"');
        }
        Ok(sb)
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn param_re() -> &'static regex::Regex {
        static RE: OnceLock<regex::Regex> = OnceLock::new();
        RE.get_or_init(|| {
            regex::Regex::new(r#"([A-Za-z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))"#).unwrap()
        })
    }

    pub fn params(challenge: &str) -> HashMap<String, String> {
        // Note: Java's LinkedHashMap keeps the challenge's order; nothing here depends on it,
        // so a HashMap carries the same lookups.
        let mut out: HashMap<String, String> = HashMap::new();
        for m in Self::param_re().captures_iter(challenge) {
            let key = m.get(1).unwrap().as_str().to_ascii_lowercase();
            let value = match m.get(2) {
                Some(quoted) => quoted.as_str().replace("\\\"", "\""),
                None => m.get(3).unwrap().as_str().to_string(),
            };
            out.insert(key, value);
        }
        out
    }

    fn quote(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }

    fn h(algorithm: &str, text: &str) -> std::result::Result<String, String> {
        Ok(Self::hex(&Self::digest_bytes(algorithm, text.as_bytes())?))
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn digest_bytes(algorithm: &str, data: &[u8]) -> std::result::Result<Vec<u8>, String> {
        match algorithm {
            "SHA-256" => Ok(Sha256::digest(data).to_vec()),
            _ => Ok(Md5::digest(data).to_vec()),
        }
    }

    pub fn hex(b: &[u8]) -> String {
        let mut sb = String::with_capacity(b.len() * 2);
        for x in b {
            sb.push_str(&format!("{x:02x}"));
        }
        sb
    }

    fn random(n: usize) -> Vec<u8> {
        use rand::RngCore;
        let mut b = vec![0u8; n];
        rand::rngs::OsRng.fill_bytes(&mut b);
        b
    }

    // ---- NTLMv2 (MS-NLMP) ----

    const SIGNATURE: [u8; 8] = [b'N', b'T', b'L', b'M', b'S', b'S', b'P', 0];
    /// Unicode, request target, NTLM, always sign, extended session security.
    const FLAGS: u32 = 0x00088205;

    // Note: helper of this port; Java had it inline or in a nested member.
    fn ntlm(
        request: &HttpMessage,
        login: &Login,
        sender: &mut dyn FnMut(&HttpMessage) -> SendResult,
    ) -> std::result::Result<SendResult, String> {
        // The handshake belongs to one connection, so both sends ask to keep it.
        let type1 = base64::engine::general_purpose::STANDARD.encode(Self::type1());
        let mut negotiate = Self::with(request, &format!("NTLM {type1}"));
        negotiate.set_header("Connection", "keep-alive");
        let challenge = sender(&negotiate);
        if !challenge.ok() || challenge.response.as_ref().map(|r| r.status_code()) != Some(401) {
            return Ok(challenge);
        }
        let mut type2: Option<Vec<u8>> = None;
        for h in challenge.response.as_ref().unwrap().headers("WWW-Authenticate") {
            let v = h.trim().to_string();
            if v.len() > 5 && v[..5].eq_ignore_ascii_case("NTLM ") {
                type2 = base64::engine::general_purpose::STANDARD
                    .decode(v[5..].trim())
                    .ok();
            }
        }
        let Some(type2) = type2 else {
            return Ok(challenge);
        };
        let token = Self::type3(
            &type2,
            &login.user,
            &login.password,
            &login.domain,
            &login.workstation,
            &Self::random(8),
            chrono::Utc::now().timestamp_millis(),
        )?;
        let mut authenticate = Self::with(
            request,
            &format!(
                "NTLM {}",
                base64::engine::general_purpose::STANDARD.encode(token)
            ),
        );
        authenticate.set_header("Connection", "keep-alive");
        Ok(sender(&authenticate))
    }

    pub fn type1() -> Vec<u8> {
        let mut b: Vec<u8> = Vec::with_capacity(32);
        b.extend_from_slice(&Self::SIGNATURE);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&(Self::FLAGS | 0x2).to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&32u32.to_le_bytes()); // domain: none
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&32u32.to_le_bytes()); // workstation: none
        b
    }

    pub fn type3(
        type2: &[u8],
        user: &str,
        password: &str,
        domain: &str,
        workstation: &str,
        client_nonce: &[u8],
        now_millis: i64,
    ) -> std::result::Result<Vec<u8>, String> {
        if type2.len() < 32 || Self::le_u32(type2, 8) != 2 {
            return Err("not an NTLM challenge".to_string());
        }
        let server_challenge = &type2[24..32];
        let mut target_info: &[u8] = &[];
        if type2.len() >= 48 {
            let len = Self::le_u16(type2, 40) as usize;
            let off = Self::le_u32(type2, 44) as usize;
            if len > 0 && off + len <= type2.len() {
                target_info = &type2[off..off + len];
            }
        }
        // The server's own clock, when it sends it, is the time to answer with.
        let mut time = Self::av_pair(target_info, 7);
        if time.as_ref().map(|t| t.len()) != Some(8) {
            let filetime = (now_millis + 11644473600000) as u64 * 10000;
            time = Some(filetime.to_le_bytes().to_vec());
        }
        let time = time.unwrap();
        let v2 = Self::ntlmv2_hash(user, password, domain)?;
        let mut blob: Vec<u8> = Vec::new();
        blob.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
        blob.extend_from_slice(&time);
        blob.extend_from_slice(client_nonce);
        blob.extend_from_slice(&[0, 0, 0, 0]);
        blob.extend_from_slice(target_info);
        blob.extend_from_slice(&[0, 0, 0, 0]);
        let mut challenge_and_blob = server_challenge.to_vec();
        challenge_and_blob.extend_from_slice(&blob);
        let proof = Self::hmac_md5(&v2, &challenge_and_blob)?;
        let mut nt = proof;
        nt.extend_from_slice(&blob);
        let mut challenge_and_nonce = server_challenge.to_vec();
        challenge_and_nonce.extend_from_slice(client_nonce);
        let mut lm = Self::hmac_md5(&v2, &challenge_and_nonce)?;
        lm.extend_from_slice(client_nonce);

        let d = Self::utf16(domain);
        let u = Self::utf16(user);
        let w = Self::utf16(workstation);
        let offset = 64;
        let mut out: Vec<u8> = Vec::with_capacity(
            offset + lm.len() + nt.len() + d.len() + u.len() + w.len(),
        );
        out.extend_from_slice(&Self::SIGNATURE);
        out.extend_from_slice(&3u32.to_le_bytes());
        let mut at = offset;
        at = Self::field(&mut out, lm.len(), at);
        at = Self::field(&mut out, nt.len(), at);
        at = Self::field(&mut out, d.len(), at);
        at = Self::field(&mut out, u.len(), at);
        at = Self::field(&mut out, w.len(), at);
        Self::field(&mut out, 0, at); // no session key
        out.extend_from_slice(&Self::FLAGS.to_le_bytes());
        out.extend_from_slice(&lm);
        out.extend_from_slice(&nt);
        out.extend_from_slice(&d);
        out.extend_from_slice(&u);
        out.extend_from_slice(&w);
        Ok(out)
    }

    fn field(out: &mut Vec<u8>, length: usize, offset: usize) -> usize {
        out.extend_from_slice(&(length as u16).to_le_bytes());
        out.extend_from_slice(&(length as u16).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset + length
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn le_u16(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn le_u32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    fn av_pair(info: &[u8], wanted: u16) -> Option<Vec<u8>> {
        let mut at = 0;
        while info.len() - at >= 4 {
            let id = Self::le_u16(info, at);
            let len = Self::le_u16(info, at + 2) as usize;
            at += 4;
            if id == 0 || len > info.len() - at {
                return None;
            }
            let value = info[at..at + len].to_vec();
            at += len;
            if id == wanted {
                return Some(value);
            }
        }
        None
    }

    /// NTOWFv2: HMAC-MD5 of the upper-cased user and the domain, keyed with the MD4 of the password.
    pub fn ntlmv2_hash(
        user: &str,
        password: &str,
        domain: &str,
    ) -> std::result::Result<Vec<u8>, String> {
        let key = Self::md4(&Self::utf16(password));
        let data = Self::utf16(&format!("{}{}", user.to_ascii_uppercase(), domain));
        Self::hmac_md5(&key, &data)
    }

    fn utf16(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn hmac_md5(key: &[u8], data: &[u8]) -> std::result::Result<Vec<u8>, String> {
        // Note: Mac.getInstance("HmacMD5") with SecretKeySpec(key, "HmacMD5") is hmac's
        // Hmac<Md5>; every key length this algorithm takes is accepted, as Mac.init accepts it.
        let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).map_err(|e| e.to_string())?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    /// MD4 (RFC 1320); the runtime no longer offers it, and NTLM is built on it.
    pub fn md4(message: &[u8]) -> Vec<u8> {
        let length = message.len();
        let padded = ((length + 8) / 64 + 1) * 64;
        let mut m = vec![0u8; padded];
        m[..length].copy_from_slice(message);
        m[length] = 0x80;
        let bits = (length as u64) * 8;
        m[padded - 8..].copy_from_slice(&bits.to_le_bytes());
        let mut a: u32 = 0x67452301;
        let mut b: u32 = 0xefcdab89;
        let mut c: u32 = 0x98badcfe;
        let mut d: u32 = 0x10325476;
        let mut x = [0u32; 16];
        for block in 0..padded / 64 {
            for i in 0..16 {
                x[i] = Self::le_u32(&m[block * 64..], i * 4);
            }
            let (aa, bb, cc, dd) = (a, b, c, d);
            let mut i = 0;
            while i < 16 {
                a = a
                    .wrapping_add((b & c) | (!b & d))
                    .wrapping_add(x[i])
                    .rotate_left(3);
                d = d
                    .wrapping_add((a & b) | (!a & c))
                    .wrapping_add(x[i + 1])
                    .rotate_left(7);
                c = c
                    .wrapping_add((d & a) | (!d & b))
                    .wrapping_add(x[i + 2])
                    .rotate_left(11);
                b = b
                    .wrapping_add((c & d) | (!c & a))
                    .wrapping_add(x[i + 3])
                    .rotate_left(19);
                i += 4;
            }
            for i in 0..4 {
                a = a
                    .wrapping_add((b & c) | (b & d) | (c & d))
                    .wrapping_add(x[i])
                    .wrapping_add(0x5a827999)
                    .rotate_left(3);
                d = d
                    .wrapping_add((a & b) | (a & c) | (b & c))
                    .wrapping_add(x[i + 4])
                    .wrapping_add(0x5a827999)
                    .rotate_left(5);
                c = c
                    .wrapping_add((d & a) | (d & b) | (a & b))
                    .wrapping_add(x[i + 8])
                    .wrapping_add(0x5a827999)
                    .rotate_left(9);
                b = b
                    .wrapping_add((c & d) | (c & a) | (d & a))
                    .wrapping_add(x[i + 12])
                    .wrapping_add(0x5a827999)
                    .rotate_left(13);
            }
            for i in [0usize, 2, 1, 3] {
                a = a
                    .wrapping_add(b ^ c ^ d)
                    .wrapping_add(x[i])
                    .wrapping_add(0x6ed9eba1)
                    .rotate_left(3);
                d = d
                    .wrapping_add(a ^ b ^ c)
                    .wrapping_add(x[i + 8])
                    .wrapping_add(0x6ed9eba1)
                    .rotate_left(9);
                c = c
                    .wrapping_add(d ^ a ^ b)
                    .wrapping_add(x[i + 4])
                    .wrapping_add(0x6ed9eba1)
                    .rotate_left(11);
                b = b
                    .wrapping_add(c ^ d ^ a)
                    .wrapping_add(x[i + 12])
                    .wrapping_add(0x6ed9eba1)
                    .rotate_left(15);
            }
            a = a.wrapping_add(aa);
            b = b.wrapping_add(bb);
            c = c.wrapping_add(cc);
            d = d.wrapping_add(dd);
        }
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&d.to_le_bytes());
        out
    }
}
