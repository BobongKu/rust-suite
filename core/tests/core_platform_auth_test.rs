//! Platform authentication: the published test vectors, and a 401 answered end to end.

use std::io::{Read, Write};
use std::sync::Arc;

use base64::Engine as _;

use rustsuite_core::core::http_client::{HttpClient, Options};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::platform_auth as auth;
use rustsuite_core::core::platform_auth::PlatformAuth;
use rustsuite_core::core::settings::Settings;

// Note: Java's Harness runs one test at a time; the settings these cases read are
// process-wide, so the cases take this lock rather than running beside each other.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn test_settings() -> Settings {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    Settings::new()
}

fn unhex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    for i in 0..out.len() {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn put_short(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_int(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_long(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}

#[test]
fn md4_matches_rfc_1320() {
    let _guard = guard();
    assert_eq!(
        PlatformAuth::hex(&PlatformAuth::md4(&[])),
        "31d6cfe0d16ae931b73c59d7e0c089c0",
        "the empty message"
    );
    assert_eq!(
        PlatformAuth::hex(&PlatformAuth::md4(b"abc")),
        "a448017aaf21d8525fc10ae87aa6729d",
        "abc"
    );
    assert_eq!(
        PlatformAuth::hex(&PlatformAuth::md4(
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
        )),
        "e33b4ddc9c38f2199c3e7b164fcc0536",
        "a message longer than one block"
    );
}

#[test]
fn the_ntlmv2_hash_and_response_match_ms_nlmp_4_2_4() {
    let _guard = guard();
    assert_eq!(
        PlatformAuth::hex(&PlatformAuth::ntlmv2_hash("User", "Password", "Domain").unwrap()),
        "0c868a403bfd7a93a3001ef22ef02e3f",
        "NTOWFv2"
    );
    // The specification's challenge message: server challenge 0123456789abcdef, with its target information.
    let target_info = unhex(
        "02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000",
    );
    let mut t2: Vec<u8> = Vec::new();
    t2.extend_from_slice(b"NTLMSSP\0");
    put_int(&mut t2, 2);
    put_short(&mut t2, 0);
    put_short(&mut t2, 0);
    put_int(&mut t2, 48);
    put_int(&mut t2, 0x00088205);
    t2.extend_from_slice(&unhex("0123456789abcdef"));
    put_long(&mut t2, 0);
    put_short(&mut t2, target_info.len() as u16);
    put_short(&mut t2, target_info.len() as u16);
    put_int(&mut t2, 48);
    t2.extend_from_slice(&target_info);
    // Time zero is 1601 in the server's reckoning: the Unix time that maps to it.
    let t3 = PlatformAuth::type3(
        &t2,
        "User",
        "Password",
        "Domain",
        "COMPUTER",
        &unhex("aaaaaaaaaaaaaaaa"),
        -11644473600000,
    )
    .unwrap();
    let lm_off = le_u32(&t3, 16) as usize;
    let nt_off = le_u32(&t3, 24) as usize;
    let lm = PlatformAuth::hex(&t3[lm_off..lm_off + 24]);
    let proof = PlatformAuth::hex(&t3[nt_off..nt_off + 16]);
    assert_eq!(
        lm, "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa",
        "LMv2 response {lm}"
    );
    assert_eq!(proof, "68cd0ab851e51c96aabc927bebef6a1c", "NTProofStr {proof}");
    assert!(
        le_u32(&t3, 8) == 3 && &t3[0..7] == b"NTLMSSP",
        "an authenticate message"
    );
}

#[test]
fn the_digest_response_matches_rfc_2617() {
    let _guard = guard();
    let header = PlatformAuth::digest(
        "realm=\"testrealm@host.com\", qop=\"auth,auth-int\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
        "GET",
        "/dir/index.html",
        "Mufasa",
        "Circle Of Life",
        "0a4f113b",
        1,
        None,
    )
    .unwrap();
    assert!(
        header.contains("response=\"6629fae49393a05397450978507c4ef1\""),
        "{header}"
    );
    assert!(
        header.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
            && header.contains("qop=auth")
            && header.contains("nc=00000001"),
        "{header}"
    );
}

#[test]
fn credentials_are_picked_by_host_and_the_scheme_by_what_the_server_offers() {
    let _guard = guard();
    let rows = "true\t*.corp.test\tNTLMv2\talice\tpw\tCORP\tPC1\nfalse\t*\tBasic\toff\tx\t\t\ntrue\tapi.test\t\tbob\tpw2\t\t\n";
    assert_eq!(
        PlatformAuth::login_for(rows, "intranet.corp.test").unwrap().user,
        "alice",
        "by host pattern"
    );
    assert!(
        PlatformAuth::login_for(rows, "other.test").is_none(),
        "a disabled row is not used"
    );
    let offered = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
    assert_eq!(
        PlatformAuth::choose(Some("NTLMv2"), &offered(&["negotiate", "ntlm", "basic"])).as_deref(),
        Some("ntlm"),
        "the named scheme when offered"
    );
    assert_eq!(
        PlatformAuth::choose(Some(""), &offered(&["basic", "digest"])).as_deref(),
        Some("digest"),
        "else the strongest offered"
    );
    assert_eq!(
        PlatformAuth::choose(Some("NTLMv2"), &offered(&["basic"])).as_deref(),
        Some("basic"),
        "falling back to what there is"
    );
    assert!(
        PlatformAuth::choose(Some("Basic"), &offered(&["negotiate"])).is_none(),
        "nothing usable"
    );
}

#[test]
fn a_401_is_answered_with_basic_credentials_once() {
    let _guard = guard();
    let s = Arc::new(test_settings());
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("bob:s3cret")
    );
    let hits = Arc::new(std::sync::atomic::AtomicI32::new(0));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut c, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = c.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let ok = req.contains(&format!("Authorization: {expected}"));
            let body = if ok { "welcome" } else { "denied" };
            let head = if ok {
                "HTTP/1.1 200 OK\r\n"
            } else {
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\n"
            };
            let _ = c.write_all(
                format!(
                    "{head}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = c.flush();
        }
    });
    s.set(
        auth::ROWS,
        "true\t127.0.0.1\tBasic\tbob\ts3cret\t\t\n",
    );
    PlatformAuth::bind(Some(Arc::clone(&s)));
    let req = HttpMessage::new(b"GET /private HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
    let r = HttpClient::default().send(
        &HttpService::new("127.0.0.1".to_string(), port as i32, false),
        &req,
        &Options::default(),
    );
    let status = r
        .response
        .as_ref()
        .map(|x| x.status_code())
        .unwrap_or(0);
    assert!(
        r.ok() && status == 200,
        "let in on the second send: {}",
        if r.ok() {
            status.to_string()
        } else {
            r.error.clone()
        }
    );
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "two sends, no more"
    );
    s.remove(auth::ROWS);
    PlatformAuth::bind(None);
}
