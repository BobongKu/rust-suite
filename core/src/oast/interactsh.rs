//! A client for an interactsh out-of-band collaborator server.
//!
//! This is the same protocol Nuclei uses. We register an RSA public key and a
//! correlation id with the server, mint payload hostnames under that id, and
//! poll for any DNS, HTTP or SMTP callbacks a target made to them. The server
//! returns interactions encrypted to our public key, so even a public server
//! cannot read the contents of what a target sent back.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use aes::Aes256;
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::rngs::OsRng;
use rand::Rng;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::{Oaep, RsaPrivateKey};
use sha2::Sha256;

use crate::oast::interaction::Interaction;
use crate::spider::cdp::JsonValue;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

const CHARS: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
const CORRELATION_LEN: usize = 20;
const NONCE_LEN: usize = 13;

/// How long a server is given to answer the first time. One that is down should not hold everything up.
pub const CONNECT_SECONDS: u64 = 8;

pub struct Interactsh {
    server_url: String,
    server_host: String,
    token: String,
    correlation_id: String,
    secret: String,
    private_key: RsaPrivateKey,
    public_pem: String,
    registered: AtomicBool,
    poll_location: Mutex<String>,
    poll_plain_http: AtomicBool,
}

impl Interactsh {
    pub fn new(server_url: Option<&str>, token: Option<&str>) -> Result<Self, String> {
        let mut s = match server_url {
            Some(url) if !url.trim().is_empty() => url.trim().to_string(),
            _ => "https://oast.pro".to_string(),
        };
        if s.ends_with('/') {
            s.pop();
        }
        let parsed = url::Url::parse(&s).map_err(|e| e.to_string())?;
        let server_host = parsed.host_str().unwrap_or("").to_string();
        let token = token.map(|t| t.trim().to_string()).unwrap_or_default();
        let correlation_id = random(CORRELATION_LEN);
        let secret = uuid::Uuid::new_v4().to_string();
        let private_key = RsaPrivateKey::new(&mut OsRng, 2048)
            .map_err(|e| format!("the RSA key could not be made: {}", e))?;
        let public_pem = private_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            server_url: s,
            server_host,
            token,
            correlation_id,
            secret,
            private_key,
            public_pem,
            registered: AtomicBool::new(false),
            poll_location: Mutex::new(String::new()),
            poll_plain_http: AtomicBool::new(false),
        })
    }

    pub fn server_host(&self) -> &str {
        &self.server_host
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Poll somewhere other than the server's own address (empty for the server
    /// itself), and over plain HTTP when asked: for a private server whose
    /// polling endpoint sits on another host or has no certificate.
    pub fn poll_at(&self, location: Option<&str>, plain_http: bool) {
        *self.poll_location.lock().unwrap() =
            location.map(|l| l.trim().to_string()).unwrap_or_default();
        self.poll_plain_http.store(plain_http, Ordering::SeqCst);
    }

    /// Where interactions are fetched from.
    pub fn poll_base(&self) -> String {
        let location = self.poll_location.lock().unwrap().clone();
        let mut base = if location.is_empty() {
            self.server_url.clone()
        } else {
            location
        };
        if !base.contains("://") {
            base = format!("https://{}", base);
        }
        while base.ends_with('/') {
            base.pop();
        }
        if self.poll_plain_http.load(Ordering::SeqCst) && base.starts_with("https://") {
            base = format!("http://{}", &base["https://".len()..]);
        }
        base
    }

    // Note: Java correlationId() accessor.
    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    pub fn is_registered(&self) -> bool {
        self.registered.load(Ordering::SeqCst)
    }

    // ---- registration ------------------------------------------------------

    /// Register our public key with the server. Must succeed before polling.
    pub fn register(&self) -> Result<(), String> {
        let body = format!(
            "{{\"public-key\":\"{}\",\"secret-key\":\"{}\",\"correlation-id\":\"{}\"}}",
            base64::engine::general_purpose::STANDARD.encode(self.public_pem.as_bytes()),
            self.secret,
            self.correlation_id
        );
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(CONNECT_SECONDS))
            .timeout_read(Duration::from_secs(CONNECT_SECONDS))
            .build();
        let mut request = agent
            .post(&format!("{}/register", self.server_url))
            .set("Content-Type", "application/json");
        if !self.token.is_empty() {
            request = request.set("Authorization", &self.token);
        }
        match request.send_string(&body) {
            Ok(_) => {
                self.registered.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(ureq::Error::Status(code, response)) => {
                let body = response.into_string().unwrap_or_default();
                Err(format!("registration failed: HTTP {} {}", code, body))
            }
            Err(e) => Err(e.to_string()),
        }
    }

    // ---- payloads -----------------------------------------------------------

    /// A fresh payload hostname. The correlation id prefix lets the server route
    /// the interaction to us; the random nonce suffix lets a check recognise its
    /// own callback. Returns the bare host, so a check can build a URL, a JNDI
    /// string or anything else from it.
    pub fn new_payload_host(&self) -> String {
        format!(
            "{}{}.{}",
            self.correlation_id,
            random(NONCE_LEN),
            self.server_host
        )
    }

    /// A convenience http URL for the payload host.
    pub fn new_payload_url(&self) -> String {
        format!("http://{}/", self.new_payload_host())
    }

    // ---- polling ------------------------------------------------------------

    /// Poll for new interactions, decrypt them, and return them.
    pub fn poll(&self) -> Result<Vec<Interaction>, String> {
        let mut out = Vec::new();
        if !self.is_registered() {
            return Ok(out);
        }
        let url = format!(
            "{}/poll?id={}&secret={}",
            self.poll_base(),
            self.correlation_id,
            self.secret
        );
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(CONNECT_SECONDS))
            .timeout_read(Duration::from_secs(15))
            .build();
        let mut request = agent.get(&url);
        if !self.token.is_empty() {
            request = request.set("Authorization", &self.token);
        }
        let response = match request.call() {
            Ok(response) => response,
            Err(ureq::Error::Status(_, _)) => return Ok(out),
            Err(e) => return Err(e.to_string()),
        };
        let body = response.into_string().map_err(|e| e.to_string())?;
        let root = JsonValue::parse(&body).map_err(|e| e.to_string())?;
        let aes_key_v = match root.get("aes_key") {
            Some(v) if v.is_string() => v.as_string().unwrap_or_default(),
            _ => return Ok(out),
        };
        let data_v = match root.get("data") {
            Some(v) if v.is_array() => v,
            _ => return Ok(out),
        };
        let aes_key = self.rsa_oaep_decrypt(
            &base64::engine::general_purpose::STANDARD
                .decode(aes_key_v)
                .map_err(|e| e.to_string())?,
        )?;
        for item in data_v.as_array() {
            if !item.is_string() {
                continue;
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(item.as_string().unwrap_or_default());
            let Ok(blob) = decoded else {
                continue;
            };
            let Ok(json) = aes_decrypt(&aes_key, &blob) else {
                continue;
            };
            if let Some(in_) = parse_interaction(&json) {
                out.push(in_);
            }
        }
        Ok(out)
    }

    // ---- crypto -------------------------------------------------------------

    fn rsa_oaep_decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        // The server uses SHA-256 for both the OAEP digest and the MGF1 mask.
        // Java defaults the mask to SHA-1, so the RSA crate is told SHA-256 explicitly.
        self.private_key
            .decrypt(Oaep::new::<Sha256>(), ciphertext)
            .map_err(|e| e.to_string())
    }
}

fn parse_interaction(json: &str) -> Option<Interaction> {
    let v = JsonValue::parse(json).ok()?;
    if !v.is_object() {
        return None;
    }
    Some(Interaction::new(
        str_of(&v, "protocol"),
        first_non_empty(str_of(&v, "full-id"), str_of(&v, "unique-id")),
        str_of(&v, "remote-address"),
        str_of(&v, "timestamp"),
        str_of(&v, "raw-request"),
        str_of(&v, "raw-response"),
        str_of(&v, "q-type"),
    ))
}

fn str_of(o: &JsonValue, key: &str) -> Option<String> {
    o.get(key).filter(|v| v.is_string()).and_then(|v| v.as_string())
}

fn first_non_empty(a: Option<String>, b: Option<String>) -> Option<String> {
    match a {
        Some(a) if !a.is_empty() => Some(a),
        _ => b,
    }
}

fn aes_decrypt(key: &[u8], iv_and_data: &[u8]) -> Result<String, String> {
    if iv_and_data.len() < 16 {
        return Err("the encrypted data is too short".to_string());
    }
    let (iv, ct) = iv_and_data.split_at(16);
    let mut data = ct.to_vec();
    let mut cipher = Aes256Ctr::new_from_slices(key, iv).map_err(|e| e.to_string())?;
    cipher.apply_keystream(&mut data);
    String::from_utf8(data).map_err(|e| e.to_string())
}

fn random(len: usize) -> String {
    let mut rng = OsRng;
    let mut sb = String::with_capacity(len);
    // First character a letter, so the label is always a valid hostname.
    sb.push(
        CHARS
            .chars()
            .nth(rng.gen_range(0..26))
            .unwrap_or('a'),
    );
    for _ in 1..len {
        sb.push(
            CHARS
                .chars()
                .nth(rng.gen_range(0..CHARS.len()))
                .unwrap_or('a'),
        );
    }
    sb
}
