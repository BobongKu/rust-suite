//! Generates a long-lived CA on first run and mints short leaf certificates
//! per host on demand.
//!
//! The 2008 original shipped one fixed certificate in a bundled keystore,
//! which no modern browser will accept. This is the replacement.

// Note: Java's `throws Exception` becomes std::io::Result; the class's own messages are kept
// character for character. The static BouncyCastleProvider registration has no Rust counterpart:
// rcgen signs the certificates and x509-parser reads them.
// Note: X509Certificate and PrivateKey have no owned JDK-free counterpart, so both are their
// DER encodings here (certificate, and PKCS#8 private key) and are parsed where Java queries them.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use chrono::Datelike as _;
use p12_keystore::{
    Certificate as P12Certificate, KeyStore as P12KeyStore, KeyStoreEntry, Pkcs12ImportPolicy,
    PrivateKey as P12PrivateKey, PrivateKeyChain,
};
use rcgen::{
    BasicConstraints, Certificate as RcgenCertificate, CertificateParams, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use regex::Regex;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::traits::PublicKeyParts;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use x509_parser::asn1_rs::Tag;

use crate::core::private_files::PrivateFiles;
use crate::proxy::proxy_listener::{Cert, ProxyListener};

// Note: the rsa crate always generates RSA keys and rcgen's PKCS_RSA_SHA256 is
// sha256WithRSAEncryption, so KEY_ALG and SIG_ALG are kept to mirror the Java constants but are not
// handed to a provider.
#[allow(dead_code)]
const KEY_ALG: &str = "RSA";
const CA_KEY_SIZE: i32 = 2048;
const LEAF_KEY_SIZE: i32 = 2048;
#[allow(dead_code)]
const SIG_ALG: &str = "SHA256WithRSA";
const PASSWORD: &str = "opensuite";
/// What the store was locked with before the product was renamed; such a store is still opened, then re-locked.
const OLD_PASSWORD: &str = "opentrap";

pub struct CertificateAuthority {
    store_path: PathBuf,
    // Note: Java's `synchronized` methods guard caCert, caKey, cache and cacheOrder with the
    // instance monitor; one mutex stands in for it, and it is held across minting just as Java
    // holds the monitor through build(). std's Mutex is not reentrant, so the private methods that
    // read those fields while it is held (build, mint, saveCa) take the locked state as an
    // argument instead of reading it off the instance.
    state: Mutex<State>,
    // Note: rcgen's KeyPair is not Clone and Certificate::from_params consumes it, so the one
    // leaf key pair is kept as its PKCS#8 DER and rebuilt for each certificate; the key material is
    // the same pair Java reuses.
    leaf_key_pair: Vec<u8>,
    /// Where an unreadable store was moved at start, when a new authority had to replace it; null otherwise.
    // Note: Java declares this field after its constructor; a Rust struct keeps all fields together.
    set_aside: Option<PathBuf>,
}

struct State {
    ca_cert: Option<Vec<u8>>,
    ca_key: Option<Vec<u8>>,
    /// Leaf contexts by host, kept bounded.
    // Note: ConcurrentHashMap → HashMap; the lock-free get Java does before synchronizing is
    // done under the same mutex that guards the CA fields.
    cache: HashMap<String, (Arc<ServerConfig>, Option<String>)>,
    /// Hosts in insertion order; guarded by the same mutex alongside minting.
    cache_order: VecDeque<String>,
}

impl CertificateAuthority {
    /// Leaf contexts by host, kept bounded: a long session through many hosts
    /// (every third-party domain on every page) would otherwise mint and retain
    /// one RSA-backed context per hostname for the whole session. Order is
    /// insertion order, for eviction; the hot path is the lock-free
    /// `cache.get` below, and an evicted host is simply re-minted on its
    /// next connection.
    const MAX_CACHED_CONTEXTS: i32 = 512;

    pub fn new(dir: &Path) -> io::Result<CertificateAuthority> {
        PrivateFiles::ensure_directory(dir)?;
        let store_path = dir.join("ca.p12");
        // Note: Java generates the leaf key pair at the end of its constructor, after the CA
        // is loaded or made; a Rust value is built with every field set, so the pair is made here
        // first. The same key material is reused for every host either way.
        let leaf_key_pair = {
            let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, LEAF_KEY_SIZE as usize)
                .map_err(|e| io::Error::other(e.to_string()))?;
            key.to_pkcs8_der()
                .map_err(|e| io::Error::other(e.to_string()))?
                .as_bytes()
                .to_vec()
        };
        let mut ca = CertificateAuthority {
            store_path,
            state: Mutex::new(State {
                ca_cert: None,
                ca_key: None,
                cache: HashMap::new(),
                cache_order: VecDeque::new(),
            }),
            leaf_key_pair,
            set_aside: None,
        };
        if !ca.store_path.exists() {
            ca.generate_ca()?;
        } else {
            match ca.load_ca() {
                Ok(()) => {}
                Err(_unreadable) => {
                    // A store that cannot be read (replaced by some other file, cut
                    // short by a full disk) would otherwise stop the proxy for good.
                    // It is kept under another name, and a new authority takes its place.
                    let aside = ca.store_path.with_file_name(format!(
                        "ca.p12.unreadable-{}",
                        chrono::Utc::now().timestamp_millis()
                    ));
                    fs::rename(&ca.store_path, &aside)?;
                    ca.generate_ca()?;
                    ca.set_aside = Some(aside);
                }
            }
        }
        Ok(ca)
    }

    /// Where an unreadable store was moved at start, when a new authority had to replace it; null otherwise.
    pub fn set_aside(&self) -> Option<PathBuf> {
        self.set_aside.clone()
    }

    /// A certificate and its private key from two files, DER or PEM.
    pub fn read_files(cert_file: &Path, key_file: &Path) -> io::Result<Pair> {
        // Note: CertificateFactory("X.509").generateCertificate reads DER or PEM; the PEM
        // header picks the branch here, and any failure becomes the same IOException.
        let cert = (|| -> io::Result<Vec<u8>> {
            let raw = fs::read(cert_file)?;
            let der = if raw
                .windows(27)
                .any(|window| window == b"-----BEGIN CERTIFICATE-----")
            {
                let mut reader = &raw[..];
                let first = rustls_pemfile::certs(&mut reader).next();
                match first {
                    Some(Ok(cert)) => cert.as_ref().to_vec(),
                    _ => return Err(io::Error::other("pem")),
                }
            } else {
                raw
            };
            x509_parser::parse_x509_certificate(&der)
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(der)
        })()
        .map_err(|_| io::Error::other("The certificate file is not an X.509 certificate."))?;
        let mut raw = fs::read(key_file)?;
        // Note: new String(raw, ISO_8859_1); lossy UTF-8 preserves the ASCII markers.
        let text = String::from_utf8_lossy(&raw).into_owned();
        if text.contains("-----BEGIN PRIVATE KEY-----") {
            // Note: replaceAll("-----[A-Z ]+-----", "") then Base64.getMimeDecoder(), which
            // ignores every character outside the base64 alphabet.
            let stripped = Regex::new("-----[A-Z ]+-----")
                .unwrap()
                .replace_all(&text, "")
                .into_owned();
            let encoded: String = stripped
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                .collect();
            // Note: Java's MIME decoder failure is an unchecked IllegalArgumentException;
            // Rust reports it through the same IOException this class throws for a bad key.
            raw = base64::engine::general_purpose::STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| {
                    io::Error::other("The key file is not an RSA private key in PKCS#8 format.")
                })?;
        }
        rsa::RsaPrivateKey::from_pkcs8_der(&raw).map_err(|_| {
            io::Error::other("The key file is not an RSA private key in PKCS#8 format.")
        })?;
        Self::checked(cert, raw)
    }

    /// The certificate and private key in a PKCS#12 store.
    pub fn read_store(store: &Path, password: &str) -> io::Result<Pair> {
        // Note: Java's char[] password is a &str here.
        let data = match fs::read(store) {
            Ok(data) => data,
            // Java's try-with-resources catches the open failure and reports this.
            Err(_) => return Err(io::Error::other("The file is not a PKCS#12 keystore.")),
        };
        let ks = match P12KeyStore::from_pkcs12(&data, password, Pkcs12ImportPolicy::Strict) {
            Ok(ks) => ks,
            // Note: Java reports a wrong password when the IOException cause is
            // UnrecoverableKeyException; p12-keystore reports the MAC mismatch that way.
            Err(p12_keystore::error::Error::MacError(_)) => {
                return Err(io::Error::other("The password is wrong."))
            }
            Err(_) => return Err(io::Error::other("The file is not a PKCS#12 keystore.")),
        };
        for (_alias, entry) in ks.entries() {
            if let KeyStoreEntry::PrivateKeyChain(chain) = entry {
                if let Some(cert) = chain.certs().first() {
                    return Self::checked(cert.as_der().to_vec(), chain.key().as_der().to_vec());
                }
            }
        }
        Err(io::Error::other(
            "The keystore holds no certificate with a private key.",
        ))
    }

    /// Refuse what this proxy could not sign with: a key of another kind, a key of another certificate, a certificate that is no authority.
    fn checked(cert: Vec<u8>, key: Vec<u8>) -> io::Result<Pair> {
        let (_remainder, x509) = match x509_parser::parse_x509_certificate(&cert) {
            Ok(parsed) => parsed,
            // Note: checked() is reached only with a certificate that already parsed, so this
            // is the same refusal Java would have raised in the caller.
            Err(_) => {
                return Err(io::Error::other(
                    "Only an RSA certificate and key can be used.",
                ))
            }
        };
        let mut modulus = match x509.public_key().parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => rsa.modulus.to_vec(),
            _ => {
                return Err(io::Error::other(
                    "Only an RSA certificate and key can be used.",
                ))
            }
        };
        // BigInteger drops the DER sign byte; the modulus is compared by value.
        while modulus.len() > 1 && modulus[0] == 0 {
            modulus.remove(0);
        }
        let private = rsa::RsaPrivateKey::from_pkcs8_der(&key)
            .map_err(|_| io::Error::other("Only an RSA certificate and key can be used."))?;
        if modulus[..] != private.n().to_bytes_be()[..] {
            return Err(io::Error::other(
                "The private key does not belong to the certificate.",
            ));
        }
        // Java: cert.getBasicConstraints() < 0 means the certificate is no authority.
        let is_ca = matches!(x509.basic_constraints(), Ok(Some(extension)) if extension.value.ca);
        if !is_ca {
            return Err(io::Error::other("The certificate is not a CA certificate."));
        }
        Ok(Pair { cert, key })
    }

    /// Take a checked certificate and key as this installation's authority, from now on.
    pub fn adopt(&self, pair: Pair) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        let old_cert = state.ca_cert.replace(pair.cert);
        let old_key = state.ca_key.replace(pair.key);
        if let Err(e) = self.save_ca(&state) {
            state.ca_cert = old_cert;
            state.ca_key = old_key;
            return Err(e);
        }
        state.cache.clear();
        state.cache_order.clear();
        Ok(())
    }

    /// The CA's private key, PKCS#8 DER.
    pub fn ca_key_der(&self) -> Vec<u8> {
        // Note: PrivateKey.getEncoded() is the PKCS#8 DER; the fields are set once
        // construction succeeds, so unwrap mirrors the NullPointerException Java would raise.
        self.state.lock().unwrap().ca_key.clone().unwrap()
    }

    /// The CA certificate and private key as a PKCS#12 store locked with the given password.
    pub fn store_bytes(&self, password: &str) -> io::Result<Vec<u8>> {
        let (cert, key) = {
            let state = self.state.lock().unwrap();
            (
                state.ca_cert.clone().unwrap(),
                state.ca_key.clone().unwrap(),
            )
        };
        let mut ks = P12KeyStore::new();
        // Java: ks.load(null, password) leaves an empty store; setKeyEntry adds the chain.
        ks.add_entry(
            "cacert",
            KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
                "cacert",
                P12PrivateKey::from_der(&key).map_err(|e| io::Error::other(e.to_string()))?,
                vec![P12Certificate::from_der(&cert).map_err(|e| io::Error::other(e.to_string()))?],
            )),
        );
        // Note: KeyStore.store(out, password) is the p12-keystore writer, whose defaults are
        // the JVM java.security PKCS#12 defaults (PBEWithHmacSHA256AndAES_256, HmacPBESHA256).
        ks.writer(password)
            .write()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    pub fn ca_certificate(&self) -> Vec<u8> {
        self.state.lock().unwrap().ca_cert.clone().unwrap()
    }

    /// Where this installation's CA lives on disk, so it can be replaced.
    pub fn store_path(&self) -> PathBuf {
        self.store_path.clone()
    }

    /// DER bytes of the CA certificate, for the browser-facing download.
    pub fn ca_certificate_der(&self) -> io::Result<Vec<u8>> {
        Ok(self.state.lock().unwrap().ca_cert.clone().unwrap())
    }

    /// Base64 SHA-256 of the CA's SubjectPublicKeyInfo. This is the value for
    /// Chromium's --ignore-certificate-errors-spki-list flag, which makes the
    /// browser trust leaf certificates under this one CA and no other.
    pub fn spki_fingerprint(&self) -> io::Result<String> {
        let cert = self.state.lock().unwrap().ca_cert.clone().unwrap();
        let (_remainder, x509) = x509_parser::parse_x509_certificate(&cert)
            .map_err(|e| io::Error::other(e.to_string()))?;
        // Java: caCert.getPublicKey().getEncoded() is the SubjectPublicKeyInfo DER.
        let spki = x509.public_key().raw;
        let hash = Sha256::digest(spki);
        Ok(base64::engine::general_purpose::STANDARD.encode(hash))
    }

    /// Public-only directory containing `ca.pem` and `ca-bundle.pem` (never stores `ca.p12` private key).
    pub fn public_dir(&self) -> PathBuf {
        self.store_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("public")
    }

    /// Disk path to the public-only CA certificate PEM (`ca.pem`).
    pub fn public_ca_pem_path(&self) -> PathBuf {
        self.public_dir().join("ca.pem")
    }

    /// Disk path to the combined system-root + Rust Suite CA PEM bundle (`ca-bundle.pem`)
    /// safe for `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`.
    pub fn public_ca_bundle_path(&self) -> PathBuf {
        self.public_dir().join("ca-bundle.pem")
    }

    /// Combined PEM bundle: OS root CAs (when available) + this installation's public CA cert.
    pub fn ca_bundle_pem(&self) -> io::Result<String> {
        let ca_pem = self.ca_certificate_pem()?;
        Ok(Self::build_ca_bundle_pem(&ca_pem))
    }

    pub fn ca_certificate_pem(&self) -> io::Result<String> {
        let der = self.ca_certificate_der()?;
        Ok(Self::encode_cert_der_as_pem(&der))
    }

    fn encode_cert_der_as_pem(der: &[u8]) -> String {
        // Note: Base64.getMimeEncoder(64, {'\n'}) wraps at 64 characters with '\n' between
        // lines; the base64 crate has no line-wrapping encoder.
        let encoded = base64::engine::general_purpose::STANDARD.encode(der);
        let mut wrapped = String::with_capacity(encoded.len() + encoded.len() / 64);
        for (index, chunk) in encoded.as_bytes().chunks(64).enumerate() {
            if index > 0 {
                wrapped.push('\n');
            }
            wrapped.push_str(std::str::from_utf8(chunk).unwrap());
        }
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            wrapped
        )
    }

    #[cfg(not(target_os = "windows"))]
    fn read_system_ca_bundle_pem() -> Option<String> {
        const CANDIDATES: &[&str] = &[
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        ];
        for path in CANDIDATES {
            if let Ok(content) = fs::read_to_string(path) {
                if content.contains("-----BEGIN CERTIFICATE-----") {
                    return Some(content);
                }
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    fn read_system_ca_bundle_pem() -> Option<String> {
        use std::collections::HashSet;
        use std::ffi::c_void;

        #[repr(C)]
        struct CertContext {
            dw_cert_encoding_type: u32,
            pb_cert_encoded: *const u8,
            cb_cert_encoded: u32,
            p_cert_info: *const c_void,
            h_cert_store: *mut c_void,
        }

        #[link(name = "crypt32")]
        extern "system" {
            fn CertOpenSystemStoreW(h_prov: usize, sz_subsystem_protocol: *const u16) -> *mut c_void;
            fn CertEnumCertificatesInStore(
                h_cert_store: *mut c_void,
                p_prev_cert_context: *const CertContext,
            ) -> *const CertContext;
            fn CertCloseStore(h_cert_store: *mut c_void, dw_flags: u32) -> i32;
        }

        fn read_store_ders(store_name: &str) -> Vec<Vec<u8>> {
            let wide: Vec<u16> = store_name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut out = Vec::new();
            unsafe {
                let store = CertOpenSystemStoreW(0, wide.as_ptr());
                if store.is_null() {
                    return out;
                }
                let mut prev: *const CertContext = std::ptr::null();
                loop {
                    let ctx = CertEnumCertificatesInStore(store, prev);
                    if ctx.is_null() {
                        break;
                    }
                    let c = &*ctx;
                    if !c.pb_cert_encoded.is_null() && c.cb_cert_encoded > 0 {
                        let slice = std::slice::from_raw_parts(
                            c.pb_cert_encoded,
                            c.cb_cert_encoded as usize,
                        );
                        out.push(slice.to_vec());
                    }
                    prev = ctx;
                }
                CertCloseStore(store, 0);
            }
            out
        }

        let disallowed: HashSet<Vec<u8>> = read_store_ders("Disallowed").into_iter().collect();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut pem = String::new();
        for store_name in ["ROOT", "AuthRoot"] {
            for der in read_store_ders(store_name) {
                if disallowed.contains(&der) || !seen.insert(der.clone()) {
                    continue;
                }
                if let Ok((_, cert)) = x509_parser::parse_x509_certificate(&der) {
                    if !cert.validity().is_valid() {
                        continue;
                    }
                    pem.push_str(&Self::encode_cert_der_as_pem(&der));
                }
            }
        }
        if pem.contains("-----BEGIN CERTIFICATE-----") {
            Some(pem)
        } else {
            None
        }
    }

    fn build_ca_bundle_pem(ca_pem: &str) -> String {
        match Self::read_system_ca_bundle_pem() {
            Some(mut sys) => {
                if !sys.ends_with('\n') {
                    sys.push('\n');
                }
                if !sys.contains(ca_pem.trim()) {
                    sys.push_str("\n# Rust Suite Local Proxy CA\n");
                    sys.push_str(ca_pem);
                }
                sys
            }
            None => ca_pem.to_string(),
        }
    }

    fn write_public_file_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!(
            "tmp.{}.{}.{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            seq
        ));
        let res = (|| -> io::Result<()> {
            fs::write(&tmp, content)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
            }
            #[cfg(target_os = "windows")]
            {
                let mut last_err = None;
                for attempt in 0..4 {
                    match fs::rename(&tmp, path) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            if attempt < 3 {
                                std::thread::sleep(std::time::Duration::from_millis(15));
                            }
                        }
                    }
                }
                if let Some(e) = last_err {
                    return Err(e);
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                fs::rename(&tmp, path)?;
            }
            Ok(())
        })();
        let _ = fs::remove_file(&tmp);
        res
    }

    /// Exports only the public X.509 certificate (`ca.pem`) and system-combined bundle
    /// (`ca-bundle.pem`) into `<ca_dir>/public/`. Private keys are never written here.
    fn export_public_files_from_der(&self, cert_der: &[u8]) -> io::Result<()> {
        let public_dir = self.public_dir();
        fs::create_dir_all(&public_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&public_dir, fs::Permissions::from_mode(0o755));
        }
        let ca_pem = Self::encode_cert_der_as_pem(cert_der);
        let bundle_pem = Self::build_ca_bundle_pem(&ca_pem);
        Self::write_public_file_atomic(&self.public_ca_pem_path(), ca_pem.as_bytes())?;
        Self::write_public_file_atomic(&self.public_ca_bundle_path(), bundle_pem.as_bytes())?;
        Ok(())
    }

    fn load_ca(&self) -> io::Result<()> {
        let data = fs::read(&self.store_path)?;
        // Note: ks.load(in, PASSWORD), retried with OLD_PASSWORD when it throws IOException.
        let mut opened = PASSWORD;
        let mut attempt = P12KeyStore::from_pkcs12(&data, PASSWORD, Pkcs12ImportPolicy::Strict);
        if attempt.is_err() {
            // A store made before the rename: the same authority is kept, so the
            // certificate already trusted in browsers goes on working.
            attempt = P12KeyStore::from_pkcs12(&data, OLD_PASSWORD, Pkcs12ImportPolicy::Strict);
            opened = OLD_PASSWORD;
        }
        let ks = attempt.map_err(|e| io::Error::other(e.to_string()))?;
        // Java: caCert = ks.getCertificate("ca"); caKey = ks.getKey("ca", opened).
        let (cert, key) = match ks.entry("ca") {
            Some(KeyStoreEntry::PrivateKeyChain(chain)) => (
                chain.certs().first().map(|cert| cert.as_der().to_vec()),
                Some(chain.key().as_der().to_vec()),
            ),
            _ => (None, None),
        };
        let mut state = self.state.lock().unwrap();
        state.ca_cert = cert;
        state.ca_key = key;
        if state.ca_cert.is_none() || state.ca_key.is_none() {
            drop(state);
            self.generate_ca()?;
            return Ok(());
        }
        if opened == OLD_PASSWORD {
            self.save_ca(&state)?;
        } else {
            PrivateFiles::restrict_file(&self.store_path);
            if let Some(ref cert_der) = state.ca_cert {
                let _ = self.export_public_files_from_der(cert_der);
            }
        }
        Ok(())
    }

    /// Write the authority's key and certificate to the store.
    // Note: Java's saveCa() reads caCert/caKey off the instance; those live under the state
    // mutex, which std's Mutex does not let the writer re-enter, so the locked state is passed in.
    fn save_ca(&self, state: &State) -> io::Result<()> {
        let cert = state.ca_cert.clone().unwrap();
        let key = state.ca_key.clone().unwrap();
        let mut ks = P12KeyStore::new();
        ks.add_entry(
            "ca",
            KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
                "ca",
                P12PrivateKey::from_der(&key).map_err(|e| io::Error::other(e.to_string()))?,
                vec![P12Certificate::from_der(&cert).map_err(|e| io::Error::other(e.to_string()))?],
            )),
        );
        let bytes = ks
            .writer(PASSWORD)
            .write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        // Written beside the store in a unique private temp file and moved over it: a write that
        // fails part way leaves the old store whole, and concurrent saves never race on one name.
        use std::sync::atomic::{AtomicU64, Ordering};
        static CA_SAVE_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = CA_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let fresh = self.store_path.with_file_name(format!(
            "ca.p12.new.{}.{}.{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            seq
        ));
        let result = (|| -> io::Result<()> {
            PrivateFiles::create_owner_only_file(&fresh)?;
            {
                let mut out = OpenOptions::new().write(true).truncate(true).open(&fresh)?;
                out.write_all(&bytes)?;
                out.flush()?;
            }
            #[cfg(target_os = "windows")]
            {
                let mut last_err = None;
                for attempt in 0..4 {
                    match fs::rename(&fresh, &self.store_path) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            if attempt < 3 {
                                std::thread::sleep(std::time::Duration::from_millis(15));
                            }
                        }
                    }
                }
                if let Some(e) = last_err {
                    return Err(e);
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                fs::rename(&fresh, &self.store_path)?;
            }
            PrivateFiles::restrict_file(&self.store_path);
            Ok(())
        })();
        // Java's finally clause: the half-written file never survives.
        let _ = fs::remove_file(&fresh);
        if result.is_ok() {
            let _ = self.export_public_files_from_der(&cert);
        }
        result
    }

    fn generate_ca(&self) -> io::Result<()> {
        // Note: KeyPairGenerator.getInstance(KEY_ALG).initialize(CA_KEY_SIZE) — the rsa crate
        // generates RSA keys (ring has none) and rcgen takes the PKCS#8 DER to sign with.
        let private = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, CA_KEY_SIZE as usize)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let key_der = private
            .to_pkcs8_der()
            .map_err(|e| io::Error::other(e.to_string()))?
            .as_bytes()
            .to_vec();
        let key_pair = KeyPair::from_der_and_sign_algo(&key_der, &rcgen::PKCS_RSA_SHA256)
            .map_err(|e| io::Error::other(e.to_string()))?;

        // X500Name("CN=Open Suite Proxy CA, O=Open Suite, OU=Certificate Authority")
        let mut name = rcgen::DistinguishedName::new();
        name.push(DnType::CommonName, "Open Suite Proxy CA");
        name.push(DnType::OrganizationName, "Open Suite");
        name.push(DnType::OrganizationalUnitName, "Certificate Authority");

        let now = chrono::Utc::now().timestamp_millis();
        let mut params = CertificateParams::default();
        params.alg = &rcgen::PKCS_RSA_SHA256;
        // BigInteger.valueOf(now) is a positive DER INTEGER; yasna strips the leading zeros.
        params.serial_number = Some(SerialNumber::from_slice(&now.to_be_bytes()));
        // Note: new Date(now ± n days) becomes rcgen's whole UTC day (date_time_ymd), because
        // the time crate is not a dependency of this crate; the same calendar days are covered.
        let from = chrono::DateTime::from_timestamp_millis(now - 24 * 3600 * 1000).unwrap();
        let to = chrono::DateTime::from_timestamp_millis(now + 3650 * 24 * 3600 * 1000).unwrap();
        params.not_before = rcgen::date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
        params.not_after = rcgen::date_time_ymd(to.year(), to.month() as u8, to.day() as u8);
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // Extension.basicConstraints (critical, CA), Extension.keyUsage (critical) and
        // Extension.subjectKeyIdentifier (non-critical) are what rcgen writes for a CA.
        // Note: rcgen's subject key identifier is RFC 7093 SHA-256 truncated where
        // BouncyCastle used SHA-1 of the public key bits; the extension is otherwise the same.
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.key_pair = Some(key_pair);
        let certificate =
            RcgenCertificate::from_params(params).map_err(|e| io::Error::other(e.to_string()))?;
        // JcaContentSignerBuilder(SIG_ALG).build(kp.getPrivate()): the CA signs itself.
        let der = certificate
            .serialize_der()
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut state = self.state.lock().unwrap();
        state.ca_cert = Some(der);
        state.ca_key = Some(key_der);
        self.save_ca(&state)
    }

    /// A TLS context presenting a CA-signed certificate valid for this host.
    // Note: Java overloads contextFor; Rust has no overloading, so the one-argument form has
    // its own name.
    pub fn context_for_host(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        self.context_for(host, None)
    }

    /// A TLS context for this host, built the way the listener asks for.
    ///
    /// Per-host is the default and signs a fresh leaf with this
    /// installation's CA. A specific hostname signs one leaf and presents it
    /// whatever host is asked for, which is what a client that pins a name
    /// wants. Self-signed skips the CA altogether, so a client sees an
    /// untrusted certificate unless it was told to accept that one. A custom
    /// store presents a PKCS#12 the tester supplies, untouched.
    // Note: SSLContext becomes rustls::ServerConfig, shared through Arc because Java hands
    // the same cached object to every caller for a host.
    pub fn context_for(
        &self,
        host: &str,
        cfg: Option<&ProxyListener>,
    ) -> io::Result<Arc<ServerConfig>> {
        self.context_for_with_alpn(host, cfg, &[])
    }

    /// Mint a CA-signed leaf certificate DER for `host` (e.g., for OS `SecTrust` evaluation).
    pub fn mint_leaf_der(&self, host: &str) -> io::Result<Vec<u8>> {
        let state = self.state.lock().unwrap();
        self.mint(host, &state)
    }

    /// SHA-256 hex digest of the cached leaf certificate for `(host, cfg, alpn)`, if present.
    pub fn cached_leaf_sha256(
        &self,
        host: &str,
        cfg: Option<&ProxyListener>,
        alpn: &[&[u8]],
    ) -> Option<String> {
        let base_key = Self::cache_key(host, cfg);
        let key = if alpn.is_empty() {
            base_key
        } else {
            let joined: Vec<String> = alpn
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            format!("{}\u{0}alpn:{}", base_key, joined.join(","))
        };
        self.state
            .lock()
            .unwrap()
            .cache
            .get(&key)
            .and_then(|(_, fp)| fp.clone())
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let hash = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in hash {
            out.push_str(&format!("{:02x}", b));
        }
        out
    }

    /// A TLS context for this host with optional ALPN protocols (e.g., `&[b"h2"]` for gRPC
    /// clients that only offer `h2`, while browsers offering `http/1.1` keep default HTTP/1.1).
    pub fn context_for_with_alpn(
        &self,
        host: &str,
        cfg: Option<&ProxyListener>,
        alpn: &[&[u8]],
    ) -> io::Result<Arc<ServerConfig>> {
        let base_key = Self::cache_key(host, cfg);
        let key = if alpn.is_empty() {
            base_key
        } else {
            let joined: Vec<String> = alpn
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            format!("{}\u{0}alpn:{}", base_key, joined.join(","))
        };
        let mut state = self.state.lock().unwrap();
        // Note: Java reads the ConcurrentHashMap unlocked and re-checks inside the monitor;
        // the mutex that guards the CA fields also guards the map, so one check covers both.
        if let Some((found, _)) = state.cache.get(&key) {
            return Ok(found.clone());
        }
        let (f, leaf_sha256) = self.build_with_alpn(host, cfg, &state, alpn)?;
        state.cache.insert(key.clone(), (f.clone(), leaf_sha256));
        // Bounded, oldest first: keep the cache from growing one context
        // per hostname ever visited.
        state.cache_order.push_back(key);
        while state.cache_order.len() > Self::MAX_CACHED_CONTEXTS as usize {
            if let Some(evict) = state.cache_order.pop_front() {
                state.cache.remove(&evict);
            }
        }
        Ok(f)
    }

    /// The cache is keyed by the certificate the listener will present, not by
    /// host alone: changing the mode on a listener must not keep serving the
    /// context minted under the previous one.
    pub fn cache_key(host: &str, cfg: Option<&ProxyListener>) -> String {
        let cfg = match cfg {
            None => return format!("per-host\u{0}{}", host),
            Some(cfg) => cfg,
        };
        let base = match cfg.cert {
            Cert::PerHost => format!("per-host\u{0}{}", host),
            Cert::SelfSigned => format!("self\u{0}{}", host),
            Cert::SpecificHostname => {
                let trimmed = cfg.cert_hostname.trim();
                if trimmed.is_empty() {
                    format!("per-host\u{0}{}", host)
                } else {
                    format!("named\u{0}{}", trimmed)
                }
            }
            Cert::Custom => format!("custom\u{0}{}", cfg.cert_file),
        };
        let proto = Self::protocol_cache_tag(Some(cfg));
        if proto.is_empty() {
            base
        } else {
            format!("{}\u{0}tls:{}", base, proto)
        }
    }

    fn resolve_protocol_versions(
        cfg: Option<&ProxyListener>,
    ) -> Vec<&'static rustls::SupportedProtocolVersion> {
        const SUPPORTED: [&str; 2] = ["TLSv1.3", "TLSv1.2"];
        let mut enabled: Vec<String> = SUPPORTED.iter().map(|s| (*s).to_string()).collect();
        crate::proxy::proxy_server::ProxyServer::apply_protocols(&mut enabled, &SUPPORTED, cfg);
        let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
        for name in &enabled {
            match name.as_str() {
                "TLSv1.3" => versions.push(&rustls::version::TLS13),
                "TLSv1.2" => versions.push(&rustls::version::TLS12),
                _ => {}
            }
        }
        if versions.is_empty() {
            versions.push(&rustls::version::TLS13);
            versions.push(&rustls::version::TLS12);
        }
        versions
    }

    fn protocol_cache_tag(cfg: Option<&ProxyListener>) -> String {
        let versions = Self::resolve_protocol_versions(cfg);
        let has_13 = versions
            .iter()
            .any(|v| v.version == rustls::ProtocolVersion::TLSv1_3);
        let has_12 = versions
            .iter()
            .any(|v| v.version == rustls::ProtocolVersion::TLSv1_2);
        match (has_13, has_12) {
            (true, true) => String::new(),
            (true, false) => "TLSv1.3".to_string(),
            (false, true) => "TLSv1.2".to_string(),
            (false, false) => String::new(),
        }
    }

    fn build_with_alpn(
        &self,
        host: &str,
        cfg: Option<&ProxyListener>,
        state: &State,
        alpn: &[&[u8]],
    ) -> io::Result<(Arc<ServerConfig>, Option<String>)> {
        let mode = match cfg {
            Some(cfg) => cfg.cert,
            None => Cert::PerHost,
        };
        if mode == Cert::Custom {
            // Note: Java calls customContext(cfg); a Custom mode is only reachable with a cfg.
            return self.custom_context_with_alpn(cfg.unwrap(), alpn);
        }

        let subject = if mode == Cert::SpecificHostname
            && cfg
                .map(|cfg| !cfg.cert_hostname.trim().is_empty())
                .unwrap_or(false)
        {
            // Java: cfg.certHostname.trim(); String.isBlank() is an empty trim here.
            cfg.unwrap().cert_hostname.trim().to_string()
        } else {
            host.to_string()
        };
        let self_signed = mode == Cert::SelfSigned;

        let leaf = if self_signed {
            self.mint_self_signed(&subject)?
        } else {
            self.mint(&subject, state)?
        };
        let leaf_fp = Some(Self::sha256_hex(&leaf));
        let mut ks = P12KeyStore::new();
        // Java: ks.load(null, PASSWORD); setKeyEntry("leaf", leafKeyPair.getPrivate(), PASSWORD, chain)
        // A self-signed leaf stands alone; a CA-signed one carries the CA so
        // the client can build the chain.
        let mut chain =
            vec![P12Certificate::from_der(&leaf).map_err(|e| io::Error::other(e.to_string()))?];
        if !self_signed {
            chain.push(
                P12Certificate::from_der(state.ca_cert.as_ref().unwrap())
                    .map_err(|e| io::Error::other(e.to_string()))?,
            );
        }
        ks.add_entry(
            "leaf",
            KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
                "leaf",
                P12PrivateKey::from_der(&self.leaf_key_pair)
                    .map_err(|e| io::Error::other(e.to_string()))?,
                chain,
            )),
        );
        let ctx = Self::context_of_with_alpn(&ks, PASSWORD, alpn, cfg)?;
        Ok((ctx, leaf_fp))
    }

    /// A PKCS#12 the tester supplied, presented as it is.
    fn custom_context_with_alpn(
        &self,
        cfg: &ProxyListener,
        alpn: &[&[u8]],
    ) -> io::Result<(Arc<ServerConfig>, Option<String>)> {
        if cfg.cert_file.trim().is_empty() {
            return Err(io::Error::other(
                "No certificate file is set for this listener.",
            ));
        }
        // Note: Java's null certPassword has no counterpart for a String field, which holds
        // the empty password until one is typed.
        let password = cfg.cert_password.clone();
        let data = fs::read(Path::new(&cfg.cert_file))?;
        let ks = P12KeyStore::from_pkcs12(&data, &password, Pkcs12ImportPolicy::Strict)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let leaf_fp = ks
            .private_key_chain()
            .and_then(|(_, chain)| chain.certs().first().map(|c| Self::sha256_hex(c.as_der())));
        let ctx = Self::context_of_with_alpn(&ks, &password, alpn, Some(cfg))?;
        Ok((ctx, leaf_fp))
    }

    // Note: KeyManagerFactory.getInstance(getDefaultAlgorithm()).init(ks, password) is the
    // store's one key chain here; p12-keystore decrypts entries at import, so the password is
    // carried only for the signature Java gives it.
    fn context_of_with_alpn(
        ks: &P12KeyStore,
        password: &str,
        alpn: &[&[u8]],
        cfg: Option<&ProxyListener>,
    ) -> io::Result<Arc<ServerConfig>> {
        let _ = password;
        let chain = match ks.private_key_chain() {
            Some((_alias, chain)) => chain,
            // Note: KeyManagerFactory.init throws KeyStoreException for a store with no key
            // entry; this is the message the class uses for the same condition.
            None => {
                return Err(io::Error::other(
                    "The keystore holds no certificate with a private key.",
                ))
            }
        };
        let certs = chain
            .certs()
            .iter()
            .map(|cert| CertificateDer::from(cert.as_der().to_vec()))
            .collect::<Vec<_>>();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(chain.key().as_der().to_vec()));
        // Note: SSLContext.getInstance("TLS").init(keyManagers, null, new SecureRandom()) —
        // a rustls::ServerConfig presenting the same chain, with no client authentication and no
        // trust managers, which a server does not need. SecureRandom is rustls's own randomness.
        // Note: ureq enables rustls's ring feature, so two CryptoProviders are compiled in
        // and rustls's process default is ambiguous; the provider this crate asks for is named.
        let versions = Self::resolve_protocol_versions(cfg);
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&versions)
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::other(e.to_string()))?;
        if !alpn.is_empty() {
            config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        }
        Ok(Arc::new(config))
    }

    /// A leaf that signs itself. No CA is involved, so a client that trusts
    /// this installation's CA still will not trust this: that is the point of
    /// the choice, and it is how a server with its own certificate behaves.
    fn mint_self_signed(&self, host: &str) -> io::Result<Vec<u8>> {
        let bare_host = Self::strip_ipv6_brackets(host);
        let now = chrono::Utc::now().timestamp_millis();
        let mut params = CertificateParams::default();
        params.alg = &rcgen::PKCS_RSA_SHA256;
        // Java: BigInteger.valueOf(now + host.hashCode()), String.hashCode over UTF-16 units.
        let mut hash: i32 = 0;
        for unit in bare_host.encode_utf16() {
            hash = hash.wrapping_mul(31).wrapping_add(unit as i32);
        }
        params.serial_number = Some(SerialNumber::from_slice(&(now + hash as i64).to_be_bytes()));
        let from = chrono::DateTime::from_timestamp_millis(now - 24 * 3600 * 1000).unwrap();
        // 396 days upper bound + 1 day backdate = 397 days total span, safely under both
        // Apple's 825-day SecTrust local-CA limit and the 398-day browser validity limit.
        let to = chrono::DateTime::from_timestamp_millis(now + 396 * 24 * 3600 * 1000).unwrap();
        params.not_before = rcgen::date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
        params.not_after = rcgen::date_time_ymd(to.year(), to.month() as u8, to.day() as u8);
        // X500Name("CN=" + host.replace(",", "") + ", O=Open Suite")
        let mut subject = rcgen::DistinguishedName::new();
        subject.push(DnType::CommonName, bare_host.replace(',', ""));
        subject.push(DnType::OrganizationName, "Open Suite");
        params.distinguished_name = subject;
        params.is_ca = IsCa::NoCa;
        // Note: Java adds basicConstraints non-critical with CA:FALSE; rcgen's ExplicitNoCa
        // would also add a subject key identifier and mark the constraints critical, so the same
        // extension is written by hand as its DER content SEQUENCE {} and stays non-critical.
        // Note: rcgen writes subjectAltName, keyUsage, extendedKeyUsage and then the custom
        // extensions, where BouncyCastle wrote basicConstraints first; the extension set,
        // values and criticalities are the same.
        params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 19],
            vec![0x30, 0x00],
        )];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Java: new GeneralName(isIpAddress(host) ? iPAddress : dNSName, host)
        params.subject_alt_names = vec![if Self::is_ip_address(bare_host) {
            // Note: BouncyCastle refuses an invalid iPAddress GeneralName with
            // IllegalArgumentException("IP Address is invalid"); Rust reports it as an Err.
            SanType::IpAddress(
                bare_host
                    .parse()
                    .map_err(|_| io::Error::other("IP Address is invalid"))?,
            )
        } else {
            SanType::DnsName(bare_host.to_string())
        }];
        params.key_pair = Some(
            KeyPair::from_der_and_sign_algo(&self.leaf_key_pair, &rcgen::PKCS_RSA_SHA256)
                .map_err(|e| io::Error::other(e.to_string()))?,
        );
        let certificate =
            RcgenCertificate::from_params(params).map_err(|e| io::Error::other(e.to_string()))?;
        // JcaContentSignerBuilder(SIG_ALG).build(leafKeyPair.getPrivate())
        certificate
            .serialize_der()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn mint(&self, host: &str, state: &State) -> io::Result<Vec<u8>> {
        let bare_host = Self::strip_ipv6_brackets(host);
        let now = chrono::Utc::now().timestamp_millis();
        let mut params = CertificateParams::default();
        params.alg = &rcgen::PKCS_RSA_SHA256;
        // Java: BigInteger.valueOf(now + host.hashCode()), String.hashCode over UTF-16 units.
        let mut hash: i32 = 0;
        for unit in bare_host.encode_utf16() {
            hash = hash.wrapping_mul(31).wrapping_add(unit as i32);
        }
        params.serial_number = Some(SerialNumber::from_slice(&(now + hash as i64).to_be_bytes()));
        let from = chrono::DateTime::from_timestamp_millis(now - 24 * 3600 * 1000).unwrap();
        // 396 days upper bound + 1 day backdate = 397 days total span, safely under both
        // Apple's 825-day SecTrust local-CA limit and the 398-day browser validity limit.
        let to = chrono::DateTime::from_timestamp_millis(now + 396 * 24 * 3600 * 1000).unwrap();
        params.not_before = rcgen::date_time_ymd(from.year(), from.month() as u8, from.day() as u8);
        params.not_after = rcgen::date_time_ymd(to.year(), to.month() as u8, to.day() as u8);

        // X500Name("CN=" + host.replace(",", "") + ", O=Open Suite")
        let mut subject = rcgen::DistinguishedName::new();
        subject.push(DnType::CommonName, bare_host.replace(',', ""));
        subject.push(DnType::OrganizationName, "Open Suite");
        params.distinguished_name = subject;
        params.is_ca = IsCa::NoCa;
        // Note: as in mintSelfSigned, basicConstraints CA:FALSE is written as its DER
        // SEQUENCE {} so it stays non-critical and no subject key identifier is added.
        params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 19],
            vec![0x30, 0x00],
        )];
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = vec![if Self::is_ip_address(bare_host) {
            SanType::IpAddress(
                bare_host
                    .parse()
                    .map_err(|_| io::Error::other("IP Address is invalid"))?,
            )
        } else {
            SanType::DnsName(bare_host.to_string())
        }];
        params.key_pair = Some(
            KeyPair::from_der_and_sign_algo(&self.leaf_key_pair, &rcgen::PKCS_RSA_SHA256)
                .map_err(|e| io::Error::other(e.to_string()))?,
        );

        // Use the CA's exact subject encoding as the issuer, so the chain links
        // byte-for-byte and the keystore accepts {leaf, ca}.
        // Note: Java takes the holder's X500Name; rcgen takes a DistinguishedName, so the CA
        // certificate's subject attributes are re-pushed with the string type they carry in the
        // certificate (a NumericString, which rcgen has no variant for, becomes a UTF8String).
        let ca_der = state.ca_cert.as_ref().unwrap();
        let (_remainder, ca_x509) = x509_parser::parse_x509_certificate(ca_der)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut issuer = rcgen::DistinguishedName::new();
        for rdn in ca_x509.subject().iter() {
            for attribute in rdn.iter() {
                // Note: Oid::iter is an Option (None when an arc does not fit u64).
                let oid = attribute
                    .attr_type()
                    .iter()
                    .map(|arcs| arcs.collect::<Vec<u64>>())
                    .unwrap_or_default();
                let ty = match oid.as_slice() {
                    [2, 5, 4, 3] => DnType::CommonName,
                    [2, 5, 4, 6] => DnType::CountryName,
                    [2, 5, 4, 7] => DnType::LocalityName,
                    [2, 5, 4, 8] => DnType::StateOrProvinceName,
                    [2, 5, 4, 10] => DnType::OrganizationName,
                    [2, 5, 4, 11] => DnType::OrganizationalUnitName,
                    oid => DnType::CustomDnType(oid.to_vec()),
                };
                let value = attribute.attr_value();
                let value = match value.tag() {
                    Tag::BmpString => DnValue::BmpString(value.data.to_vec()),
                    Tag::Ia5String => {
                        DnValue::Ia5String(attribute.as_str().unwrap_or("").to_string())
                    }
                    Tag::PrintableString => {
                        DnValue::PrintableString(attribute.as_str().unwrap_or("").to_string())
                    }
                    Tag::TeletexString => DnValue::TeletexString(value.data.to_vec()),
                    Tag::UniversalString => DnValue::UniversalString(value.data.to_vec()),
                    _ => DnValue::Utf8String(attribute.as_str().unwrap_or("").to_string()),
                };
                issuer.push(ty, value);
            }
        }
        let mut ca_params = CertificateParams::default();
        ca_params.alg = &rcgen::PKCS_RSA_SHA256;
        ca_params.distinguished_name = issuer;
        ca_params.key_pair = Some(
            KeyPair::from_der_and_sign_algo(
                state.ca_key.as_ref().unwrap(),
                &rcgen::PKCS_RSA_SHA256,
            )
            .map_err(|e| io::Error::other(e.to_string()))?,
        );
        let ca = RcgenCertificate::from_params(ca_params)
            .map_err(|e| io::Error::other(e.to_string()))?;

        let certificate =
            RcgenCertificate::from_params(params).map_err(|e| io::Error::other(e.to_string()))?;
        // JcaContentSignerBuilder(SIG_ALG).build(caKey)
        certificate
            .serialize_der_with_signer(&ca)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn strip_ipv6_brackets(host: &str) -> &str {
        let trimmed = host.trim();
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if inner.contains(':') {
                return inner;
            }
        }
        trimmed
    }

    fn is_ip_address(s: &str) -> bool {
        let s = Self::strip_ipv6_brackets(s);
        // Note: Java String.matches requires the whole string to match, so the pattern is
        // anchored; [0-9] keeps Java's ASCII \d, which Rust's \d (Unicode) would widen.
        let re = Regex::new(r"\A[0-9]{1,3}(\.[0-9]{1,3}){3}\z").unwrap();
        re.is_match(s) || s.contains(':')
    }
}

/// A CA certificate with its private key, read from files and checked, not yet in use.
// Note: Java's record Pair(X509Certificate cert, PrivateKey key) is this struct; a record
// nested in the class becomes a module-level one, and both fields are DER byte strings.
pub struct Pair {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU64, Ordering};

    static CA_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_ca() -> (CertificateAuthority, std::path::PathBuf) {
        let seq = CA_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "opensuite-ca-unit-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ca = CertificateAuthority::new(&dir).unwrap();
        (ca, dir)
    }

    #[test]
    fn leaf_certs_stay_within_398_day_browser_and_apple_limits() {
        let (ca, dir) = temp_ca();
        let state = ca.state.lock().unwrap();
        let signed_der = ca.mint("example.com", &state).unwrap();
        let self_der = ca.mint_self_signed("example.com").unwrap();
        drop(state);

        for (label, der) in [("ca-signed", signed_der), ("self-signed", self_der)] {
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            let nb = cert.validity().not_before.timestamp();
            let na = cert.validity().not_after.timestamp();
            let span_secs = na - nb;
            assert!(
                span_secs > 0 && span_secs <= 397 * 24 * 3600,
                "{label} cert span {span_secs}s exceeds 397 days"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_certs_accept_bracketed_and_bare_ipv6_literals() {
        let (ca, dir) = temp_ca();
        let state = ca.state.lock().unwrap();
        let der_bracketed = ca.mint("[::1]", &state).unwrap();
        let der_bare = ca.mint("::1", &state).unwrap();
        let self_bracketed = ca.mint_self_signed("[2001:db8::1]").unwrap();
        drop(state);

        for der in [der_bracketed, der_bare, self_bracketed] {
            let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
            let san = cert
                .subject_alternative_name()
                .unwrap()
                .expect("SAN extension must exist");
            assert!(
                san.value.general_names.iter().any(|gn| matches!(
                    gn,
                    x509_parser::extensions::GeneralName::IPAddress(bytes) if bytes.len() == 16
                )),
                "expected IPv6 IPAddress SAN"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_key_does_not_collide_for_blank_specific_hostname_and_tracks_tls_protocols() {
        let mut blank_named = ProxyListener::new_with_port(8080);
        blank_named.cert = Cert::SpecificHostname;
        blank_named.cert_hostname = "   ".to_string();
        assert_ne!(
            CertificateAuthority::cache_key("a.example.com", Some(&blank_named)),
            CertificateAuthority::cache_key("b.example.com", Some(&blank_named)),
            "blank cert_hostname must fall back to per-host keying"
        );

        let mut padded_named = ProxyListener::new_with_port(8080);
        padded_named.cert = Cert::SpecificHostname;
        padded_named.cert_hostname = "  pinned.example.com  ".to_string();
        let mut exact_named = ProxyListener::new_with_port(8080);
        exact_named.cert = Cert::SpecificHostname;
        exact_named.cert_hostname = "pinned.example.com".to_string();
        assert_eq!(
            CertificateAuthority::cache_key("a.example.com", Some(&padded_named)),
            CertificateAuthority::cache_key("b.example.com", Some(&exact_named)),
        );

        let mut tls12 = ProxyListener::new_with_port(8080);
        tls12.tls_protocols = "TLSv1.2".to_string();
        let mut tls13 = ProxyListener::new_with_port(8080);
        tls13.tls_protocols = "TLSv1.3".to_string();
        let default_l = ProxyListener::new_with_port(8080);
        assert_ne!(
            CertificateAuthority::cache_key("example.com", Some(&tls12)),
            CertificateAuthority::cache_key("example.com", Some(&default_l)),
        );
        assert_ne!(
            CertificateAuthority::cache_key("example.com", Some(&tls12)),
            CertificateAuthority::cache_key("example.com", Some(&tls13)),
        );
    }

    #[test]
    fn tls_protocols_setting_restricts_server_config_negotiation() {
        let (ca, dir) = temp_ca();
        let mut only_12 = ProxyListener::new_with_port(8080);
        only_12.tls_protocols = "TLSv1.2".to_string();
        let srv_cfg = ca.context_for("localhost", Some(&only_12)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_cfg_clone = Arc::clone(&srv_cfg);
        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let _ = sock.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg_clone)).unwrap();
                    let mut handshake_ok = true;
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut sock).is_err() {
                            handshake_ok = false;
                            break;
                        }
                    }
                    if handshake_ok {
                        let mut tmp = [0u8; 4];
                        let _ = rustls::Stream::new(&mut conn, &mut sock).read(&mut tmp);
                    }
                }
            }
        });

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_certificate_der().unwrap()))
            .unwrap();

        // 1. A TLS 1.3-only client must fail against a TLSv1.2-only listener
        {
            let cfg_13 = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_no_client_auth(),
            );
            let mut c13 = TcpStream::connect(addr).unwrap();
            let _ = c13.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut conn13 = rustls::ClientConnection::new(
                cfg_13,
                rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap(),
            )
            .unwrap();
            let res13 = (|| -> io::Result<()> {
                while conn13.is_handshaking() {
                    conn13.complete_io(&mut c13)?;
                }
                Ok(())
            })();
            assert!(res13.is_err(), "TLS 1.3-only client must be rejected by TLSv1.2-only server");
        }

        // 2. A TLS 1.2 client succeeds and negotiates TLSv1.2
        {
            let cfg_12 = Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let mut c12 = TcpStream::connect(addr).unwrap();
            let _ = c12.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut conn12 = rustls::ClientConnection::new(
                cfg_12,
                rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap(),
            )
            .unwrap();
            while conn12.is_handshaking() {
                conn12.complete_io(&mut c12).unwrap();
            }
            assert_eq!(conn12.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
            let _ = rustls::Stream::new(&mut conn12, &mut c12).write_all(b"hi");
        }
        let _ = server_thread.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
