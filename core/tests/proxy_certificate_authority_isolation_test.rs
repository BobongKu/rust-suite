use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsuite_core::core::private_files::PrivateFiles;
use rustsuite_core::proxy::certificate_authority::CertificateAuthority;
use p12_keystore::{
    Certificate as P12Certificate, KeyStore as P12KeyStore, KeyStoreEntry, Pkcs12ImportPolicy,
    PrivateKey as P12PrivateKey, PrivateKeyChain,
};
use sha2::{Digest, Sha256};

/// Holds the certificate authority to being per-installation.
///
/// An intercepting proxy that shipped one authority in its build would be
/// handing every user the same private key: anyone with a copy of the product
/// could then sign a certificate any other user's browser already trusts, and
/// read their traffic. Nothing is shipped, and this is the case that says so:
/// a fresh directory must produce a fresh key, and an existing one must be
/// reused rather than silently replaced.

// Note: Java's checked Body/check wrapper and Harness suite are supplied by Rust's test
// runner; a panic from an assertion or unwrap is the test failure.
fn key_fingerprint(ca: &CertificateAuthority) -> io::Result<String> {
    let cert = ca.ca_certificate();
    let (_remainder, x509) =
        x509_parser::parse_x509_certificate(&cert).map_err(|e| io::Error::other(e.to_string()))?;
    // Note: caCertificate().getPublicKey().getEncoded() is the certificate's SPKI DER.
    let spki = x509.public_key().raw;
    let d = Sha256::digest(spki);
    let mut s = String::new();
    for b in d {
        write!(s, "{:02x}", b).unwrap();
    }
    Ok(s)
}

fn delete(dir: &Path) {
    // Note: Files.walk(dir).sorted(reverseOrder()).forEach(Files.deleteIfExists) is
    // remove_dir_all; both the walk failure and individual delete failures are swallowed.
    let _ = fs::remove_dir_all(dir);
}

// Note: this guard supplies Java's finally cleanup even when a Rust assertion panics.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for dir in &self.0 {
            delete(dir);
        }
    }
}

// Note: Files.createTempDirectory(prefix) has no std equivalent; the same prefix is used
// under the process temporary directory with a unique suffix.
fn temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("{}-{}-{}-{}", prefix, std::process::id(), nanos, n));
    fs::create_dir(&p).unwrap();
    p
}

// Note: PosixFilePermissions.toString prints the rwx bits of the mode; this builds the
// same string for Expect.equal's message.
#[cfg(unix)]
fn posix_string(mode: u32) -> String {
    let mut s = String::new();
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        s.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        s.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        s.push(if bits & 0o1 != 0 { 'x' } else { '-' });
    }
    s
}

// Note: Files.getPosixFilePermissions reads the unix mode through std metadata.
#[cfg(unix)]
fn permissions(path: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    posix_string(fs::metadata(path).unwrap().permissions().mode() & 0o777)
}

#[test]
fn two_installations_never_share_a_private_key() {
    let a = temp_dir("ca-a");
    let b = temp_dir("ca-b");
    let _cleanup = Cleanup(vec![a.clone(), b.clone()]);
    let fa = key_fingerprint(&CertificateAuthority::new(&a).unwrap()).unwrap();
    let fb = key_fingerprint(&CertificateAuthority::new(&b).unwrap()).unwrap();
    assert!(
        fa != fb,
        "expected not two fresh installations were given the same CA key"
    );
}

#[test]
fn an_existing_authority_is_reused_not_replaced() {
    let dir = temp_dir("ca-reuse");
    let _cleanup = Cleanup(vec![dir.clone()]);
    let first = key_fingerprint(&CertificateAuthority::new(&dir).unwrap()).unwrap();
    let second = key_fingerprint(&CertificateAuthority::new(&dir).unwrap()).unwrap();
    assert!(
        second == first,
        "reopening replaced the authority, breaking every client that trusted it: expected <{}> but was <{}>",
        first,
        second
    );
}

#[test]
fn the_key_is_readable_only_by_its_owner() {
    let parent = temp_dir("ca-perms");
    let dir = parent.join("ca");
    let _cleanup = Cleanup(vec![parent.clone()]);
    let ca = CertificateAuthority::new(&dir).unwrap();

    // Note: Files.getFileAttributeView(..., PosixFileAttributeView.class) != null is true on
    // unix and false elsewhere in std; the Windows AclFileAttributeView branch is cfg(not(unix)).
    #[cfg(unix)]
    {
        let actual = permissions(&dir);
        assert!(
            actual == "rwx------",
            "the CA directory is accessible only to its owner: expected <rwx------> but was <{}>",
            actual
        );
        let actual = permissions(&ca.store_path());
        assert!(
            actual == "rw-------",
            "the CA keystore is readable and writable only by its owner: expected <rw-------> but was <{}>",
            actual
        );
    }
    #[cfg(not(unix))]
    {
        // Note: Windows-only AclFileAttributeView branch (AGENTS.md review gate): reading
        // the directory and store ACLs needs the JDK ACL API, which std does not expose.
    }

    let key_export = parent.join("opensuite-ca-key.der");
    // Note: CertificateActions.writeExport(keyExport, true, data) is exactly
    // PrivateFiles.writeBytes for secret=true; CertificateActions itself is still UI-frozen.
    PrivateFiles::write_bytes(&key_export, &ca.ca_key_der()).unwrap();
    #[cfg(unix)]
    {
        let actual = permissions(&key_export);
        assert!(
            actual == "rw-------",
            "exported private key is restricted to its owner: expected <rw-------> but was <{}>",
            actual
        );
        // Reopening a permissive pre-existing store and overwriting a permissive PKCS#12 export both tighten to 0600.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ca.store_path(), fs::Permissions::from_mode(0o644)).unwrap();
        let _ = CertificateAuthority::new(&dir).unwrap();
        let actual = permissions(&ca.store_path());
        assert!(
            actual == "rw-------",
            "pre-existing permissive CA store is tightened on load: expected <rw-------> but was <{}>",
            actual
        );

        let p12_export = parent.join("opensuite-ca.p12");
        fs::write(&p12_export, "stale").unwrap();
        fs::set_permissions(&p12_export, fs::Permissions::from_mode(0o644)).unwrap();
        // Note: as above, writeExport(..., true, data) delegates directly to writeBytes.
        PrivateFiles::write_bytes(&p12_export, &ca.store_bytes("secret").unwrap()).unwrap();
        let actual = permissions(&p12_export);
        assert!(
            actual == "rw-------",
            "overwritten PKCS#12 export is restricted to its owner: expected <rw-------> but was <{}>",
            actual
        );
    }
    #[cfg(not(unix))]
    {
        // Note: Windows-only AclFileAttributeView branch (AGENTS.md review gate): reading
        // the exported key ACL needs the JDK ACL API, which std does not expose.
    }
}

#[test]
fn a_store_made_before_the_product_was_renamed_still_opens_and_keeps_its_authority() {
    let dir = temp_dir("ca-renamed");
    let _cleanup = Cleanup(vec![dir.clone()]);
    let made = CertificateAuthority::new(&dir).unwrap();
    let before = key_fingerprint(&made).unwrap();
    // Lock the same key and certificate the way the old name did.
    let now = "opensuite";
    let old = "opentrap";
    let data = fs::read(made.store_path()).unwrap();
    let ks = P12KeyStore::from_pkcs12(&data, now, Pkcs12ImportPolicy::Strict).unwrap();
    let (cert, key) = match ks.entry("ca") {
        Some(KeyStoreEntry::PrivateKeyChain(chain)) => (
            chain.certs().first().unwrap().as_der().to_vec(),
            chain.key().as_der().to_vec(),
        ),
        _ => panic!("expected the CA private key entry"),
    };
    let mut relocked = P12KeyStore::new();
    relocked.add_entry(
        "ca",
        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
            "ca",
            P12PrivateKey::from_der(&key).unwrap(),
            vec![P12Certificate::from_der(&cert).unwrap()],
        )),
    );
    fs::write(made.store_path(), relocked.writer(old).write().unwrap()).unwrap();

    let actual = key_fingerprint(&CertificateAuthority::new(&dir).unwrap()).unwrap();
    assert!(
        actual == before,
        "the old store opens with the same authority: expected <{}> but was <{}>",
        before,
        actual
    );
    let data = fs::read(made.store_path()).unwrap();
    let after = P12KeyStore::from_pkcs12(&data, now, Pkcs12ImportPolicy::Strict).unwrap();
    assert!(
        matches!(after.entry("ca"), Some(KeyStoreEntry::PrivateKeyChain(_))),
        "expected and is locked the new way from then on"
    );
}

#[test]
fn a_store_that_cannot_be_read_is_set_aside_and_the_proxy_still_gets_an_authority() {
    let dir = temp_dir("ca-broken");
    let _cleanup = Cleanup(vec![dir.clone()]);
    let first = CertificateAuthority::new(&dir).unwrap();
    // What the old import did: a plain certificate copied over the store.
    fs::write(dir.join("ca.p12"), first.ca_certificate_der().unwrap()).unwrap();
    let second = CertificateAuthority::new(&dir).unwrap();
    let set_aside = second.set_aside();
    assert!(
        set_aside.as_ref().is_some_and(|path| path.exists()),
        "expected the unreadable file is kept under another name"
    );
    assert!(
        key_fingerprint(&first).unwrap() != key_fingerprint(&second).unwrap(),
        "expected not a new authority was made"
    );
    let third = CertificateAuthority::new(&dir).unwrap();
    assert!(
        third.set_aside().is_none(),
        "expected the next start reads the new store"
    );
    let actual = key_fingerprint(&third).unwrap();
    let expected = key_fingerprint(&second).unwrap();
    assert!(
        actual == expected,
        "and keeps that authority: expected <{}> but was <{}>",
        expected,
        actual
    );
}

#[test]
fn a_certificate_and_key_exported_from_one_installation_are_imported_into_another() {
    let a = temp_dir("ca-from");
    let b = temp_dir("ca-to");
    let _cleanup = Cleanup(vec![a.clone(), b.clone()]);
    let from = CertificateAuthority::new(&a).unwrap();
    let to = CertificateAuthority::new(&b).unwrap();
    let cert = a.join("c.der");
    let key = a.join("k.der");
    let store = a.join("s.p12");
    fs::write(&cert, from.ca_certificate_der().unwrap()).unwrap();
    fs::write(&key, from.ca_key_der()).unwrap();
    to.adopt(CertificateAuthority::read_files(&cert, &key).unwrap())
        .unwrap();
    let actual = key_fingerprint(&to).unwrap();
    let expected = key_fingerprint(&from).unwrap();
    assert!(
        actual == expected,
        "DER certificate and key: expected <{}> but was <{}>",
        expected,
        actual
    );
    let actual = key_fingerprint(&CertificateAuthority::new(&b).unwrap()).unwrap();
    let expected = key_fingerprint(&from).unwrap();
    assert!(
        actual == expected,
        "kept at the next start: expected <{}> but was <{}>",
        expected,
        actual
    );

    fs::write(&store, from.store_bytes("secret").unwrap()).unwrap();
    let c = temp_dir("ca-to2");
    let _cleanup_c = Cleanup(vec![c.clone()]);
    let other = CertificateAuthority::new(&c).unwrap();
    other
        .adopt(CertificateAuthority::read_store(&store, "secret").unwrap())
        .unwrap();
    let actual = key_fingerprint(&other).unwrap();
    let expected = key_fingerprint(&from).unwrap();
    assert!(
        actual == expected,
        "PKCS#12 keystore: expected <{}> but was <{}>",
        expected,
        actual
    );
    assert!(
        other.context_for_host("example.com").is_ok(),
        "expected and it signs for a host"
    );
}

#[test]
fn a_wrong_file_is_refused_and_the_authority_in_use_stays() {
    let a = temp_dir("ca-x");
    let b = temp_dir("ca-y");
    let _cleanup = Cleanup(vec![a.clone(), b.clone()]);
    let mine = CertificateAuthority::new(&a).unwrap();
    let theirs = CertificateAuthority::new(&b).unwrap();
    let before = key_fingerprint(&mine).unwrap();
    let cert = a.join("c.der");
    let key = a.join("k.der");
    let store = a.join("s.p12");
    fs::write(&cert, theirs.ca_certificate_der().unwrap()).unwrap();
    fs::write(&key, mine.ca_key_der()).unwrap();
    fs::write(&store, theirs.store_bytes("secret").unwrap()).unwrap();
    let mut said: [Option<String>; 4] = [None, None, None, None];
    if let Err(e) = CertificateAuthority::read_store(&cert, "x") {
        said[0] = Some(e.to_string());
    }
    if let Err(e) = CertificateAuthority::read_files(&cert, &key) {
        said[1] = Some(e.to_string());
    }
    if let Err(e) = CertificateAuthority::read_store(&store, "wrong") {
        said[2] = Some(e.to_string());
    }
    if let Err(e) = CertificateAuthority::read_files(&key, &cert) {
        said[3] = Some(e.to_string());
    }
    assert!(
        said[0].as_deref() == Some("The file is not a PKCS#12 keystore."),
        "a certificate given as a keystore: expected <The file is not a PKCS#12 keystore.> but was <{}>",
        said[0].as_deref().unwrap_or("null")
    );
    assert!(
        said[1].as_deref() == Some("The private key does not belong to the certificate."),
        "a key of another certificate: expected <The private key does not belong to the certificate.> but was <{}>",
        said[1].as_deref().unwrap_or("null")
    );
    assert!(
        said[2].as_deref() == Some("The password is wrong."),
        "a wrong password: expected <The password is wrong.> but was <{}>",
        said[2].as_deref().unwrap_or("null")
    );
    assert!(
        said[3].as_deref() == Some("The certificate file is not an X.509 certificate."),
        "the two files the wrong way round: expected <The certificate file is not an X.509 certificate.> but was <{}>",
        said[3].as_deref().unwrap_or("null")
    );
    let actual = key_fingerprint(&CertificateAuthority::new(&a).unwrap()).unwrap();
    assert!(
        actual == before,
        "the store on disk is untouched: expected <{}> but was <{}>",
        before,
        actual
    );
}
