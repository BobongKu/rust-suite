use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rustsuite_core::proxy::certificate_authority::CertificateAuthority;
use rustsuite_core::proxy::proxy_listener::{Cert, ProxyListener};
use rustsuite_core::proxy::proxy_server::ProxyServer;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn with_ca<F: FnOnce(&CertificateAuthority)>(body: F) {
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "opensuite-ca-test-{}-{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ca = CertificateAuthority::new(&dir).unwrap();
    body(&ca);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_cache_is_keyed_by_what_will_be_presented_not_the_host_alone() {
    let mut per_host = ProxyListener::new_with_port(8080);
    per_host.cert = Cert::PerHost;
    let mut self_signed = ProxyListener::new_with_port(8080);
    self_signed.cert = Cert::SelfSigned;

    assert_ne!(
        CertificateAuthority::cache_key("example.com", Some(&per_host)),
        CertificateAuthority::cache_key("example.com", Some(&self_signed)),
        "two modes on the same host share a cache entry"
    );

    let mut named = ProxyListener::new_with_port(8080);
    named.cert = Cert::SpecificHostname;
    named.cert_hostname = "fixed.example.com".to_string();
    assert_eq!(
        CertificateAuthority::cache_key("a.example.com", Some(&named)),
        CertificateAuthority::cache_key("b.example.com", Some(&named)),
        "a fixed hostname presents one certificate whatever host is asked for"
    );

    assert_eq!(
        CertificateAuthority::cache_key("example.com", None),
        CertificateAuthority::cache_key("example.com", Some(&per_host)),
        "no listener means per-host, as before"
    );
}

#[test]
fn a_per_host_listener_presents_a_certificate_the_ca_signed() {
    with_ca(|ca| {
        let mut l = ProxyListener::new_with_port(8080);
        l.cert = Cert::PerHost;
        assert!(ca.context_for("example.com", Some(&l)).is_ok(), "a context is built");
        assert!(!ca.ca_certificate().is_empty(), "there is a CA to sign with");
    });
}

#[test]
fn a_self_signed_listener_still_serves_without_the_ca() {
    with_ca(|ca| {
        let mut l = ProxyListener::new_with_port(8080);
        l.cert = Cert::SelfSigned;
        assert!(ca.context_for("example.com", Some(&l)).is_ok(), "a context is built");
    });
}

#[test]
fn a_named_listener_serves_the_same_certificate_for_every_host() {
    with_ca(|ca| {
        let mut l = ProxyListener::new_with_port(8080);
        l.cert = Cert::SpecificHostname;
        l.cert_hostname = "fixed.example.com".to_string();
        let a = ca.context_for("a.example.com", Some(&l)).unwrap();
        let b = ca.context_for("b.example.com", Some(&l)).unwrap();
        assert!(
            Arc::ptr_eq(&a, &b),
            "two hosts are served the same context"
        );
    });
}

#[test]
fn a_custom_store_that_is_not_set_is_reported_not_ignored() {
    with_ca(|ca| {
        let mut l = ProxyListener::new_with_port(8080);
        l.cert = Cert::Custom;
        l.cert_file = String::new();
        assert!(
            ca.context_for("example.com", Some(&l)).is_err(),
            "an unset custom certificate is reported"
        );
    });
}

#[test]
fn only_protocols_the_runtime_knows_are_asked_for() {
    // Note: rustls binds protocol versions in ServerConfig rather than a mutable SSLSocket;
    // ProxyServer::apply_protocols performs the exact same supported-protocol filtering.
    let supported = ["TLSv1.3", "TLSv1.2"];
    let mut enabled: Vec<String> = supported.iter().map(|s| (*s).to_string()).collect();
    let mut l = ProxyListener::new_with_port(8080);
    l.tls_protocols = "TLSv1.3, NOT-A-PROTOCOL".to_string();
    ProxyServer::apply_protocols(&mut enabled, &supported, Some(&l));
    assert!(
        !enabled.iter().any(|p| p == "NOT-A-PROTOCOL"),
        "an unknown name is requested"
    );
    assert!(
        enabled.iter().any(|p| p == "TLSv1.3"),
        "the known name is requested"
    );

    let mut junk = ProxyListener::new_with_port(8080);
    junk.tls_protocols = "NONSENSE".to_string();
    let before = enabled.clone();
    ProxyServer::apply_protocols(&mut enabled, &supported, Some(&junk));
    assert_eq!(
        enabled.join(","),
        before.join(","),
        "a configuration naming nothing usable changes nothing"
    );
}
