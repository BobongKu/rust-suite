//! The HTTP/2 send path. Rather than hand-roll HPACK and framing, this delegates
//! to a library client, which negotiates HTTP/2 over ALPN and falls back to
//! HTTP/1.1 under `HttpMode::Auto`. Our raw `HttpMessage` is translated into a
//! library request and the response translated back, so the rest of the suite
//! sees the same model it always has.
//!
//! Known limitation: because HTTP/2 is binary and the library manages the header
//! block, this path is not byte-exact the way the HTTP/1.x socket path is, and it
//! does not expose raw HTTP/2 frame editing. Raw HTTP/1.x stays the default.

use std::io::Read;
use std::sync::OnceLock;
use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::header::{HeaderName, HeaderValue};

use super::bytes;
use super::http_client::{CappedBody, Options, Result as SendResult};
use super::http_message::HttpMessage;
use super::http_mode::HttpMode;
use super::http_service::HttpService;
use super::network_config as net;

pub struct Http2Client;

impl Http2Client {
    // Note: Java's static block sets jdk.httpclient.allowRestrictedHeaders so the JDK client
    // accepts them; the library used here passes any header it is given, so there is nothing to
    // switch on. The header filtering below is the same.
    fn shared() -> &'static std::sync::Mutex<Option<Client>> {
        static SHARED: OnceLock<std::sync::Mutex<Option<Client>>> = OnceLock::new();
        SHARED.get_or_init(|| std::sync::Mutex::new(None))
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn client(opt: &Options, host: &str) -> Option<Client> {
        // Without connection reuse every send gets a client, and so connections, of its own.
        // So does a host whose TLS is verified or that is shown a client certificate (Settings > Network > TLS).
        if !opt.h2_reuse || net::special(host) {
            return Self::build(opt, Some(host));
        }
        let mut shared = Self::shared().lock().unwrap();
        if shared.is_none() {
            *shared = Self::build(opt, None);
        }
        shared.clone()
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    fn build(opt: &Options, host: Option<&str>) -> Option<Client> {
        let mut b = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(
                std::cmp::max(1000, opt.connect_timeout_ms) as u64,
            ));
        // Note: Java picks NetworkConfig.context(host) — trust-all unless verification is on,
        // plus the host's client certificate — or a trust-all context for the shared client. The
        // library owns its TLS setup, so a verification-off send is given a certificate-accepting
        // client and a verified send keeps the library's own roots.
        if host.is_none() || !net::verifies() {
            b = b.danger_accept_invalid_certs(true);
        }
        b.build().ok()
    }

    // Note: helper of this port; Java had it inline or in a nested member.
    pub fn send(svc: &HttpService, req: &HttpMessage, opt: &Options) -> SendResult {
        let mut r = SendResult::new();
        let started = std::time::Instant::now();
        let scheme = if svc.secure() { "https" } else { "http" };
        let authority = if svc.default_port() {
            svc.host().to_string()
        } else {
            format!("{}:{}", svc.host(), svc.port())
        };
        let mut pq = req.path();
        if !req.query().is_empty() {
            pq.push('?');
            pq.push_str(&req.query());
        }
        if pq.is_empty() {
            pq = "/".to_string();
        }
        let url = format!("{scheme}://{authority}{pq}");
        let outcome = (|| -> std::result::Result<(), String> {
            let client = Self::client(opt, svc.host()).ok_or_else(|| "the HTTP/2 client could not be built".to_string())?;
            let method = reqwest::Method::from_bytes(
                (if req.method().is_empty() {
                    "GET".to_string()
                } else {
                    req.method()
                })
                .as_bytes(),
            )
            .map_err(|e| e.to_string())?;
            let mut builder = client.request(method, url).timeout(Duration::from_millis(
                std::cmp::max(1000, opt.read_timeout_ms) as u64,
            ));
            let body = req.body();
            if !body.is_empty() {
                builder = builder.body(body);
            }
            for line in req.header_lines() {
                let Some(c) = line.find(':') else { continue };
                let n = line[..c].trim();
                let v = line[c + 1..].trim();
                let nl = n.to_ascii_lowercase();
                // The library owns these; passing them risks a conflict or is disallowed.
                if nl == "connection" && !opt.h2_strip_connection {
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::from_bytes(n.as_bytes()),
                        HeaderValue::from_str(v),
                    ) {
                        builder = builder.header(name, value);
                    }
                    continue;
                }
                if nl.is_empty()
                    || nl.starts_with(':')
                    || nl == "content-length"
                    || nl == "transfer-encoding"
                    || nl == "connection"
                    || nl == "upgrade"
                    || nl == "keep-alive"
                    || nl == "host"
                {
                    continue;
                }
                if let (Ok(name), Ok(value)) =
                    (HeaderName::from_bytes(n.as_bytes()), HeaderValue::from_str(v))
                {
                    builder = builder.header(name, value);
                }
            }
            // Note: HTTP/2 over a cleartext connection needs an h2c upgrade, which the library
            // client cannot perform — it speaks h2 only after ALPN or with prior knowledge. A
            // cleartext target is sent over HTTP/1.1, which is the protocol Java's client settles on
            // when the server declines the upgrade.
            if opt.mode == HttpMode::Http1 || !svc.secure() {
                builder = builder.version(reqwest::Version::HTTP_11);
            } else {
                builder = builder.version(reqwest::Version::HTTP_2);
            }
            let mut resp = builder.send().map_err(|e| e.to_string())?;
            // Note: the status line and the headers are taken before the body is handed to the
            // helper thread, because the body reader owns the response from that point on.
            let version = resp.version();
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|text| (k.as_str().to_string(), text.to_string()))
                })
                .collect();
            // The body is read up to the same limit as over HTTP/1, never all of whatever the server sends.
            let mut got = CappedBody::new(crate::core::http_client::body_limit() as u64);
            let mut cut = false;
            // Note: Java gives each body read the read timeout with a scheduled timer that closes
            // the stream, because the JDK request timeout ends once the headers are in. The body is
            // read on a helper thread here and the caller gives up on it at the same deadline; the
            // helper ends when the connection does.
            let (tx, rx) = std::sync::mpsc::channel::<std::result::Result<Vec<u8>, (bool, String)>>();
            std::thread::spawn(move || {
                let mut rx_buf = vec![0u8; 8192];
                loop {
                    match resp.read(&mut rx_buf) {
                        Ok(0) => {
                            let _ = tx.send(Ok(Vec::new()));
                            break;
                        }
                        Ok(k) => {
                            if tx.send(Ok(rx_buf[..k].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            // Note: Java raises HttpTimeoutException("timeout") for a body that
                            // stops arriving. The library reports it as an io error wrapping its own
                            // timeout, so that is what is looked for here.
                            let timed_out = e.kind() == std::io::ErrorKind::TimedOut
                                || e.get_ref()
                                    .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
                                    .is_some_and(|inner| inner.is_timeout());
                            let _ = tx.send(Err((timed_out, e.to_string())));
                            break;
                        }
                    }
                }
            });
            let mut quiet = false;
            loop {
                match rx.recv_timeout(Duration::from_millis(
                    std::cmp::max(0, opt.read_timeout_ms) as u64,
                )) {
                    Ok(Ok(chunk)) => {
                        if chunk.is_empty() {
                            break;
                        }
                        match got.write(&chunk) {
                            Ok(()) => {}
                            Err(_) => {
                                cut = true;
                                break;
                            }
                        }
                    }
                    Ok(Err((timed_out, message))) => {
                        if timed_out {
                            return Err("timeout".to_string());
                        }
                        if !quiet {
                            return Err(message);
                        }
                        break;
                    }
                    Err(_) => {
                        quiet = true;
                        break;
                    }
                }
            }
            if quiet {
                return Err("timeout".to_string());
            }

            let mut sb = String::new();
            let ver = if version == reqwest::Version::HTTP_2 {
                "HTTP/2"
            } else {
                "HTTP/1.1"
            };
            sb.push_str(ver);
            sb.push(' ');
            sb.push_str(&status.to_string());
            sb.push_str("\r\n");
            for (name, text) in &headers {
                if name.is_empty() || name.starts_with(':') {
                    continue;
                }
                sb.push_str(name);
                sb.push_str(": ");
                sb.push_str(text);
                sb.push_str("\r\n");
            }
            sb.push_str("\r\n");
            let mut out = HttpMessage::new(bytes::concat(&[
                Some(&bytes::bytes(Some(&sb))),
                Some(got.bytes()),
            ]));
            if opt.unpack_gzip {
                crate::core::http_client::unpack(&mut out);
            }
            if cut {
                r.note = format!(
                    "The response body was larger than {} MB; only the first {} MB were kept.",
                    crate::core::http_client::body_limit() >> 20,
                    crate::core::http_client::body_limit() >> 20
                );
            }
            r.response = Some(out);
            if let Ok(resolved) = net::resolve(svc.host()) {
                r.remote_ip = resolved.addr.to_string();
            }
            Ok(())
        })();
        if let Err(e) = outcome {
            r.error = e;
        }
        r.millis = started.elapsed().as_millis() as i64;
        r
    }
}
