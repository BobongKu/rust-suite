use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use flate2::write::GzEncoder;
use flate2::Compression;

use rustsuite_core::core::bytes;
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::proxy::proxy_server::{HeadTooLarge, ProxyServer};

fn head(size: usize) -> Vec<u8> {
    let mut sb = String::from("GET / HTTP/1.1\r\nHost: h\r\nX-Pad: ");
    while sb.len() < size - 4 {
        sb.push('a');
    }
    sb.push_str("\r\n\r\n");
    bytes::bytes(Some(&sb))
}

#[test]
fn a_head_at_the_limit_is_read_whole() {
    let h = head(ProxyServer::MAX_HEAD);
    let got = ProxyServer::read_head(&mut Cursor::new(&h)).unwrap();
    assert_eq!(got.len(), h.len(), "the whole head");
}

#[test]
fn a_head_past_the_limit_is_refused_and_not_handed_on_cut_short() {
    let h = head(ProxyServer::MAX_HEAD + 10);
    let err = ProxyServer::read_head(&mut Cursor::new(&h)).unwrap_err();
    let refused = err
        .get_ref()
        .and_then(|r| r.downcast_ref::<HeadTooLarge>())
        .is_some();
    assert!(refused, "HeadTooLarge");
}

#[test]
fn a_packed_request_body_that_unpacks_past_the_limit_is_passed_on_as_it_came() {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&vec![0u8; 1000]).unwrap();
    let packed = enc.finish().unwrap();
    let hd = bytes::bytes(Some(&format!(
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        packed.len()
    )));
    let mut raw = Vec::with_capacity(hd.len() + packed.len());
    raw.extend_from_slice(&hd);
    raw.extend_from_slice(&packed);

    let mut request = HttpMessage::new(raw.clone());
    ProxyServer::unpack_request_body_max(&mut request, 999);
    assert_eq!(
        request.raw(),
        raw.as_slice(),
        "untouched, not a cut-short body with a new length"
    );

    let mut request = HttpMessage::new(raw);
    ProxyServer::unpack_request_body_max(&mut request, 1000);
    assert_eq!(
        request.body().len(),
        1000,
        "exactly at the limit is unpacked"
    );
}

#[test]
fn the_proxy_answers_an_oversized_head_with_431_and_closes() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ca_dir =
        std::env::temp_dir().join(format!("opensuite-oversize-ca-{}", std::process::id()));
    let _ = fs::remove_dir_all(&ca_dir);
    fs::create_dir_all(&ca_dir).unwrap();

    let port = {
        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        probe.local_addr().unwrap().port() as i32
    };
    let ctx = SuiteContext::new();
    let server = ProxyServer::new(ctx, &ca_dir).unwrap();
    server.listeners().lock().unwrap()[0].lock().unwrap().port = port;
    server.start_all();

    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = c.write_all(&head(ProxyServer::MAX_HEAD + 100));
    let _ = c.flush();
    let mut sb = String::new();
    let mut one = [0u8; 1];
    while sb.len() < 400 {
        match c.read(&mut one) {
            Ok(0) | Err(_) => break,
            Ok(_) => sb.push(one[0] as char),
        }
    }
    server.stop_all();
    let _ = fs::remove_dir_all(&ca_dir);

    assert!(
        sb.starts_with("HTTP/1.1 431"),
        "431, got: {}",
        sb.lines().next().unwrap_or("(nothing)")
    );
}
