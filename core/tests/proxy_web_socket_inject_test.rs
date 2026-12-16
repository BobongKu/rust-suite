use std::io::{self, Cursor, Write};
use std::sync::{Arc, Mutex, RwLock};

use rustsuite_core::core::http_service::HttpService;
use rustsuite_core::core::suite_context::SuiteContext;
use rustsuite_core::core::web_socket_message::WebSocketMessage;
use rustsuite_core::proxy::web_socket_connection::WebSocketConnection;
use rustsuite_core::proxy::web_socket_frame::WebSocketFrame;

// Note: ByteArrayOutputStream is a shared Vec<u8>; the Write implementation lets the test
// retain a handle and inspect the bytes after the connection writes them.
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_relay_can_be_injected_towards_server_and_client_masked_correctly() {
    std::env::set_var("OPENSUITE_TEST_IN_MEMORY_SETTINGS", "1");
    let ctx = SuiteContext::new();
    let to_server = Arc::new(Mutex::new(Vec::new()));
    let to_client = Arc::new(Mutex::new(Vec::new()));
    let c = WebSocketConnection::new(
        ctx.clone(),
        Some(HttpService::new("h".to_string(), 80, false)),
        Some(Box::new(SharedBuffer(Arc::clone(&to_client)))),
        Some(Box::new(SharedBuffer(Arc::clone(&to_server)))),
        Some(Arc::new(RwLock::new(Vec::new()))),
    );

    c.send_to_server(1, Some("hi".as_bytes())).unwrap();
    let raw_server = to_server.lock().unwrap().clone();
    assert!(
        (raw_server[1] & 0x80) != 0,
        "expected client-to-server frames are masked"
    );
    let sf = WebSocketFrame::read(&mut Cursor::new(raw_server))
        .unwrap()
        .unwrap();
    assert!(
        sf.opcode == 1,
        "opcode towards server: expected <1> but was <{}>",
        sf.opcode
    );
    let server_text = String::from_utf8_lossy(&sf.payload);
    assert!(
        server_text == "hi",
        "payload towards server: expected <hi> but was <{}>",
        server_text
    );

    c.send_to_client(1, Some("back".as_bytes())).unwrap();
    let raw_client = to_client.lock().unwrap().clone();
    assert!(
        (raw_client[1] & 0x80) == 0,
        "expected server-to-client frames are not masked"
    );
    let cf = WebSocketFrame::read(&mut Cursor::new(raw_client))
        .unwrap()
        .unwrap();
    assert!(
        cf.opcode == 1,
        "opcode towards client: expected <1> but was <{}>",
        cf.opcode
    );
    let client_text = String::from_utf8_lossy(&cf.payload);
    assert!(
        client_text == "back",
        "payload towards client: expected <back> but was <{}>",
        client_text
    );

    // Binary too.
    let end_of_first = to_server.lock().unwrap().len();
    c.send_to_server(2, Some(&[0, 1, 2, 255])).unwrap();
    let raw_all = to_server.lock().unwrap().clone();
    let bf = WebSocketFrame::read(&mut Cursor::new(raw_all[end_of_first..].to_vec()))
        .unwrap()
        .unwrap();
    assert!(
        bf.opcode == 2,
        "binary opcode: expected <2> but was <{}>",
        bf.opcode
    );
    assert!(
        bf.payload.len() == 4,
        "binary payload: expected <4> but was <{}>",
        bf.payload.len()
    );

    let mut recorded = 0;
    let all: Vec<WebSocketMessage> = ctx.ws_store().all();
    for _m in all {
        recorded += 1;
    }
    assert!(
        recorded == 3,
        "injected data frames are recorded in the WebSocket store: expected <3> but was <{}>",
        recorded
    );
}
