use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::core::bytes::{slice, to_hex};
use crate::core::project_store::{self, ProjectStore};

/// Pluggable on-demand loader for offloaded WebSocket frame payloads (e.g. `redb` + LZ4).
pub trait ExternalWsPayloadLoader: Send + Sync {
    fn load_ws_payload(&self, frame_id: u64) -> Option<Vec<u8>>;
}

/// One WebSocket frame observed by the proxy, in either direction.
pub struct WebSocketMessage {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    pub connection_id: i32,
    pub host: String,
    pub direction: Direction,
    pub op: Op,
    pub time: i64,
    pub edited: bool,
    // Note: Java's volatile payload/offloaded/notes/highlight and its offload fields
    // (payloadStore, off, len) are one Arc<Mutex<State>>: std has no volatile fields, taking
    // the lock for every write keeps the Java publication order (snapshot first, then the
    // payload nulled), and sharing the Arc keeps reference semantics across the store,
    // offloader, listeners and callers.
    state: Arc<Mutex<State>>,
    // Where the message travelled and what the user has marked on it, for the
    // WebSockets history columns. Older project records lack them and read as empty.
    url: String,
    tls: bool,
    listener_port: i32,
}

// Note: Java keeps these as fields of the message; Rust's interior mutability puts the
// volatile ones in one struct behind the message's mutex.
struct State {
    // payload is volatile because the offload writer thread nulls it once the
    // bytes are on disk while the event thread reads them to paint the table.
    // The volatile write on nulling publishes the snapshot taken just before
    // it, so a reader that sees a null field is guaranteed to see the offset
    // and preview that replace it, never a half-offloaded frame (the same
    // contract as LogEntry's request and response).
    payload: Option<Vec<u8>>,
    // Set when the payload lives in a disk ProjectStore rather than the heap;
    // transient, with the offset persisted by the project format phase.
    // Note: Java holds a ProjectStore reference; the store the session shares is an
    // Arc<ProjectStore> here, and the reference assignment becomes Arc::clone.
    payload_store: Option<Arc<ProjectStore>>,
    external_loader: Option<Arc<dyn ExternalWsPayloadLoader>>,
    external_id: u64,
    off: i64,
    len: i32,
    offloaded: bool,
    // Preview snapshot, taken from the payload the moment it is offloaded, so
    // the history table never loads a payload back from disk to paint a row.
    m_preview: String,
    notes: String,
    highlight: String,
}

// Note: Rust has no nested enum declarations; WebSocketMessage.Direction is the
// module-level Direction.
// Note: Java enum values are immutable singletons; Copy/PartialEq/Eq give the same value use.
// Note: Serialize/Deserialize cover the index-record boundary at the end of this file.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    C2s,
    S2c,
}

// Note: Rust has no nested enum declarations; WebSocketMessage.Op is the module-level Op.
// Note: Java enum values are immutable singletons; Copy/PartialEq/Eq give the same value use.
// Note: Serialize/Deserialize cover the index-record boundary at the end of this file.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Other,
}

// Note: Java's index record is ObjectOutputStream bytes; serde_json stands in for that
// byte boundary only. The record carries every non-transient field Java writes (payload is
// null once the frame is offloaded; payloadStore is transient, so fromIndex reattaches it).
#[derive(Serialize, Deserialize)]
struct Index {
    connection_id: i32,
    host: String,
    direction: Direction,
    op: Op,
    time: i64,
    edited: bool,
    #[serde(default, with = "crate::core::log_entry::opt_bytes_b64")]
    payload: Option<Vec<u8>>,
    off: i64,
    len: i32,
    offloaded: bool,
    m_preview: String,
    url: String,
    tls: bool,
    listener_port: i32,
    notes: String,
    highlight: String,
}

// Note: Java shares WebSocketMessage references so offloading, notes and highlight
// mutations are visible through every handle; cloning shares the Arc<Mutex<State>>.
impl Clone for WebSocketMessage {
    fn clone(&self) -> Self {
        Self {
            connection_id: self.connection_id,
            host: self.host.clone(),
            direction: self.direction,
            op: self.op,
            time: self.time,
            edited: self.edited,
            state: Arc::clone(&self.state),
            url: self.url.clone(),
            tls: self.tls,
            listener_port: self.listener_port,
        }
    }
}

// Note: Java does not override Object.equals on WebSocketMessage, so ==, List.contains and
// List.remove compare by object identity; Arc::ptr_eq preserves that identity.
impl PartialEq for WebSocketMessage {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
}

impl Eq for WebSocketMessage {}

impl WebSocketMessage {
    /// How much of a frame's payload the one-line preview shows.
    // Note: Java declares PREVIEW_CHARS between mPreview and url; a Rust const cannot sit
    // among struct fields, so it opens the impl instead.
    const PREVIEW_CHARS: i32 = 120;

    pub fn new(
        connection_id: i32,
        host: Option<String>,
        direction: Direction,
        op: Op,
        payload: Option<Vec<u8>>,
        edited: bool,
    ) -> WebSocketMessage {
        WebSocketMessage {
            connection_id,
            host: host.unwrap_or_default(),
            direction,
            op,
            state: Arc::new(Mutex::new(State {
                payload: Some(payload.unwrap_or_default()),
                payload_store: None,
                external_loader: None,
                external_id: 0,
                off: -1,
                len: 0,
                offloaded: false,
                m_preview: String::new(),
                notes: String::new(),
                highlight: String::new(),
            })),
            edited,
            // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
            url: String::new(),
            tls: false,
            listener_port: 0,
        }
    }

    /// A copy of `src` that keeps its identity but carries a different payload.
    // Note: Java overloads the constructor; Rust has no overloading, so the copy form has
    // its own name.
    fn new_copy(src: &WebSocketMessage, payload: Vec<u8>) -> WebSocketMessage {
        let (notes, highlight) = {
            let st = src.state.lock().unwrap_or_else(|e| e.into_inner());
            (st.notes.clone(), st.highlight.clone())
        };
        WebSocketMessage {
            connection_id: src.connection_id,
            host: src.host.clone(),
            direction: src.direction,
            op: src.op,
            time: src.time,
            edited: src.edited,
            state: Arc::new(Mutex::new(State {
                payload: Some(payload),
                payload_store: None,
                external_loader: None,
                external_id: 0,
                off: -1,
                len: 0,
                offloaded: false,
                m_preview: String::new(),
                notes,
                highlight,
            })),
            url: src.url.clone(),
            tls: src.tls,
            listener_port: src.listener_port,
        }
    }

    /// Record the connection the message travelled on: its address, whether it was over TLS, and the proxy listener's port.
    // Note: Java's fluent method mutates `this` and returns it; Rust returns self by value,
    // which the one call site that chains on a fresh frame reads the same.
    pub fn from(mut self, url: Option<String>, tls: bool, listener_port: i32) -> WebSocketMessage {
        self.url = url.unwrap_or_default();
        self.tls = tls;
        self.listener_port = listener_port;
        self
    }

    // Note: Java's `url == null ? "" : url` is unrepresentable for a String field; it is
    // initialised to "" and from() stores "" for null.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    pub fn tls(&self) -> bool {
        self.tls
    }

    pub fn listener_port(&self) -> i32 {
        self.listener_port
    }

    // Note: Java's `notes == null ? "" : notes` is unrepresentable for a String field; the
    // setter stores "" for null.
    pub fn notes(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.notes.clone()
    }

    pub fn set_notes(&self, n: Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.notes = n.unwrap_or_default();
    }

    // Note: Java's `highlight == null ? "" : highlight` is unrepresentable for a String
    // field; the setter stores "" for null.
    pub fn highlight(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.highlight.clone()
    }

    pub fn set_highlight(&self, h: Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.highlight = h.unwrap_or_default();
    }

    /// The frame's payload, reloading it from the disk store if it was offloaded.
    // Note: Java returns the live byte[] reference; Rust returns a copy of the resident
    // bytes, and an offloaded frame loads them from the store just the same.
    pub fn payload(&self) -> Vec<u8> {
        let (p, store, off, len, ext) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.payload.clone(),
                st.payload_store.clone(),
                st.off,
                st.len,
                st.external_loader
                    .as_ref()
                    .map(|l| (Arc::clone(l), st.external_id)),
            )
        };
        if let Some(p) = p {
            return p;
        }
        if let Some((loader, ext_id)) = ext {
            if off >= 0 {
                return loader.load_ws_payload(ext_id).unwrap_or_default();
            }
            return Vec::new();
        }
        let store = match store {
            Some(store) => store,
            None => return Vec::new(),
        };
        if off < 0 {
            return Vec::new();
        }
        match store.read_body(off, len) {
            Ok(b) => b,
            Err(_) => Vec::new(),
        }
    }

    /// Payload length, from the live bytes or the offload snapshot.
    pub fn length(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.payload {
            Some(p) => p.len() as i32,
            None => st.len,
        }
    }

    /// Text frames decode as UTF-8; anything else is shown as hex.
    pub fn text(&self) -> String {
        if self.op == Op::Text {
            // Note: Java's new String(b, UTF_8) replaces malformed input with U+FFFD;
            // from_utf8_lossy does the same.
            return String::from_utf8_lossy(&self.payload()).into_owned();
        }
        to_hex(&self.payload())
    }

    /// The one-line preview the history table shows, from the live payload
    /// while it is resident and from the snapshot once it is on disk, so
    /// painting a row never touches the disk.
    pub fn preview(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.payload {
            None => st.m_preview.clone(),
            Some(p) => self.preview_of(p),
        }
    }

    /// The first [`PREVIEW_CHARS`] characters of a payload, as the history
    /// shows them. Only the bytes that can reach the preview are turned into
    /// text: hexing a whole multi-megabyte binary frame to keep 120 characters
    /// allocates hundreds of times the frame's size, on the one offload thread
    /// every other frame waits behind.
    fn preview_of(&self, p: &[u8]) -> String {
        let t = if self.op == Op::Text {
            let s = String::from_utf8_lossy(p);
            // Note: Java's replaceAll("\\s+", " ") with default flags matches only
            // [ \t\n\x0B\f\r]; Rust regex \s is Unicode-wide, so the Java class is spelled out.
            static WS: OnceLock<Regex> = OnceLock::new();
            let re = WS.get_or_init(|| Regex::new(r"[ \t\n\x0B\x0C\r]+").unwrap());
            re.replace_all(&s, " ").into_owned()
        } else {
            to_hex(&slice(Some(p), 0, Self::PREVIEW_CHARS / 2 + 1))
        };
        // Note: Java's String.length()/substring() count UTF-16 code units; the preview is
        // counted and cut in the same units so the boundary matches.
        let units: Vec<u16> = t.encode_utf16().collect();
        if units.len() > Self::PREVIEW_CHARS as usize {
            let mut cut = String::from_utf16_lossy(&units[..Self::PREVIEW_CHARS as usize]);
            cut.push_str("...");
            return cut;
        }
        t
    }

    /// Snapshot preview/length and release the in-heap payload once persisted in an external store.
    pub fn detach_payload_for_external(
        &self,
        external_id: u64,
        loader: Arc<dyn ExternalWsPayloadLoader>,
    ) {
        let maybe_payload = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.payload.clone()
        };
        let preview = maybe_payload.as_ref().map(|p| self.preview_of(p));
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = maybe_payload {
            if let Some(pv) = preview {
                st.m_preview = pv;
            }
            st.len = p.len() as i32;
            st.off = 0;
        }
        st.external_loader = Some(loader);
        st.external_id = external_id;
        st.offloaded = true;
        st.payload = None;
    }

    pub fn rebind_external_loader(
        &self,
        external_id: u64,
        loader: Arc<dyn ExternalWsPayloadLoader>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.external_id = external_id;
        st.external_loader = Some(loader);
    }

    pub fn resident_bytes(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.payload.as_ref().map(|p| p.len()).unwrap_or(0)
    }

    pub fn index_bytes_metadata_only(&self) -> io::Result<Vec<u8>> {
        let (preview_computed, resident_len) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match &st.payload {
                Some(p) => (Some(self.preview_of(p)), Some(p.len() as i32)),
                None => (None, None),
            }
        };
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rec = Index {
            connection_id: self.connection_id,
            host: self.host.clone(),
            direction: self.direction,
            op: self.op,
            time: self.time,
            edited: self.edited,
            payload: None,
            off: if resident_len.is_some() { 0 } else { st.off },
            len: resident_len.unwrap_or(st.len),
            offloaded: true,
            m_preview: preview_computed.unwrap_or_else(|| st.m_preview.clone()),
            url: self.url.clone(),
            tls: self.tls,
            listener_port: self.listener_port,
            notes: st.notes.clone(),
            highlight: st.highlight.clone(),
        };
        serde_json::to_vec(&rec).map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    pub fn from_index_with_external_loader(
        b: &[u8],
        external_id: u64,
        loader: Arc<dyn ExternalWsPayloadLoader>,
    ) -> io::Result<WebSocketMessage> {
        let m = Self::from_index(b, None)?;
        m.rebind_external_loader(external_id, loader);
        Ok(m)
    }

    /// Whether this frame's payload lives on disk rather than in the heap.
    pub fn offloaded(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.offloaded
    }

    /// Snapshot the preview the table needs, then write the payload bytes to
    /// `store` and drop the in-heap copy, so the frame no longer retains
    /// its data. [`payload`] reloads it on demand; [`preview`]
    /// and [`length`] read the snapshot. The store reference, offset
    /// and offloaded flag are set before the payload is nulled, so the volatile
    /// null publishes everything a reader needs to reload it.
    // Note: Java package-private; pub so integration tests outside the crate can drive it.
    pub fn offload(&self, store: &Arc<ProjectStore>) -> io::Result<()> {
        // Note: Java reads the live array by reference while the append runs; the bytes
        // are copied so the append stays outside the lock and the frame still reads as
        // resident until the swap below.
        let p = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match &st.payload {
                None => return Ok(()),
                Some(p) => p.clone(),
            }
        };
        let preview = self.preview_of(&p);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.m_preview = preview;
        }
        let off = store.append(project_store::BODY, &p)?;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.payload_store = Some(Arc::clone(store));
            st.off = off;
            st.len = p.len() as i32;
            st.offloaded = true;
            st.payload = None;
        }
        Ok(())
    }

    /// This frame's index record: the frame serialised with its payload left
    /// on disk, so only the metadata and the payload offset are written. The
    /// caller offloads first, so the payload is null and nothing heavy is
    /// inlined.
    pub fn index_bytes(&self) -> io::Result<Vec<u8>> {
        // Note: ObjectOutputStream → serde_json bytes; see the Index record above.
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rec = Index {
            connection_id: self.connection_id,
            host: self.host.clone(),
            direction: self.direction,
            op: self.op,
            time: self.time,
            edited: self.edited,
            payload: st.payload.clone(),
            off: st.off,
            len: st.len,
            offloaded: st.offloaded,
            m_preview: st.m_preview.clone(),
            url: self.url.clone(),
            tls: self.tls,
            listener_port: self.listener_port,
            notes: st.notes.clone(),
            highlight: st.highlight.clone(),
        };
        serde_json::to_vec(&rec).map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    /// Rebuild a frame from an index record and reconnect it to `store`.
    pub fn from_index(b: &[u8], store: Option<Arc<ProjectStore>>) -> io::Result<WebSocketMessage> {
        // Note: ObjectInputStream under ProjectObjectFilter → serde_json; the filter is
        // PLATFORM (allow-listed classes) and is not ported, and payloadStore is reattached here.
        let rec: Index =
            serde_json::from_slice(b).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(WebSocketMessage {
            connection_id: rec.connection_id,
            host: rec.host,
            direction: rec.direction,
            op: rec.op,
            time: rec.time,
            edited: rec.edited,
            state: Arc::new(Mutex::new(State {
                payload: rec.payload,
                payload_store: store,
                external_loader: None,
                external_id: 0,
                off: rec.off,
                len: rec.len,
                offloaded: rec.offloaded,
                m_preview: rec.m_preview,
                notes: rec.notes,
                highlight: rec.highlight,
            })),
            url: rec.url,
            tls: rec.tls,
            listener_port: rec.listener_port,
        })
    }

    /// An independent copy of this frame with its payload resident (loaded
    /// back from the disk store if it was offloaded) and written into
    /// `target`, so a project copy carries the payload without the live
    /// frame changing. Returns the copy, ready for [`index_bytes`].
    pub fn written_to(&self, target: &Arc<ProjectStore>) -> io::Result<WebSocketMessage> {
        let c = WebSocketMessage::new_copy(self, self.payload());
        c.offload(target)?;
        Ok(c)
    }

    pub fn op_from(opcode: i32) -> Op {
        match opcode {
            0 => Op::Continuation,
            1 => Op::Text,
            2 => Op::Binary,
            8 => Op::Close,
            9 => Op::Ping,
            10 => Op::Pong,
            _ => Op::Other,
        }
    }
}
