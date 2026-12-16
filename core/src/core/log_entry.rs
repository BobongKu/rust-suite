use std::io;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::bytes::slice;
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::core::project_store::{self, ProjectStore};

/// Identifies which raw HTTP message part an external store (e.g. `redb`) should load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntryBodyPart {
    Request,
    Response,
    OriginalRequest,
    OriginalResponse,
}

/// Pluggable on-demand loader for offloaded HTTP entry bodies (e.g. single-file `redb` + LZ4).
pub trait ExternalBodyLoader: Send + Sync {
    fn load_entry_body(&self, entry_id: u64, part: EntryBodyPart) -> Option<Vec<u8>>;
}

/// One request/response exchange, as recorded by any tool.
// Note: Java's nullable `tool`/`service` references are a String/HttpService here; a null
// would have failed on first use (url() dereferences service), and a Rust String cannot be null.
pub struct LogEntry {
    // serialVersionUID has no Rust counterpart: Java serialization only.
    number: i32,
    tool: String,
    service: HttpService,
    // Note: Java's volatile request/response/originalRequest/originalResponse and the
    // metadata and offload fields below are one Arc<Mutex<State>>: std has no volatile
    // fields, taking the lock for every access keeps the Java publication order (snapshot
    // first, then the store and offsets, then the bodies nulled), and Arc shares the mutable
    // state across clones the way Java shares LogEntry object references (so MessageStore's
    // background Offloader mutates the same entry held by the store and caller).
    state: Arc<Mutex<State>>,
    // Note: java.util.Date → SystemTime, as in the Alert port.
    time: SystemTime,
}

// Note: Java keeps these as fields of the entry; Rust's interior mutability puts the
// mutable ones in one struct behind the entry's mutex.
struct State {
    // request and response are volatile because the offload writer thread nulls
    // them once the bodies are on disk while the event thread reads them to paint
    // the history. The volatile write on nulling publishes the metadata snapshot
    // taken just before it, so a reader that sees a null field is guaranteed to
    // see the snapshot that replaces it, never a half-offloaded entry.
    request: Option<HttpMessage>,
    response: Option<HttpMessage>,
    // The pre-modification copies, kept when the proxy rewrote the exchange. They
    // are offloaded to disk like the request and response (volatile for the same
    // publication reason), so a heavy match-and-replace session does not re-bloat
    // the in-memory index.
    original_request: Option<HttpMessage>,
    original_response: Option<HttpMessage>,
    remote_ip: String,
    edited: bool,
    notes: String,
    // deleted from the site map by the user; saved with the entry
    off_site_map: bool,
    highlight: String,
    duration_millis: i64,
    listener_port: i32,
    client_pid: Option<u32>,
    client_process: String,
    error: String,
    // Set on an entry written to a project with its response body left out or
    // cut short: the headers are kept, the full length is remembered, and the
    // viewer says so instead of showing an empty body as if that was the reply.
    body_dropped: bool,
    body_truncated: bool,
    full_response_length: i32,
    // Issue #37: when a disk ProjectStore is attached, the heavy request and
    // response bytes are written to it and the in-heap fields are nulled, so a
    // long session holds an index of exchanges rather than every body. The
    // request()/response() getters reload the bytes on demand; the metadata
    // getters below read the snapshot fields instead, so the history table, site
    // map, counters and filters never touch the disk. The store reference is
    // transient; the project format phase persists the offsets.
    // Note: Java holds a ProjectStore reference; the store the session shares is an
    // Arc<ProjectStore> here, and the reference assignment becomes Arc::clone.
    body_store: Option<Arc<ProjectStore>>,
    external_loader: Option<Arc<dyn ExternalBodyLoader>>,
    external_id: u64,
    req_off: i64,
    req_len: i32,
    resp_off: i64,
    resp_len: i32,
    orig_req_off: i64,
    orig_req_len: i32,
    orig_resp_off: i64,
    orig_resp_len: i32,
    // Metadata snapshot, taken from the live request and response the moment
    // they are offloaded, so every column and filter the UI reads is served from
    // the heap without a disk load. Only the message detail view pulls the full
    // bytes back. These stay null/zero until an entry is offloaded.
    offloaded: bool,
    m_method: String,
    m_target: String,
    m_path: String,
    m_query: String,
    m_has_params: bool,
    m_extension: String,
    m_req_header_len: i32,
    m_status: i32,
    m_resp_len: i32,
    m_resp_header_len: i32,
    m_mime: String,
    m_title: String,
    m_cookies: String,
}

// Note: Java's index record is ObjectOutputStream bytes; serde_json stands in for that
// byte boundary only. The record carries every non-transient field Java writes: the four
// messages as their raw bytes (null once the entry is offloaded, exactly when indexBytes is
// called), the HttpService fields, and the Date as epoch millis. bodyStore is transient, so
// from_index reattaches it.
/// Compact base64 serde for `Option<Vec<u8>>` that also deserializes legacy JSON `[u8]` arrays
/// so existing `.rsuite` project files remain 100% backward compatible while cutting JSON size ~3-4x.
pub(crate) mod opt_bytes_b64 {
    use base64::Engine as _;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(val: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(bytes) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                s.serialize_some(&encoded)
            }
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptBytesVisitor;

        impl<'de> Visitor<'de> for OptBytesVisitor {
            type Value = Option<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("null, a base64 string, or a byte array")
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D2: Deserializer<'de>>(self, d2: D2) -> Result<Self::Value, D2::Error> {
                d2.deserialize_any(BytesOrB64Visitor).map(Some)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                base64::engine::general_purpose::STANDARD
                    .decode(v.as_bytes())
                    .map(Some)
                    .map_err(de::Error::custom)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                BytesOrB64Visitor.visit_seq(seq).map(Some)
            }
        }

        struct BytesOrB64Visitor;

        impl<'de> Visitor<'de> for BytesOrB64Visitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a base64 string or a byte array")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                base64::engine::general_purpose::STANDARD
                    .decode(v.as_bytes())
                    .map_err(de::Error::custom)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        d.deserialize_option(OptBytesVisitor)
    }
}

#[derive(Serialize, Deserialize)]
struct Index {
    number: i32,
    tool: String,
    service_host: String,
    service_port: i32,
    service_secure: bool,
    #[serde(default, with = "opt_bytes_b64")]
    request: Option<Vec<u8>>,
    #[serde(default, with = "opt_bytes_b64")]
    response: Option<Vec<u8>>,
    #[serde(default, with = "opt_bytes_b64")]
    original_request: Option<Vec<u8>>,
    #[serde(default, with = "opt_bytes_b64")]
    original_response: Option<Vec<u8>>,
    time: i64,
    remote_ip: String,
    edited: bool,
    notes: String,
    off_site_map: bool,
    highlight: String,
    duration_millis: i64,
    listener_port: i32,
    #[serde(default)]
    client_pid: Option<u32>,
    #[serde(default)]
    client_process: String,
    error: String,
    body_dropped: bool,
    body_truncated: bool,
    full_response_length: i32,
    req_off: i64,
    req_len: i32,
    resp_off: i64,
    resp_len: i32,
    orig_req_off: i64,
    orig_req_len: i32,
    orig_resp_off: i64,
    orig_resp_len: i32,
    offloaded: bool,
    m_method: String,
    m_target: String,
    m_path: String,
    m_query: String,
    m_has_params: bool,
    m_extension: String,
    m_req_header_len: i32,
    m_status: i32,
    m_resp_len: i32,
    m_resp_header_len: i32,
    m_mime: String,
    m_title: String,
    m_cookies: String,
}

static SEQ: AtomicI32 = AtomicI32::new(0);

impl LogEntry {
    pub fn new(tool: String, service: HttpService, request: Option<HttpMessage>) -> LogEntry {
        LogEntry {
            number: SEQ.fetch_add(1, Ordering::SeqCst) + 1,
            tool,
            service,
            state: Arc::new(Mutex::new(State {
                request,
                response: None,
                original_request: None,
                original_response: None,
                remote_ip: String::new(),
                edited: false,
                notes: String::new(),
                off_site_map: false,
                highlight: String::new(),
                duration_millis: -1,
                listener_port: 0,
                client_pid: None,
                client_process: String::new(),
                error: String::new(),
                body_dropped: false,
                body_truncated: false,
                full_response_length: 0,
                body_store: None,
                external_loader: None,
                external_id: 0,
                req_off: -1,
                req_len: 0,
                resp_off: -1,
                resp_len: 0,
                orig_req_off: -1,
                orig_req_len: 0,
                orig_resp_off: -1,
                orig_resp_len: 0,
                offloaded: false,
                m_method: String::new(),
                m_target: String::new(),
                m_path: String::new(),
                m_query: String::new(),
                m_has_params: false,
                m_extension: String::new(),
                m_req_header_len: 0,
                m_status: 0,
                m_resp_len: 0,
                m_resp_header_len: 0,
                m_mime: String::new(),
                m_title: String::new(),
                m_cookies: String::new(),
            })),
            time: SystemTime::now(),
        }
    }

    // Note: IdentityHashMap and Java's == use the shared entry allocation's identity.
    pub fn identity(&self) -> usize {
        Arc::as_ptr(&self.state) as usize
    }

    /// A copy of `src` that keeps its number and time but carries a different response.
    // Note: Java overloads the constructor; Rust has no overloading, so the copy form has
    // its own name. The message members are copied (HttpMessage::copy / HttpService::new),
    // since a Rust value cannot share the Java reference.
    fn new_copy(src: &LogEntry, response: Option<HttpMessage>) -> LogEntry {
        let st = src.state.lock().unwrap_or_else(|e| e.into_inner());
        LogEntry {
            number: src.number,
            tool: src.tool.clone(),
            service: HttpService::new(
                src.service.host().to_string(),
                src.service.port(),
                src.service.secure(),
            ),
            state: Arc::new(Mutex::new(State {
                request: st.request.as_ref().map(|m| m.copy()),
                response,
                original_request: st.original_request.as_ref().map(|m| m.copy()),
                original_response: st.original_response.as_ref().map(|m| m.copy()),
                remote_ip: st.remote_ip.clone(),
                edited: st.edited,
                notes: st.notes.clone(),
                // Java's copy constructor does not carry offSiteMap; the default stays.
                off_site_map: false,
                highlight: st.highlight.clone(),
                duration_millis: st.duration_millis,
                listener_port: st.listener_port,
                client_pid: st.client_pid,
                client_process: st.client_process.clone(),
                error: st.error.clone(),
                body_dropped: st.body_dropped,
                body_truncated: st.body_truncated,
                full_response_length: st.full_response_length,
                body_store: None,
                external_loader: None,
                external_id: 0,
                req_off: -1,
                req_len: 0,
                resp_off: -1,
                resp_len: 0,
                orig_req_off: -1,
                orig_req_len: 0,
                orig_resp_off: -1,
                orig_resp_len: 0,
                offloaded: false,
                m_method: String::new(),
                m_target: String::new(),
                m_path: String::new(),
                m_query: String::new(),
                m_has_params: false,
                m_extension: String::new(),
                m_req_header_len: 0,
                m_status: 0,
                m_resp_len: 0,
                m_resp_header_len: 0,
                m_mime: String::new(),
                m_title: String::new(),
                m_cookies: String::new(),
            })),
            time: src.time,
        }
    }

    pub fn reset_counter() {
        SEQ.store(0, Ordering::SeqCst);
    }
    pub fn peek_counter() -> i32 {
        SEQ.load(Ordering::SeqCst)
    }
    pub fn set_counter(v: i32) {
        SEQ.store(v, Ordering::SeqCst);
    }

    pub fn number(&self) -> i32 {
        self.number
    }
    pub fn tool(&self) -> &str {
        &self.tool
    }
    pub fn service(&self) -> &HttpService {
        &self.service
    }
    // Note: Java returns the live message reference (or null); Rust returns a copy of
    // the resident message, or reloads it from the store.
    pub fn request(&self) -> Option<HttpMessage> {
        let (r, off, len, ext) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.request.as_ref().map(|m| m.copy()),
                st.req_off,
                st.req_len,
                st.external_loader
                    .as_ref()
                    .map(|l| (Arc::clone(l), st.external_id)),
            )
        };
        match r {
            Some(r) => Some(r),
            None => {
                if let Some((loader, ext_id)) = ext {
                    if off >= 0 {
                        return loader
                            .load_entry_body(ext_id, EntryBodyPart::Request)
                            .map(HttpMessage::new);
                    }
                    return None;
                }
                self.load(off, len)
            }
        }
    }
    pub fn response(&self) -> Option<HttpMessage> {
        let (r, off, len, ext) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.response.as_ref().map(|m| m.copy()),
                st.resp_off,
                st.resp_len,
                st.external_loader
                    .as_ref()
                    .map(|l| (Arc::clone(l), st.external_id)),
            )
        };
        match r {
            Some(r) => Some(r),
            None => {
                if let Some((loader, ext_id)) = ext {
                    if off >= 0 {
                        return loader
                            .load_entry_body(ext_id, EntryBodyPart::Response)
                            .map(HttpMessage::new);
                    }
                    return None;
                }
                self.load(off, len)
            }
        }
    }

    /// Reload an offloaded body from the disk store, or null if not offloaded.
    fn load(&self, off: i64, len: i32) -> Option<HttpMessage> {
        let store = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.body_store.clone()
        };
        let store = store?;
        if off < 0 {
            return None;
        }
        // Note: Java catches Exception and returns null; io::Result carries the same
        // failure as None.
        match store.read_body(off, len) {
            Ok(b) => Some(HttpMessage::new(b)),
            Err(_) => None,
        }
    }

    /// Snapshot all metadata columns/lengths and drop in-heap raw bodies once persisted in an
    /// external single-file store (such as `redb`). Subsequent `request()`/`response()` calls
    /// reload the raw bytes on demand through `loader` without holding bodies in RAM.
    pub fn detach_bodies_for_external(
        &self,
        external_id: u64,
        loader: Arc<dyn ExternalBodyLoader>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = st.request.take() {
            st.m_method = r.method();
            st.m_target = r.request_target();
            st.m_path = r.path();
            st.m_query = r.query();
            st.m_has_params = r.has_parameters();
            st.m_extension = r.file_extension();
            st.m_req_header_len = r.body_offset();
            st.req_len = r.raw().len() as i32;
            st.req_off = 0;
        }
        if let Some(r) = st.response.take() {
            st.m_status = r.status_code();
            st.m_resp_len = r.length();
            st.m_resp_header_len = r.body_offset();
            st.m_mime = r.mime_type();
            st.m_title = r.html_title();
            st.m_cookies = Self::cookies_of(&r);
            st.resp_len = r.raw().len() as i32;
            st.resp_off = 0;
        }
        if let Some(r) = st.original_request.take() {
            st.orig_req_len = r.raw().len() as i32;
            st.orig_req_off = 0;
        }
        if let Some(r) = st.original_response.take() {
            st.orig_resp_len = r.raw().len() as i32;
            st.orig_resp_off = 0;
        }
        st.external_loader = Some(loader);
        st.external_id = external_id;
        st.offloaded = true;
    }

    /// Rebind this entry to a new external body loader (for example after Save As or migrating
    /// from a temporary project DB to a disk `.rsuite` DB).
    pub fn rebind_external_loader(&self, external_id: u64, loader: Arc<dyn ExternalBodyLoader>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.external_id = external_id;
        st.external_loader = Some(loader);
    }

    /// Total raw request/response bytes currently retained on the heap (0 when offloaded).
    pub fn resident_bytes(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut total = 0usize;
        if let Some(r) = &st.request {
            total = total.saturating_add(r.raw().len());
        }
        if let Some(r) = &st.response {
            total = total.saturating_add(r.raw().len());
        }
        if let Some(r) = &st.original_request {
            total = total.saturating_add(r.raw().len());
        }
        if let Some(r) = &st.original_response {
            total = total.saturating_add(r.raw().len());
        }
        total
    }

    /// Raw request length in bytes without loading an offloaded body from disk.
    pub fn request_total_bytes(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.raw().len(),
            None => st.req_len.max(0) as usize,
        }
    }

    /// Raw response length in bytes without loading an offloaded body from disk.
    pub fn response_total_bytes(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => r.raw().len(),
            None => st.resp_len.max(0) as usize,
        }
    }

    /// Whether a pre-modification original request exists, without loading it from disk.
    pub fn has_original_request(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.original_request.is_some() || st.orig_req_off >= 0
    }

    /// Serialize ONLY metadata (zero raw body bytes), populating all snapshot columns and
    /// byte lengths so an external store can keep metadata and compressed bodies in separate tables.
    pub fn index_bytes_metadata_only(&self) -> io::Result<Vec<u8>> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (
            req_off,
            req_len,
            m_method,
            m_target,
            m_path,
            m_query,
            m_has_params,
            m_extension,
            m_req_header_len,
        ) = match &st.request {
            Some(r) => (
                0,
                r.raw().len() as i32,
                r.method(),
                r.request_target(),
                r.path(),
                r.query(),
                r.has_parameters(),
                r.file_extension(),
                r.body_offset(),
            ),
            None => (
                st.req_off,
                st.req_len,
                st.m_method.clone(),
                st.m_target.clone(),
                st.m_path.clone(),
                st.m_query.clone(),
                st.m_has_params,
                st.m_extension.clone(),
                st.m_req_header_len,
            ),
        };
        let (
            resp_off,
            resp_len,
            m_status,
            m_resp_len,
            m_resp_header_len,
            m_mime,
            m_title,
            m_cookies,
        ) = match &st.response {
            Some(r) => (
                0,
                r.raw().len() as i32,
                r.status_code(),
                r.length(),
                r.body_offset(),
                r.mime_type(),
                r.html_title(),
                Self::cookies_of(r),
            ),
            None => (
                st.resp_off,
                st.resp_len,
                st.m_status,
                st.m_resp_len,
                st.m_resp_header_len,
                st.m_mime.clone(),
                st.m_title.clone(),
                st.m_cookies.clone(),
            ),
        };
        let (orig_req_off, orig_req_len) = match &st.original_request {
            Some(r) => (0, r.raw().len() as i32),
            None => (st.orig_req_off, st.orig_req_len),
        };
        let (orig_resp_off, orig_resp_len) = match &st.original_response {
            Some(r) => (0, r.raw().len() as i32),
            None => (st.orig_resp_off, st.orig_resp_len),
        };
        let rec = Index {
            number: self.number,
            tool: self.tool.clone(),
            service_host: self.service.host().to_string(),
            service_port: self.service.port(),
            service_secure: self.service.secure(),
            request: None,
            response: None,
            original_request: None,
            original_response: None,
            time: match self.time.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_millis() as i64,
                Err(e) => -(e.duration().as_millis() as i64),
            },
            remote_ip: st.remote_ip.clone(),
            edited: st.edited,
            notes: st.notes.clone(),
            off_site_map: st.off_site_map,
            highlight: st.highlight.clone(),
            duration_millis: st.duration_millis,
            listener_port: st.listener_port,
            client_pid: st.client_pid,
            client_process: st.client_process.clone(),
            error: st.error.clone(),
            body_dropped: st.body_dropped,
            body_truncated: st.body_truncated,
            full_response_length: st.full_response_length,
            req_off,
            req_len,
            resp_off,
            resp_len,
            orig_req_off,
            orig_req_len,
            orig_resp_off,
            orig_resp_len,
            offloaded: true,
            m_method,
            m_target,
            m_path,
            m_query,
            m_has_params,
            m_extension,
            m_req_header_len,
            m_status,
            m_resp_len,
            m_resp_header_len,
            m_mime,
            m_title,
            m_cookies,
        };
        serde_json::to_vec(&rec).map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    /// Rebuild a metadata-only entry backed by an external on-demand body loader.
    pub fn from_index_with_external_loader(
        b: &[u8],
        external_id: u64,
        loader: Arc<dyn ExternalBodyLoader>,
    ) -> io::Result<LogEntry> {
        let e = Self::from_index(b, None)?;
        e.rebind_external_loader(external_id, loader);
        Ok(e)
    }

    /// Reconnect a restored entry to the store its body offsets point into.
    pub(crate) fn rebind(&self, store: Option<Arc<ProjectStore>>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.body_store = store;
    }

    /// Whether this entry's bodies live on disk rather than in the heap.
    pub fn offloaded(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.offloaded
    }

    /// A copy of this entry with its bodies resident, loaded back from the disk
    /// store if they were offloaded, so it can be serialised in full. A
    /// non-offloaded entry (or one already resident) is returned unchanged. Used
    /// by the project save path, which must never write an entry with its bodies
    /// left on disk and so empty on the page.
    // Note: Java returns `this` on the unchanged paths; Rust returns a value, so those
    // paths return a full copy (see the Clone impl below).
    pub fn materialise(&self) -> LogEntry {
        let (offloaded, req, resp) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (st.offloaded, st.request.is_some(), st.response.is_some())
        };
        if !offloaded {
            return self.clone();
        }
        if req && resp {
            return self.clone();
        }
        let c = LogEntry::new_copy(self, self.response());
        {
            let mut st = c.state.lock().unwrap_or_else(|e| e.into_inner());
            st.request = self.request();
            st.original_request = self.original_request();
            st.original_response = self.original_response();
        }
        c
    }

    /// Whether either body is currently held in the heap rather than on disk.
    // Note: package-private in Java; its only caller (MessageStore) is not ported yet, so
    // the unused-code lint is silenced instead of widening the method's visibility.
    #[allow(dead_code)]
    pub(crate) fn bodies_resident(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.request.is_some() || st.response.is_some()
    }

    /// This entry's index record: the entry serialised with its bodies left on
    /// disk, so only the metadata and the body offsets are written. The caller
    /// offloads first, so the bodies are null and nothing heavy is inlined.
    pub fn index_bytes(&self) -> io::Result<Vec<u8>> {
        // Note: ObjectOutputStream → serde_json bytes; see the Index record above.
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rec = Index {
            number: self.number,
            tool: self.tool.clone(),
            service_host: self.service.host().to_string(),
            service_port: self.service.port(),
            service_secure: self.service.secure(),
            request: st.request.as_ref().map(|m| m.raw().to_vec()),
            response: st.response.as_ref().map(|m| m.raw().to_vec()),
            original_request: st.original_request.as_ref().map(|m| m.raw().to_vec()),
            original_response: st.original_response.as_ref().map(|m| m.raw().to_vec()),
            // Note: java.util.Date is serialised as its epoch millis.
            time: match self.time.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_millis() as i64,
                Err(e) => -(e.duration().as_millis() as i64),
            },
            remote_ip: st.remote_ip.clone(),
            edited: st.edited,
            notes: st.notes.clone(),
            off_site_map: st.off_site_map,
            highlight: st.highlight.clone(),
            duration_millis: st.duration_millis,
            listener_port: st.listener_port,
            client_pid: st.client_pid,
            client_process: st.client_process.clone(),
            error: st.error.clone(),
            body_dropped: st.body_dropped,
            body_truncated: st.body_truncated,
            full_response_length: st.full_response_length,
            req_off: st.req_off,
            req_len: st.req_len,
            resp_off: st.resp_off,
            resp_len: st.resp_len,
            orig_req_off: st.orig_req_off,
            orig_req_len: st.orig_req_len,
            orig_resp_off: st.orig_resp_off,
            orig_resp_len: st.orig_resp_len,
            offloaded: st.offloaded,
            m_method: st.m_method.clone(),
            m_target: st.m_target.clone(),
            m_path: st.m_path.clone(),
            m_query: st.m_query.clone(),
            m_has_params: st.m_has_params,
            m_extension: st.m_extension.clone(),
            m_req_header_len: st.m_req_header_len,
            m_status: st.m_status,
            m_resp_len: st.m_resp_len,
            m_resp_header_len: st.m_resp_header_len,
            m_mime: st.m_mime.clone(),
            m_title: st.m_title.clone(),
            m_cookies: st.m_cookies.clone(),
        };
        serde_json::to_vec(&rec).map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    /// Rebuild an entry from an index record and reconnect it to `store`.
    pub fn from_index(b: &[u8], store: Option<Arc<ProjectStore>>) -> io::Result<LogEntry> {
        // Note: ObjectInputStream under ProjectObjectFilter → serde_json. The filter is
        // PLATFORM (its allow-listed classes) and is not ported; the record itself carries the
        // same fields, and bodyStore is reattached below the way rebind() does.
        let rec: Index =
            serde_json::from_slice(b).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let time = if rec.time >= 0 {
            UNIX_EPOCH + Duration::from_millis(rec.time as u64)
        } else {
            UNIX_EPOCH - Duration::from_millis(rec.time.unsigned_abs())
        };
        let e = LogEntry {
            number: rec.number,
            tool: rec.tool,
            service: HttpService::new(rec.service_host, rec.service_port, rec.service_secure),
            state: Arc::new(Mutex::new(State {
                request: rec.request.map(HttpMessage::new),
                response: rec.response.map(HttpMessage::new),
                original_request: rec.original_request.map(HttpMessage::new),
                original_response: rec.original_response.map(HttpMessage::new),
                remote_ip: rec.remote_ip,
                edited: rec.edited,
                notes: rec.notes,
                off_site_map: rec.off_site_map,
                highlight: rec.highlight,
                duration_millis: rec.duration_millis,
                listener_port: rec.listener_port,
                client_pid: rec.client_pid,
                client_process: rec.client_process,
                error: rec.error,
                body_dropped: rec.body_dropped,
                body_truncated: rec.body_truncated,
                full_response_length: rec.full_response_length,
                body_store: None,
                external_loader: None,
                external_id: 0,
                req_off: rec.req_off,
                req_len: rec.req_len,
                resp_off: rec.resp_off,
                resp_len: rec.resp_len,
                orig_req_off: rec.orig_req_off,
                orig_req_len: rec.orig_req_len,
                orig_resp_off: rec.orig_resp_off,
                orig_resp_len: rec.orig_resp_len,
                offloaded: rec.offloaded,
                m_method: rec.m_method,
                m_target: rec.m_target,
                m_path: rec.m_path,
                m_query: rec.m_query,
                m_has_params: rec.m_has_params,
                m_extension: rec.m_extension,
                m_req_header_len: rec.m_req_header_len,
                m_status: rec.m_status,
                m_resp_len: rec.m_resp_len,
                m_resp_header_len: rec.m_resp_header_len,
                m_mime: rec.m_mime,
                m_title: rec.m_title,
                m_cookies: rec.m_cookies,
            })),
            time,
        };
        e.rebind(store);
        Ok(e)
    }

    /// An independent copy of this entry, slimmed per the save options, with its
    /// bodies written into `target` and dropped from the copy's heap. The
    /// live entry is untouched, so writing a project copy never disturbs the
    /// running session. Returns the copy, ready for [`LogEntry::index_bytes`].
    pub fn written_to(
        &self,
        target: &Arc<ProjectStore>,
        drop_body: bool,
        cap_bytes: i32,
    ) -> io::Result<LogEntry> {
        let c = LogEntry::new_copy(self, self.response()); // response() loads from disk if offloaded
        let req = self.request(); // request() loads from disk if offloaded
        let oreq = self.original_request(); // load the pre-modification copies too
        let oresp = self.original_response();
        {
            let mut st = c.state.lock().unwrap_or_else(|e| e.into_inner());
            st.request = req;
            st.original_request = oreq;
            st.original_response = oresp;
        }
        let s = c.slim(drop_body, cap_bytes); // operates on the resident copy
        s.offload(target)?;
        Ok(s)
    }

    /// Snapshot the metadata every column and filter needs, then write this
    /// entry's request and response bytes to `store` and drop the in-heap
    /// copies, so the entry no longer retains the bodies. [`LogEntry::request`] and
    /// [`LogEntry::response`] reload them on demand; the metadata getters read the
    /// snapshot. The pre-modification originals are offloaded too; the metadata
    /// (number, time, tool, service) stays in place.
    pub(crate) fn offload(&self, store: &Arc<ProjectStore>) -> io::Result<()> {
        // Note: Java reads the live messages by reference while the append runs; they are
        // copied so the appends stay outside the lock and the entry still reads as resident
        // until the swap at the end.
        let (req, resp) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.request.as_ref().map(|m| m.copy()),
                st.response.as_ref().map(|m| m.copy()),
            )
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = &req {
                st.m_method = r.method();
                st.m_target = r.request_target();
                st.m_path = r.path();
                st.m_query = r.query();
                st.m_has_params = r.has_parameters();
                st.m_extension = r.file_extension();
                st.m_req_header_len = r.body_offset();
            }
            if let Some(r) = &resp {
                st.m_status = r.status_code();
                st.m_resp_len = r.length();
                st.m_resp_header_len = r.body_offset();
                st.m_mime = r.mime_type();
                st.m_title = r.html_title();
                st.m_cookies = Self::cookies_of(r);
            }
            // Set the store, offsets and offloaded flag first, then null the bodies.
            // The null writes are the volatile releases that publish everything above
            // to the reading thread, so a reader never sees a null body without the
            // snapshot and offsets that replace it.
            st.body_store = Some(Arc::clone(store));
        }
        if let Some(r) = &req {
            let b = r.raw();
            let off = store.append(project_store::BODY, b)?;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.req_off = off;
            st.req_len = b.len() as i32;
        }
        if let Some(r) = &resp {
            let b = r.raw();
            let off = store.append(project_store::BODY, b)?;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.resp_off = off;
            st.resp_len = b.len() as i32;
        }
        let (oreq, oresp) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.original_request.as_ref().map(|m| m.copy()),
                st.original_response.as_ref().map(|m| m.copy()),
            )
        };
        if let Some(r) = &oreq {
            let b = r.raw();
            let off = store.append(project_store::BODY, b)?;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.orig_req_off = off;
            st.orig_req_len = b.len() as i32;
        }
        if let Some(r) = &oresp {
            let b = r.raw();
            let off = store.append(project_store::BODY, b)?;
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.orig_resp_off = off;
            st.orig_resp_len = b.len() as i32;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.offloaded = true;
        st.original_response = None;
        st.original_request = None;
        st.response = None;
        st.request = None;
        Ok(())
    }
    pub fn original_request(&self) -> Option<HttpMessage> {
        let (r, off, len, ext) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.original_request.as_ref().map(|m| m.copy()),
                st.orig_req_off,
                st.orig_req_len,
                st.external_loader
                    .as_ref()
                    .map(|l| (Arc::clone(l), st.external_id)),
            )
        };
        match r {
            Some(o) => Some(o),
            None => {
                if let Some((loader, ext_id)) = ext {
                    if off >= 0 {
                        return loader
                            .load_entry_body(ext_id, EntryBodyPart::OriginalRequest)
                            .map(HttpMessage::new);
                    }
                    return None;
                }
                self.load(off, len)
            }
        }
    }
    /// The response as the server sent it, before any proxy response
    /// modification. Null when nothing was modified. The scanner audits this in
    /// preference to [`LogEntry::response`], so that stripping a header to build a
    /// proof of concept never turns into a false "header missing" finding.
    pub fn original_response(&self) -> Option<HttpMessage> {
        let (r, off, len, ext) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.original_response.as_ref().map(|m| m.copy()),
                st.orig_resp_off,
                st.orig_resp_len,
                st.external_loader
                    .as_ref()
                    .map(|l| (Arc::clone(l), st.external_id)),
            )
        };
        match r {
            Some(o) => Some(o),
            None => {
                if let Some((loader, ext_id)) = ext {
                    if off >= 0 {
                        return loader
                            .load_entry_body(ext_id, EntryBodyPart::OriginalResponse)
                            .map(HttpMessage::new);
                    }
                    return None;
                }
                self.load(off, len)
            }
        }
    }
    /// The response to scan: the server's original when present, else the current.
    pub fn response_for_scanning(&self) -> Option<HttpMessage> {
        let o = self.original_response();
        match o {
            Some(o) => Some(o),
            None => self.response(),
        }
    }
    pub fn time(&self) -> SystemTime {
        self.time
    }
    pub fn remote_ip(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.remote_ip.clone()
    }
    pub fn edited(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.edited
    }
    pub fn notes(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.notes.clone()
    }
    pub fn highlight(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.highlight.clone()
    }
    pub fn duration_millis(&self) -> i64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.duration_millis
    }
    pub fn error(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.error.clone()
    }

    pub fn set_request(&self, m: Option<HttpMessage>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.request = m;
    }
    pub fn set_response(&self, m: Option<HttpMessage>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.response = m;
    }
    pub fn set_original_request(&self, m: Option<HttpMessage>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.original_request = m;
    }
    pub fn set_original_response(&self, m: Option<HttpMessage>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.original_response = m;
    }
    // Note: Java's `s == null ? "" : s` is unrepresentable for a String field; the
    // setters store "" for a None.
    pub fn set_remote_ip(&self, s: Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.remote_ip = s.unwrap_or_default();
    }
    pub fn set_edited(&self, b: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.edited = b;
    }
    pub fn set_notes(&self, s: Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.notes = s.unwrap_or_default();
    }
    /// Whether the user deleted this item from the site map. It stays in the history.
    pub fn off_site_map(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.off_site_map
    }
    pub fn set_off_site_map(&self, off: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.off_site_map = off;
    }
    pub fn set_highlight(&self, s: Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.highlight = s.unwrap_or_default();
    }
    pub fn set_duration_millis(&self, v: i64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.duration_millis = v;
    }
    /// The local port of the proxy listener the request arrived on; 0 when it did not come through one.
    pub fn listener_port(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.listener_port
    }
    pub fn set_listener_port(&self, p: i32) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.listener_port = p;
    }
    pub fn set_error(&self, s: Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.error = s.unwrap_or_default();
    }

    /// True when the stored response is headers only.
    pub fn body_dropped(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.body_dropped
    }
    /// True when the stored response body was cut to the project's cap.
    pub fn body_truncated(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.body_truncated
    }

    /// The one-line note a viewer shows above a response whose body is not all
    /// here, or null when the response is complete.
    pub fn body_note(&self) -> Option<String> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.body_dropped {
            return Some(format!(
                "Response body not stored in the project ({} bytes with headers). \
                 Findings that reference this request retain the full response.",
                st.full_response_length
            ));
        }
        if st.body_truncated {
            return Some(format!(
                "Response body truncated to the project's size limit; the full response was \
                 {} bytes with headers.",
                st.full_response_length
            ));
        }
        None
    }

    /// The entry as it is written to a project: the same entry when nothing is
    /// taken out, otherwise a copy whose response is headers only
    /// (`dropBody`) or whose body is cut at `capBytes` (when the cap
    /// is above zero). The live entry is never changed, so the session keeps
    /// showing the whole response.
    pub fn slim(&self, drop_body: bool, cap_bytes: i32) -> LogEntry {
        let (resp, body_dropped, body_truncated) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.response.as_ref().map(|m| m.copy()),
                st.body_dropped,
                st.body_truncated,
            )
        };
        let response = match resp {
            None => return self.clone(),
            Some(r) => r,
        };
        if body_dropped {
            return self.clone();
        }
        let body_len = response.length() - response.body_offset();
        if drop_body && body_len > 0 {
            let c = LogEntry::new_copy(self, Some(Self::headers_only(&response)));
            {
                let mut st = c.state.lock().unwrap_or_else(|e| e.into_inner());
                st.body_dropped = true;
                st.full_response_length = response.length();
                // The server's original copy would carry the body straight back in.
                st.original_response = None;
            }
            return c;
        }
        if cap_bytes > 0 && body_len > cap_bytes && !body_truncated {
            let cut = HttpMessage::new(slice(
                Some(response.raw()),
                0,
                response.body_offset() + cap_bytes,
            ));
            let c = LogEntry::new_copy(self, Some(cut));
            {
                let mut st = c.state.lock().unwrap_or_else(|e| e.into_inner());
                st.body_truncated = true;
                st.full_response_length = response.length();
                st.original_response = None;
            }
            return c;
        }
        self.clone()
    }

    fn headers_only(m: &HttpMessage) -> HttpMessage {
        HttpMessage::new(slice(Some(m.raw()), 0, m.body_offset()))
    }

    /// Request and response bytes held for this entry, including any original copies.
    pub fn bytes(&self) -> i64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut n: i64 = 0;
        n += match &st.request {
            Some(r) => r.length() as i64,
            None => std::cmp::max(0, st.req_len) as i64,
        };
        n += match &st.response {
            Some(r) => r.length() as i64,
            None => std::cmp::max(0, st.resp_len) as i64,
        };
        n += match &st.original_request {
            Some(r) => r.length() as i64,
            None => std::cmp::max(0, st.orig_req_len) as i64,
        };
        n += match &st.original_response {
            Some(r) => r.length() as i64,
            None => std::cmp::max(0, st.orig_resp_len) as i64,
        };
        n
    }

    // The metadata getters below read the live message when the bytes are in the
    // heap, and the snapshot taken at offload once they are on disk. Neither
    // path loads bodies back from disk, so scrolling the history table, redrawing
    // the site map, re-running a filter and summing the counters all stay in RAM.

    // Each getter reads the live message when the bytes are resident, and the
    // snapshot once they are offloaded. The snapshot defaults (empty, zero,
    // false) are exactly what a never-offloaded entry with a missing message
    // should report, so no separate offloaded check is needed; reading the live
    // field (volatile) first is what makes a null observation see the snapshot.

    /// Request method, from the live request or the offload snapshot.
    pub fn method(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.method(),
            None => st.m_method.clone(),
        }
    }

    /// Whether the request carries any parameters (query, cookie or body).
    pub fn has_parameters(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.has_parameters(),
            None => st.m_has_params,
        }
    }

    /// Request path file extension, or empty.
    pub fn file_extension(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.file_extension(),
            None => st.m_extension.clone(),
        }
    }

    /// Whether a request/response exists, without loading its bytes back from disk.
    pub fn has_request(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.request.is_some() || st.req_off >= 0
    }
    pub fn has_response(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.response.is_some() || st.resp_off >= 0
    }

    /// Request path (no query), from the live request or the offload snapshot.
    pub fn request_path(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.path(),
            None => st.m_path.clone(),
        }
    }

    /// Request query string (no leading '?'), from the live request or the snapshot.
    pub fn request_query(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.query(),
            None => st.m_query.clone(),
        }
    }

    /// Header and body byte counts, served from the index so a size scan never loads bodies.
    pub fn request_header_bytes(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.body_offset(),
            None => st.m_req_header_len,
        }
    }
    pub fn request_body_bytes(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.length() - r.body_offset(),
            None => std::cmp::max(0, st.req_len - st.m_req_header_len),
        }
    }
    pub fn response_header_bytes(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => r.body_offset(),
            None => st.m_resp_header_len,
        }
    }
    pub fn response_body_bytes(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => r.length() - r.body_offset(),
            None => std::cmp::max(0, st.resp_len - st.m_resp_header_len),
        }
    }

    /// Absolute URL of the request.
    pub fn url(&self) -> String {
        let t = self.path_and_query();
        if t.starts_with("http://") || t.starts_with("https://") {
            return t;
        }
        if t.is_empty() {
            return self.service.url();
        }
        let tail = if t.starts_with('/') {
            t
        } else {
            format!("/{}", t)
        };
        format!("{}{}", self.service.url(), tail)
    }

    pub fn path_and_query(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.request {
            Some(r) => r.request_target(),
            None => {
                if st.req_off >= 0 {
                    st.m_target.clone()
                } else {
                    "/".to_string()
                }
            }
        }
    }

    pub fn status(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => r.status_code(),
            None => st.m_status,
        }
    }

    pub fn client_pid(&self) -> Option<u32> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).client_pid
    }

    pub fn set_client_pid(&self, pid: Option<u32>) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).client_pid = pid;
    }

    pub fn client_process(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .client_process
            .clone()
    }

    pub fn set_client_process(&self, name: Option<String>) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .client_process = name.unwrap_or_default();
    }

    /// The response's length as received, even when the project holds less of it.
    pub fn response_len(&self) -> i32 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.body_dropped || st.body_truncated {
            return st.full_response_length;
        }
        match &st.response {
            Some(r) => r.length(),
            None => st.m_resp_len,
        }
    }

    pub fn mime_type(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => r.mime_type(),
            None => st.m_mime.clone(),
        }
    }

    pub fn title(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => r.html_title(),
            None => st.m_title.clone(),
        }
    }

    pub fn cookies(&self) -> String {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match &st.response {
            Some(r) => Self::cookies_of(r),
            None => st.m_cookies.clone(),
        }
    }

    /// The Set-Cookie names a response defines, joined for the history column.
    fn cookies_of(r: &HttpMessage) -> String {
        let mut sb = String::new();
        for l in r.header_lines() {
            if l.to_lowercase().starts_with("set-cookie:") {
                let v = l["set-cookie:".len()..].trim();
                if let Some(eq) = v.find('=') {
                    if eq > 0 {
                        if !sb.is_empty() {
                            sb.push_str("; ");
                        }
                        sb.push_str(&v[..eq]);
                    }
                }
            }
        }
        sb
    }
}

// Note: Java passes LogEntry by shared object reference (including into MessageStore,
// its background Offloader, and returning `this` from materialise() and slim()). Cloning
// shares the Arc<Mutex<State>> so mutations such as offload() or set_response() are visible
// through every handle to the same entry; operations that create a distinct copy in Java
// (materialise() on an offloaded entry, slim(), written_to()) use LogEntry::new_copy().
impl Clone for LogEntry {
    fn clone(&self) -> Self {
        LogEntry {
            number: self.number,
            tool: self.tool.clone(),
            service: HttpService::new(
                self.service.host().to_string(),
                self.service.port(),
                self.service.secure(),
            ),
            state: Arc::clone(&self.state),
            time: self.time,
        }
    }
}

#[cfg(test)]
mod index_serde_tests {
    use super::*;

    #[test]
    fn index_bytes_serializes_base64_and_reads_legacy_u8_arrays() {
        let svc = HttpService::new("example.com".to_string(), 443, true);
        let req = HttpMessage::new(b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec());
        let resp = HttpMessage::new(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\xde\xad\xbe\xef".to_vec());
        let entry = LogEntry::new("proxy".to_string(), svc, Some(req));
        entry.set_response(Some(resp));

        let bytes = entry.index_bytes().expect("serialize");
        let text = std::str::from_utf8(&bytes).unwrap();
        // Compact base64 string, NOT a decimal byte array `[72,84,84,80,...]`!
        assert!(!text.contains("[72,84,84,80"), "must use compact base64, got: {}", &text[..text.len().min(300)]);
        let restored = LogEntry::from_index(&bytes, None).expect("deserialize b64");
        assert_eq!(restored.response().unwrap().raw(), b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\xde\xad\xbe\xef");

        // Legacy compatibility: replace base64 response string with a legacy JSON integer array
        let mut val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let legacy_resp: Vec<u8> = b"HTTP/1.1 200 OK\r\n\r\nlegacy".to_vec();
        val["response"] = serde_json::json!(legacy_resp);
        let legacy_bytes = serde_json::to_vec(&val).unwrap();
        let from_legacy = LogEntry::from_index(&legacy_bytes, None).expect("deserialize legacy u8 array");
        assert_eq!(from_legacy.response().unwrap().raw(), b"HTTP/1.1 200 OK\r\n\r\nlegacy");
    }
}
