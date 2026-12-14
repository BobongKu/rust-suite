//! One item set aside in the Organizer for later review, with a status and notes.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;

pub const STATUSES: [&str; 5] = ["New", "In progress", "Postponed", "Done", "Ignored"];

// Note: Java's serialVersionUID has no Rust counterpart; Java Serializable / ObjectOutputStream
// is replaced by serde (see Serialize/Deserialize impls below).
// Note: Java's nullable String fields that the original null-checks (status, collection) are
// Options so those branches survive. caption, sourceTool and notes are never null-checked and the
// constructor normalises null to "", so they are plain Strings.
pub struct OrganizerItem {
    pub caption: String,
    /// The collection this item sits in; "Inbox" is where everything lands.
    pub collection: Option<String>,
    pub source_tool: String,
    pub status: Option<String>,
    pub notes: String,
    pub service: Option<HttpService>,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
    pub time: i64,
}

impl OrganizerItem {
    pub fn new() -> Self {
        Self {
            caption: String::new(),
            collection: Some("Inbox".to_string()),
            source_tool: String::new(),
            status: Some("New".to_string()),
            notes: String::new(),
            service: None,
            request: None,
            response: None,
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
        }
    }

    // Note: Java overloads the constructor; Rust has no overloading, so the five-argument
    // form has its own name.
    pub fn new_with_service_request_response_caption_tool(
        service: Option<HttpService>,
        request: Option<HttpMessage>,
        response: Option<HttpMessage>,
        caption: Option<String>,
        tool: Option<String>,
    ) -> Self {
        Self {
            caption: caption.unwrap_or_else(String::new),
            collection: Some("Inbox".to_string()),
            source_tool: tool.unwrap_or_else(String::new),
            status: Some("New".to_string()),
            notes: String::new(),
            service,
            request,
            response,
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64,
        }
    }

    // Note: Java String.equalsIgnoreCase folds Unicode; eq_ignore_ascii_case folds ASCII only.
    // The compared values are the fixed ASCII status names, so the two agree on every status in use.
    /// The status as it is shown. An older project named a new item "todo" and wrote the others in small letters.
    pub fn status_label(&self) -> String {
        let s = match &self.status {
            None => String::new(),
            Some(status) => java_strip(status).to_string(),
        };
        if s.is_empty() || s.eq_ignore_ascii_case("todo") {
            return "New".to_string();
        }
        for known in STATUSES {
            if known.eq_ignore_ascii_case(&s) {
                return known.to_string();
            }
        }
        s
    }

    pub fn host(&self) -> String {
        match &self.service {
            None => String::new(),
            Some(service) => service.host().to_string(),
        }
    }

    pub fn path(&self) -> String {
        match &self.request {
            None => String::new(),
            Some(request) => request.path(),
        }
    }

    pub fn query(&self) -> String {
        match &self.request {
            None => String::new(),
            Some(request) => request.query(),
        }
    }

    /// The collection name, treating a value missing from an older project as the Inbox.
    pub fn collection(&self) -> String {
        match &self.collection {
            None => "Inbox".to_string(),
            Some(collection) if collection.is_empty() => "Inbox".to_string(),
            Some(collection) => collection.clone(),
        }
    }
}

// Note: Java String.strip removes leading and trailing Character.isWhitespace code points; Rust's
// trim() uses White_Space instead. This mirrors engagement::content_finder's strip for the same call.
fn java_strip(s: &str) -> &str {
    s.trim_matches(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL, NBSP, FIGURE SPACE,
// NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java's Serializable / ObjectOutputStream is replaced by serde so OrganizerItem
// values (and lists of them) survive project save/restore byte round-trips with every
// non-transient field intact.
#[derive(Serialize, Deserialize)]
struct SerializedService {
    host: String,
    port: i32,
    secure: bool,
}

#[derive(Serialize, Deserialize)]
struct SerializedItem {
    caption: String,
    collection: Option<String>,
    source_tool: String,
    status: Option<String>,
    notes: String,
    service: Option<SerializedService>,
    request: Option<Vec<u8>>,
    response: Option<Vec<u8>>,
    time: i64,
}

impl Serialize for OrganizerItem {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let stored = SerializedItem {
            caption: self.caption.clone(),
            collection: self.collection.clone(),
            source_tool: self.source_tool.clone(),
            status: self.status.clone(),
            notes: self.notes.clone(),
            service: self.service.as_ref().map(|s| SerializedService {
                host: s.host().to_string(),
                port: s.port(),
                secure: s.secure(),
            }),
            request: self.request.as_ref().map(|m| m.raw().to_vec()),
            response: self.response.as_ref().map(|m| m.raw().to_vec()),
            time: self.time,
        };
        stored.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OrganizerItem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let stored = SerializedItem::deserialize(deserializer)?;
        Ok(Self {
            caption: stored.caption,
            collection: stored.collection,
            source_tool: stored.source_tool,
            status: stored.status,
            notes: stored.notes,
            service: stored
                .service
                .map(|s| HttpService::new(s.host, s.port, s.secure)),
            request: stored.request.map(HttpMessage::new),
            response: stored.response.map(HttpMessage::new),
            time: stored.time,
        })
    }
}
