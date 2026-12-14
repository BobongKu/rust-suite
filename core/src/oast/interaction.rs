//! One out-of-band interaction recorded by the collaborator server: a DNS, HTTP
//! or SMTP callback that a target made to a payload hostname we planted.
//!
//! The presence of an interaction is the proof. If a target resolves or
//! requests a hostname that only our scanner knew about, the target acted on our
//! input in a way that reached the network, which is exactly what a blind
//! vulnerability looks like.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

// Note: Java shares Interaction instances by reference; Clone reproduces copying the
// immutable value the collaborator hands out.
#[derive(Clone)]
pub struct Interaction {
    protocol: String,       // dns, http, smtp, ...
    full_id: String,        // the full subdomain that was contacted
    remote_address: String, // who made the callback
    timestamp: String,      // server-supplied time
    raw_request: String,    // the raw request, query or conversation
    raw_response: String,   // what the server sent back (http, smtp)
    query_type: String,     // DNS record type (A, AAAA, ...), if any
    received_at: i64,       // when we polled it, for ordering
}

impl Interaction {
    // Note: Java maps a null String field to ""; Rust has no null, so the arguments are
    // Option and None maps to "".
    pub fn new(
        protocol: Option<String>,
        full_id: Option<String>,
        remote_address: Option<String>,
        timestamp: Option<String>,
        raw_request: Option<String>,
        raw_response: Option<String>,
        query_type: Option<String>,
    ) -> Self {
        Self {
            protocol: protocol.unwrap_or_default(),
            full_id: full_id.unwrap_or_default(),
            remote_address: remote_address.unwrap_or_default(),
            timestamp: timestamp.unwrap_or_default(),
            raw_request: raw_request.unwrap_or_default(),
            raw_response: raw_response.unwrap_or_default(),
            query_type: query_type.unwrap_or_default(),
            // Note: System.currentTimeMillis() → epoch millis as i64 (Java long).
            received_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        }
    }

    pub fn protocol(&self) -> &str {
        &self.protocol
    }
    pub fn full_id(&self) -> &str {
        &self.full_id
    }
    pub fn remote_address(&self) -> &str {
        &self.remote_address
    }
    pub fn timestamp(&self) -> &str {
        &self.timestamp
    }
    pub fn raw_request(&self) -> &str {
        &self.raw_request
    }
    pub fn raw_response(&self) -> &str {
        &self.raw_response
    }
    pub fn query_type(&self) -> &str {
        &self.query_type
    }
    pub fn received_at(&self) -> i64 {
        self.received_at
    }

    // Note: Java String.equalsIgnoreCase folds Unicode; eq_ignore_ascii_case folds ASCII
    // only, and the compared protocol names are ASCII literals.
    pub fn is_dns(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("dns")
    }
    pub fn is_http(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("http")
    }
    pub fn is_smtp(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("smtp")
    }

    /// The per-probe nonce: the part of the contacted hostname after the shared
    /// correlation id. A check that planted a payload matches on this to know
    /// the callback was its own.
    // Note: Java's indexOf/substring count UTF-16 code units; Rust chars count Unicode
    // scalars. Hostnames are ASCII in practice, and char indexing avoids panicking where Java
    // would split a string.
    pub fn nonce(&self, correlation_id: Option<&str>) -> String {
        let mut host = self.full_id.clone();
        if let Some(dot) = host.chars().position(|c| c == '.') {
            if dot > 0 {
                host = host.chars().take(dot).collect();
            }
        }
        if let Some(correlation_id) = correlation_id {
            if host.starts_with(correlation_id) {
                return host[correlation_id.len()..].to_string();
            }
        }
        host
    }
}

// Note: Java's String.toUpperCase() is locale-sensitive; to_uppercase() is
// locale-independent.
impl fmt::Display for Interaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} from {} -> {}",
            self.protocol.to_uppercase(),
            self.remote_address,
            self.full_id
        )
    }
}
