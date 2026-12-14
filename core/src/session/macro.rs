//! A recorded sequence of requests replayed to obtain or refresh a session. Each
//! step carries the cookies gathered so far, so a login flow spanning several
//! requests works, and named values can be extracted from the responses.

use serde::{Deserialize, Serialize};

use crate::core::http_client::{HttpClient, Options};
use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;

use super::cookie_jar::CookieJar;
use super::extraction::Extraction;

/// Note: Java's `serialVersionUID` and `Serializable` have no Rust counterpart; the project
/// file writes these fields through serde instead.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Macro {
    pub name: String,
    pub items: Vec<Item>,
    pub extractions: Vec<Extraction>,
}

impl Macro {
    // Note: Java's two constructors become two functions; `new()` is the no-argument one.
    pub fn new() -> Macro {
        Macro::default()
    }

    pub fn named(name: &str) -> Macro {
        Macro {
            name: name.to_string(),
            ..Macro::default()
        }
    }

    /// Replay every item in order, feeding cookies into the jar between steps,
    /// and return the values named by the extraction rules (last response wins on
    /// a name clash). A recorder, if given, logs each exchange.
    // Note: Java returns a LinkedHashMap; the same ordered insert-and-replace is kept in a list
    // of pairs, which is the order the project file and the tests read.
    pub fn run(
        &self,
        jar: &mut CookieJar,
        recorder: Option<&dyn Recorder>,
    ) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for it in &self.items {
            let svc = it.service();
            let mut req = it.request();
            let merged = jar.header_for(&svc, Some(&req), req.header("Cookie").as_deref());
            if let Some(merged) = merged {
                if !merged.is_empty() {
                    req.set_header("Cookie", &merged);
                }
            }

            let mut opt = Options::default();
            opt.unpack_gzip = true;
            opt.follow_redirects = true;
            opt.update_content_length = false;
            let r = HttpClient::default().send(&svc, &req, &opt);
            if !r.ok() {
                continue;
            }
            let Some(response) = r.response.as_ref() else {
                continue;
            };

            jar.update_from(Some(&svc), Some(response));
            for ex in &self.extractions {
                if let Some(v) = ex.extract(Some(response), jar) {
                    if let Some(slot) = out.iter_mut().find(|(n, _)| *n == ex.name) {
                        slot.1 = v;
                    } else {
                        out.push((ex.name.clone(), v));
                    }
                }
            }
            if let Some(recorder) = recorder {
                recorder.record(&svc, &req, response);
            }
        }
        out
    }
}

impl std::fmt::Display for Macro {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.name.is_empty() {
            "(unnamed macro)"
        } else {
            &self.name
        })
    }
}

/// One replayed request, stored as bytes so it is byte-exact.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Item {
    pub host: String,
    pub port: i32,
    pub secure: bool,
    pub request: Vec<u8>,
}

impl Item {
    pub fn new() -> Item {
        Item::default()
    }

    pub fn of(svc: &HttpService, req: &HttpMessage) -> Item {
        Item {
            host: svc.host().to_string(),
            port: svc.port(),
            secure: svc.secure(),
            request: req.raw().to_vec(),
        }
    }

    pub fn service(&self) -> HttpService {
        HttpService::new(self.host.clone(), self.port, self.secure)
    }

    pub fn request(&self) -> HttpMessage {
        HttpMessage::new(self.request.clone())
    }
}

impl std::fmt::Display for Item {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let m = self.request();
        write!(
            f,
            "{} {}{}{}",
            m.method(),
            if self.secure { "https://" } else { "http://" },
            self.host,
            m.path()
        )
    }
}

/// Told of each exchange the replay made.
pub trait Recorder {
    fn record(&self, svc: &HttpService, req: &HttpMessage, resp: &HttpMessage);
}
