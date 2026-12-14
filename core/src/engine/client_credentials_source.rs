//! The OAuth2 client credentials grant (RFC 6749, 4.4): the client id and
//! secret go to the token endpoint, and a short-lived token comes back.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;

use crate::spider::cdp::JsonValue;

use super::token_source::{Token, TokenSource};

const DEFAULT_SECONDS: i64 = 300;
const LEAST_SECONDS: i64 = 60;

/// The OAuth2 client credentials grant.
pub struct ClientCredentialsSource {
    token_url: String,
    client_id: String,
    client_secret: String,
    scopes: Vec<String>,
}

impl ClientCredentialsSource {
    pub fn new(
        token_url: String,
        client_id: String,
        client_secret: String,
        scopes: Vec<String>,
    ) -> Self {
        Self {
            token_url,
            client_id,
            client_secret,
            scopes,
        }
    }
}

impl TokenSource for ClientCredentialsSource {
    fn fetch(&self) -> io::Result<Token> {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "client_credentials");
        if !self.scopes.is_empty() {
            form.append_pair("scope", &self.scopes.join(" "));
        }
        let form = form.finish();
        let basic = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            enc(&self.client_id),
            enc(&self.client_secret)
        ));
        let url = url::Url::parse(&self.token_url)
            .map_err(|_| err("the token URL is not a valid address"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(err(
                "the token URL must be a full http:// or https:// address",
            ));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(15))
            .build();
        let answer = agent
            .post(url.as_str())
            .set("Content-Type", "application/x-www-form-urlencoded")
            .set("Accept", "application/json")
            .set("Authorization", &format!("Basic {}", basic))
            .send_string(&form);
        let answer = match answer {
            Ok(response) => response,
            Err(ureq::Error::Status(code, _)) => {
                return Err(err(&format!("token request failed: HTTP {}", code)));
            }
            Err(e) => return Err(err(&e.to_string())),
        };
        let body = answer
            .into_string()
            .map_err(|_| err("token request failed: the answer is not JSON"))?;
        let json = JsonValue::parse(&body)
            .map_err(|_| err("token request failed: the answer is not JSON"))?;
        let token = json
            .get("access_token")
            .filter(|v| v.is_string())
            .and_then(|v| v.as_string())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| err("no access_token in the answer"))?;
        let seconds = json
            .get("expires_in")
            .filter(|v| v.is_number())
            .map(|v| v.as_int() as i64)
            .unwrap_or(DEFAULT_SECONDS);
        Ok(Token {
            value: token,
            expires_at_millis: now_millis() + seconds.max(LEAST_SECONDS) * 1000,
        })
    }

    fn describe(&self) -> String {
        format!("OAuth2 client {}", self.client_id)
    }
}

/// RFC 6749, 2.3.1: the id and secret are form-encoded before they are put in the Basic header.
fn enc(v: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("x", v);
    serializer.finish()[2..].to_string()
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn err(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.to_string())
}
