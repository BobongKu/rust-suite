//! The OAuth2 client credentials scheme an API definition declares: where to
//! ask for a token and which scopes it names. Read so the scan wizard can fill
//! these in; the user only has to add the client id and secret.

use crate::spider::cdp::JsonValue;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuth2Scheme {
    pub token_url: String,
    pub scopes: Vec<String>,
}

impl OAuth2Scheme {
    /// The first client credentials scheme of an OpenAPI 3 or Swagger 2 definition, or None.
    pub fn find(root: Option<&JsonValue>) -> Option<OAuth2Scheme> {
        let root = root?;
        if !root.is_object() {
            return None;
        }
        let schemes = child(child(Some(root), "components"), "securitySchemes");
        if let Some(schemes) = schemes {
            for name in schemes.keys() {
                let flow = child(
                    child(schemes.get(&name), "flows"),
                    "clientCredentials",
                );
                let found = Self::of(flow);
                if found.is_some()
                    && text(schemes.get(&name), "type").as_deref() == Some("oauth2")
                {
                    return found;
                }
            }
        }
        let old = child(Some(root), "securityDefinitions");
        if let Some(old) = old {
            for name in old.keys() {
                let d = old.get(&name);
                if text(d, "type").as_deref() == Some("oauth2")
                    && text(d, "flow").as_deref() == Some("application")
                {
                    let found = Self::of(d);
                    if found.is_some() {
                        return found;
                    }
                }
            }
        }
        None
    }

    /// The same scheme with a relative token URL (allowed by OpenAPI 3) made whole from the definition's base URL.
    pub fn resolved_against(&self, base_url: Option<&str>) -> OAuth2Scheme {
        if url::Url::parse(&self.token_url).is_ok() {
            return self.clone();
        }
        let Some(base_url) = base_url else {
            return self.clone();
        };
        if base_url.trim().is_empty() {
            return self.clone();
        }
        let base = if base_url.ends_with('/') {
            base_url.to_string()
        } else {
            format!("{}/", base_url)
        };
        let Ok(base) = url::Url::parse(&base) else {
            return self.clone();
        };
        match base.join(&self.token_url) {
            Ok(token) => OAuth2Scheme {
                token_url: token.to_string(),
                scopes: self.scopes.clone(),
            },
            Err(_) => self.clone(),
        }
    }

    fn of(flow: Option<&JsonValue>) -> Option<OAuth2Scheme> {
        let flow = flow?;
        let url = text(Some(flow), "tokenUrl")?;
        if url.trim().is_empty() {
            return None;
        }
        let scopes = child(Some(flow), "scopes")
            .map(|s| s.keys())
            .unwrap_or_default();
        Some(OAuth2Scheme {
            token_url: url,
            scopes,
        })
    }
}

fn child<'a>(v: Option<&'a JsonValue>, key: &str) -> Option<&'a JsonValue> {
    let v = v?;
    if !v.is_object() {
        return None;
    }
    let c = v.get(key)?;
    if c.is_object() {
        Some(c)
    } else {
        None
    }
}

fn text(v: Option<&JsonValue>, key: &str) -> Option<String> {
    let v = v?;
    if !v.is_object() {
        return None;
    }
    let c = v.get(key)?;
    if c.is_string() {
        c.as_string()
    } else {
        None
    }
}
