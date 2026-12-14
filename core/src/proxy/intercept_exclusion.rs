//! Builds the "Don't intercept requests" quick rules offered while a request is
//! held: for this host, this file extension, or this directory. Each appends an
//! `and ... does not match` rule to the request interception chain, so a
//! matching request is forwarded without being stalled. The chain is folded
//! left to right, so an appended `and` clause gates the whole result.

use regex::escape;

use crate::core::http_message::HttpMessage;
use crate::core::http_service::HttpService;
use crate::proxy::proxy_rule::ProxyRule;

// Note: Rust has no nested enum declarations; InterceptExclusion.Kind is the
// module-level Kind. Java enum values are immutable singletons; Copy/PartialEq/Eq
// give the same value use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    HOST,
    EXTENSION,
    DIRECTORY,
}

// Note: Java's private constructor is unreachable; the class holds only static
// methods, so it is this module's free functions.

/// The menu label for a kind, given the request it was raised on.
pub fn label(kind: Kind, svc: &HttpService, req: Option<&HttpMessage>) -> String {
    match kind {
        Kind::HOST => format!("For this host: {}", svc.host()),
        Kind::EXTENSION => {
            let ext = req.map(|r| r.file_extension()).unwrap_or_default();
            if ext.is_empty() {
                "For this file extension".to_string()
            } else {
                format!("For this file extension: .{}", ext)
            }
        }
        Kind::DIRECTORY => format!("For this directory: {}", directory(req)),
    }
}

/// Whether a kind applies to the request (an extension rule needs an extension).
pub fn applies(kind: Kind, req: Option<&HttpMessage>) -> bool {
    // Note: Java's null request is None here; a Rust reference cannot be null.
    if kind == Kind::EXTENSION {
        return req.is_some_and(|r| !r.file_extension().is_empty());
    }
    true
}

/// The rule that excludes this request's host, extension or directory from
/// interception. Returns null when the kind does not apply.
pub fn rule(kind: Kind, svc: &HttpService, req: Option<&HttpMessage>) -> Option<ProxyRule> {
    match kind {
        // Note: Pattern.quote and regex::escape both quote a literal regex fragment.
        Kind::HOST => Some(ProxyRule::of(
            true,
            "and",
            "domain name",
            "does not match",
            &format!("^{}$", escape(svc.host())),
        )),
        Kind::EXTENSION => {
            let ext = req.map(|r| r.file_extension()).unwrap_or_default();
            if ext.is_empty() {
                return None;
            }
            Some(ProxyRule::of(
                true,
                "and",
                "file extension",
                "does not match",
                &format!("^{}$", escape(&ext)),
            ))
        }
        Kind::DIRECTORY => Some(ProxyRule::of(
            true,
            "and",
            "URL",
            "does not match",
            &format!("^{}", escape(&directory(req))),
        )),
    }
}

/// Add the rule to the chain unless a rule with the same item and condition
/// is already there. Returns true when it was added.
pub fn add(
    chain: &mut Vec<ProxyRule>,
    kind: Kind,
    svc: &HttpService,
    req: Option<&HttpMessage>,
) -> bool {
    let r = rule(kind, svc, req);
    let Some(r) = r else {
        return false;
    };
    for e in chain.iter() {
        if e.match_item == r.match_item
            && e.condition == r.condition
            && e.relationship == r.relationship
        {
            return false;
        }
    }
    chain.push(r);
    true
}

/// The directory part of a request target: the path up to and including the last slash.
// Note: package-private in Java; pub so the integration test outside the crate can use it.
pub fn directory(req: Option<&HttpMessage>) -> String {
    let path = req.map(|r| r.path()).unwrap_or_else(|| "/".to_string());
    if path.is_empty() {
        return "/".to_string();
    }
    match path.rfind('/') {
        None => "/".to_string(),
        Some(slash) => path[..slash + 1].to_string(),
    }
}
