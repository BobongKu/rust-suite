use rustsuite_core::core::bytes::{bytes, slice, str};
use rustsuite_core::core::http_message::HttpMessage;
use rustsuite_core::core::param::{Param, Type};
use rustsuite_core::testkit::small_stack;

/// Tests structured-body parameter parsing (JSON, XML, multipart) in
/// `HttpMessage`. The key invariant is that every parsed parameter's
/// reported value offsets slice the exact same bytes back out of the raw
/// message, because Intruder auto-marking and the inspector both rely on it.

fn req(headers: &str, body: &str) -> HttpMessage {
    let raw = headers.replace('\n', "\r\n") + "\r\n\r\n" + body;
    HttpMessage::new(bytes(Some(&raw)))
}

/// The parameter named `name` whose value equals `value`, or null.
fn find<'a>(ps: &'a [Param], r#type: Type, name: &str, value: &str) -> Option<&'a Param> {
    for p in ps {
        if *p.r#type() == r#type && p.name() == name && p.value() == value {
            return Some(p);
        }
    }
    None
}

// Note: Java's `type + " parameter " + ...` renders a Param.Type by its enum constant
// name; Rust's Debug is CamelCase, so the Java name is spelled out to keep Expect's failure
// message character-identical.
fn type_name(r#type: &Type) -> &'static str {
    match r#type {
        Type::Url => "URL",
        Type::Body => "BODY",
        Type::Cookie => "COOKIE",
        Type::Multipart => "MULTIPART",
        Type::Xml => "XML",
        Type::Json => "JSON",
        Type::Header => "HEADER",
    }
}

/// Assert the parameter exists and its value offsets slice back the value.
fn present(m: &HttpMessage, r#type: Type, name: &str, value: &str) {
    // Note: Java passes the temporary m.parameters() list straight into find(); Rust keeps
    // the Vec in a local so the borrow of the found Param outlives the call.
    let ps = m.parameters();
    let p = find(&ps, r#type, name, value);
    // Note: Expect.notNull's failure message.
    assert!(
        p.is_some(),
        "{} parameter {}={}: expected a value but was null",
        type_name(&r#type),
        name,
        value
    );
    let p = p.unwrap();
    let sliced = str(Some(&slice(Some(m.raw()), p.value_start(), p.value_end())));
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        sliced == value,
        "value offsets of {} slice the raw bytes: expected <{}> but was <{}>",
        name,
        value,
        sliced
    );
}

#[test]
fn json_objects_nesting_and_scalar_types_are_parsed_with_exact_offsets() {
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: application/json",
        "{\"user\":\"admin\",\"age\":30,\"active\":true,\"nested\":{\"token\":\"abc\"}}",
    );
    present(&m, Type::Json, "user", "admin");
    present(&m, Type::Json, "age", "30");
    present(&m, Type::Json, "active", "true");
    present(&m, Type::Json, "token", "abc"); // nested object key
}

#[test]
fn json_array_elements_share_the_array_s_key() {
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: application/json",
        "{\"ids\":[\"one\",\"two\"]}",
    );
    present(&m, Type::Json, "ids", "one");
    present(&m, Type::Json, "ids", "two");
}

#[test]
fn hostile_nesting_depth_cannot_overflow_the_parse() {
    // The recursive JSON walk used to recurse once per nesting level
    // with no bound, so a proxied body of nested brackets could
    // overflow the stack the inspector parses on. The walk is now
    // depth-bounded; a small stack proves no overflow escapes.
    let deep = "[[".repeat(50_000) + "1" + "]]".repeat(50_000).as_str();
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: application/json",
        &deep,
    );
    let escaped = small_stack::probe(move || {
        let _ = m.parameters();
    });
    // Note: Option carries SmallStack's nullable Throwable; None renders as Java's null.
    assert!(
        escaped.is_none(),
        "expected nothing escaped the bounded walk: {}",
        escaped.as_deref().unwrap_or("null")
    );
    // The bound also truncates gracefully: shallow content before the
    // cutoff is still reported.
    let shallow = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: application/json",
        &("{\"user\":\"admin\",\"deep\":".to_string()
            + "[[".repeat(50_000).as_str()
            + "1"
            + "]]".repeat(50_000).as_str()
            + "}"),
    );
    present(&shallow, Type::Json, "user", "admin");
}

#[test]
fn json_is_detected_by_shape_when_the_content_type_is_absent() {
    let m = req("POST /api HTTP/1.1\nHost: t.example", "{\"k\":\"v\"}");
    present(&m, Type::Json, "k", "v");
}

#[test]
fn xml_element_text_and_attributes_are_parsed_with_exact_offsets() {
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: text/xml",
        "<root><id>42</id><user name=\"bob\">hello</user></root>",
    );
    present(&m, Type::Xml, "id", "42");
    present(&m, Type::Xml, "user", "hello");
    present(&m, Type::Xml, "name", "bob"); // attribute
}

#[test]
fn xml_comments_and_declarations_are_skipped() {
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: application/xml",
        "<?xml version=\"1.0\"?><!-- x=\"y\" --><a>v</a>",
    );
    let ps = m.parameters();
    let a = find(&ps, Type::Xml, "a", "v");
    // Note: Expect.notNull's failure message.
    assert!(a.is_some(), "element a: expected a value but was null");
    let version = find(&ps, Type::Xml, "version", "1.0");
    // Note: Expect.isNull's message renders the Param the way Java's toString does.
    assert!(
        version.is_none(),
        "PI pseudo-attr not parsed: expected null but was <{}>",
        version
            .map(|p| p.to_string())
            .unwrap_or_else(|| "null".to_string())
    );
}

#[test]
fn multipart_form_fields_are_parsed_with_exact_offsets() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n"
        .to_string()
        + "--B\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nadmin\r\n--B--\r\n";
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: multipart/form-data; boundary=B",
        &body,
    );
    present(&m, Type::Multipart, "username", "alice");
    present(&m, Type::Multipart, "role", "admin");
}

#[test]
fn existing_url_cookie_and_form_parsing_is_unchanged() {
    let m = req(
        "POST /s?q=hi HTTP/1.1\nHost: t.example\nCookie: sid=xyz\nContent-Type: application/x-www-form-urlencoded",
        "a=1&b=2",
    );
    present(&m, Type::Url, "q", "hi");
    present(&m, Type::Cookie, "sid", "xyz");
    present(&m, Type::Body, "a", "1");
    present(&m, Type::Body, "b", "2");
}

#[test]
fn a_malformed_json_body_does_not_hang_or_throw() {
    let m = req(
        "POST /api HTTP/1.1\nHost: t.example\nContent-Type: application/json",
        "{\"user\":\"admin\",\"broken\":",
    );
    present(&m, Type::Json, "user", "admin"); // what parsed before the break still shows
}
