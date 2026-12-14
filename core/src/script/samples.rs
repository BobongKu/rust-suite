//! The sample custom actions offered by "Add samples", by name, in the order they are listed.

// Note: Java's `private Samples() {}` constructor has no Rust counterpart; the type has no state.
pub struct Samples;

// Note: Java builds each sample as SIGNATURE + a literal in a static initializer; Rust's
// `concat!` accepts literals only, so `signature!()` expands the same literal and SIGNATURE stays
// that line's single definition. The resulting bytes are identical.
macro_rules! signature {
    () => {
        "// void action(HttpRequestResponse requestResponse, Utilities utilities)\n"
    };
}

// Note: the table below inlines this line through `signature!()`, so the constant is kept for
// parity with the field Java declares and is not read.
#[allow(dead_code)]
const SIGNATURE: &str = signature!();

// Note: Java's `LinkedHashMap<String, String>` CUSTOM_ACTIONS, wrapped unmodifiable in the
// static initializer, is a table in the same insertion order; a slice keeps that order and the
// immutability.
pub const CUSTOM_ACTIONS: &'static [(&'static str, &'static str)] = &[
    (
        "Log status code",
        concat!(
            signature!(),
            "// Shows the status code of the response.\n",
            "if (requestResponse.hasResponse()) utilities.log(\"Status: \" + requestResponse.response().statusCode());\n",
            "else utilities.log(\"No response yet\");\n"
        ),
    ),
    (
        "Copy response body",
        concat!(
            signature!(),
            "// Puts the response body on the clipboard.\n",
            "if (requestResponse.hasResponse()) {\n",
            "    utilities.clipboard(requestResponse.response().bodyText());\n",
            "    utilities.log(\"Copied \" + requestResponse.response().body().length + \" bytes\");\n",
            "} else {\n",
            "    utilities.log(\"No response yet\");\n",
            "}\n"
        ),
    ),
    (
        "Set a header",
        concat!(
            signature!(),
            "// Sets X-Custom on the request being edited. Nothing is sent until you send it.\n",
            "requestResponse.setRequest(requestResponse.request().withHeader(\"X-Custom\", \"1\"));\n"
        ),
    ),
    (
        "Re-sign request (HMAC)",
        concat!(
            signature!(),
            "// Re-sign the request: X-Timestamp, and X-Signature = hex(HMAC-SHA256(key, timestamp + body)).\n",
            "// The key below is stored in this file in plain text.\n",
            "byte[] key = utilities.bytes(\"change-me\");\n",
            "String ts = String.valueOf(System.currentTimeMillis() / 1000);\n",
            "HttpRequest r = requestResponse.request().withHeader(\"X-Timestamp\", ts);\n",
            "r = r.withHeader(\"X-Signature\", utilities.hex(utilities.hmacSha256(key, utilities.concat(utilities.bytes(ts), r.body()))));\n",
            "requestResponse.setRequest(r);\n",
            "utilities.log(\"signed at \" + ts);\n"
        ),
    ),
];

// Note: same expansion as signature!(); Java's CHECK_SIGNATURE is the prefix of the one entry.
macro_rules! check_signature {
    () => {
        "// List<Issue> check(HttpRequestResponse base, Utilities utilities)\n"
    };
}

// Note: as above, the entry inlines this line, so the constant is kept for parity and unread.
#[allow(dead_code)]
const CHECK_SIGNATURE: &str = check_signature!();

// Note: Java's `Map.of("Leaked AWS access key", ...)` SCAN_CHECKS defines no iteration order;
// a one-entry slice keeps the pair.
/// The sample scan checks, by name.
pub const SCAN_CHECKS: &'static [(&'static str, &'static str)] = &[(
    "Leaked AWS access key",
    concat!(
        check_signature!(),
        "// Reports a response that holds what looks like an AWS access key id.\n",
        "if (!base.hasResponse()) return List.of();\n",
        "String key = utilities.find(\"AKIA[0-9A-Z]{16}\", base.response().bodyText());\n",
        "if (key == null) return List.of();\n",
        "return List.of(Issue.of(\"AWS access key in a response\", Issue.Severity.HIGH)\n",
        "        .detail(\"The response holds what looks like an AWS access key id.\")\n",
        "        .remediation(\"Remove the key from the response, and rotate it.\")\n",
        "        .evidence(key));\n"
    ),
)];
