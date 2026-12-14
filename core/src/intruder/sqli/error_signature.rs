use regex::Regex;

/// Text in an answer that names a database, with the words to say it in.
///
/// Java record `ErrorSignature(String label, Pattern pattern)`.
// Note: Java's record generates equals/hashCode; a java.util.regex.Pattern keeps Object's
// identity equality, so Rust's component-wise PartialEq would differ and is not derived.
pub struct ErrorSignature {
    pub label: String,
    pub pattern: Regex,
}
