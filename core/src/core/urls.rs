use url::{ParseError, Url};

/// URL helpers.
pub struct Urls;

// Note: Java's private Urls() {} constructor has no Rust counterpart; the type has no state.
impl Urls {
    /// `ref` resolved against `base` as RFC 3986 (section 5.2) and browsers
    /// do. `URI#resolve` follows the older RFC 2396, which resolves a reference with
    /// no path, such as `?page=2`, against the base's folder: from
    /// `http://example.com/products` it gives `http://example.com/?page=2`.
    /// Here such a reference keeps the base's scheme, authority and path, takes its own
    /// query or else the base's, and its own fragment. Every other reference is left to
    /// `URI#resolve`.
    // Note: java.net.URI holds relative references and url::Url is always absolute, so the
    // reference is its raw text and the component tests below read that text the way URI does: a
    // reference url::Url parses on its own has a scheme, one that opens with "//" has an
    // authority, and one that opens with "?", "#", or nothing has an empty path. Resolution
    // itself is always url::Url's. WHATWG normalisation differs from Java's raw components: the
    // path of an authority URL is at least "/", dot segments are removed, default ports are
    // dropped, scheme and host are lowercased, and "file://" keeps its empty authority.
    // java.net.URI.create is url::Url::parse; a result Java would keep relative, such as "?q"
    // against an opaque base, has no url::Url form and is reported as a ParseError.
    pub fn resolve(base: &Url, r#ref: &str) -> Result<Url, ParseError> {
        let ref_path_empty = r#ref.is_empty() || r#ref.starts_with('?') || r#ref.starts_with('#');
        if base.cannot_be_a_base() // base.isOpaque()
            || Url::parse(r#ref).is_ok() // ref.getScheme() != null
            || r#ref.starts_with("//") // ref.getRawAuthority() != null
            || !ref_path_empty // path != null && !path.isEmpty()
        {
            return base.join(r#ref);
        }
        let resolved = base.join(r#ref)?;
        let mut sb = String::new();
        if !base.scheme().is_empty() {
            sb.push_str(base.scheme());
            sb.push(':');
        }
        if base.has_authority() {
            sb.push_str("//");
            sb.push_str(base.authority());
        }
        sb.push_str(base.path()); // base.getRawPath() != null: url::Url::path() is never null
        // Note: this reference carries no scheme, authority or path, so the query
        // url::Url::join returns here is its own query or else the base's, the choice Java makes.
        if let Some(query) = resolved.query() {
            sb.push('?');
            sb.push_str(query);
        }
        if let Some(fragment) = resolved.fragment() {
            sb.push('#');
            sb.push_str(fragment);
        }
        Url::parse(&sb)
    }
}
