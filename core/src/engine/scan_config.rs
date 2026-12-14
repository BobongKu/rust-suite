//! An immutable bundle of the real engine settings a scan runs with. Open Suite
//! offers a handful of named configurations ("Lightweight", "Fast", "Balanced",
//! "Deep") so a user picks a tier instead of hand-tuning the engine; each tier is
//! one of these records, built by [`ScanConfig::preset`].
//!
//! The design principle is deliberate: *every tier tests the same things*
//! - all input vectors, all rules, the same reporting threshold - so a scan never
//! reports a target clean merely because a vector was switched off. Tiers differ
//! only in how much attack surface they discover (crawl depth and AJAX budget) and
//! how hard each rule probes it (attack strength). The active audit itself is never
//! time-capped by default, so it always runs every test it starts to completion
//! rather than being cut off mid-way with lopsided, partial results. Discovery is
//! what a tier bounds; testing of whatever was discovered is always complete.

// Note: Java's record generates equals/hashCode; PartialEq/Eq give the component-wise value
// equality. Its component accessors are the public fields below, in the same order.
#[derive(PartialEq, Eq)]
pub struct ScanConfig {
    pub name: String,
    pub crawl_depth: i32,          // traditional spider: links deep (0 = unlimited)
    pub crawl_duration_min: i32,   // traditional spider time budget (0 = none)
    pub submit_forms: bool,        // fill and submit forms while crawling
    pub ajax_spider: bool,         // drive a headless browser for JavaScript sites
    pub ajax_max_duration_min: i32, // AJAX crawl time budget (0 = none)
    pub ajax_max_depth: i32,       // AJAX crawl click-depth (0 = unlimited)
    pub ajax_max_states: i32,      // AJAX distinct UI states explored (0 = unlimited)
    pub attack_strength: String,   // LOW, MEDIUM, HIGH, INSANE
    pub alert_threshold: String,   // OFF, LOW, MEDIUM, HIGH
    pub injectable_mask: i32,      // where payloads are injected (see INJECT_* bits)
    pub rpc_mask: i32,             // request-body content types tested (see RPC_* bits)
    pub delay_ms: i32,             // throttle between active-scan requests (0 = fastest)
    pub scan_duration_min: i32,    // active-scan time backstop (0 = none; not a tier dial)
    pub more: Options,             // what a custom configuration can also set
}

impl ScanConfig {
    /// A configuration with the engine's usual behaviour for everything in [`Options`].
    // Note: Java's 14-argument constructor overload; Rust has no constructor overloading, so
    // the shorter constructor is `new` and the canonical one that also takes `Options` is
    // `new_with_more`.
    pub fn new(
        name: String,
        crawl_depth: i32,
        crawl_duration_min: i32,
        submit_forms: bool,
        ajax_spider: bool,
        ajax_max_duration_min: i32,
        ajax_max_depth: i32,
        ajax_max_states: i32,
        attack_strength: String,
        alert_threshold: String,
        injectable_mask: i32,
        rpc_mask: i32,
        delay_ms: i32,
        scan_duration_min: i32,
    ) -> ScanConfig {
        ScanConfig::new_with_more(
            name,
            crawl_depth,
            crawl_duration_min,
            submit_forms,
            ajax_spider,
            ajax_max_duration_min,
            ajax_max_depth,
            ajax_max_states,
            attack_strength,
            alert_threshold,
            injectable_mask,
            rpc_mask,
            delay_ms,
            scan_duration_min,
            Some(Options::default_options()),
        )
    }

    // Note: Java's compact canonical constructor; the null-accepting `more` component and
    // its normalisation to Options.DEFAULT become the Option argument and unwrap_or_else.
    pub fn new_with_more(
        name: String,
        crawl_depth: i32,
        crawl_duration_min: i32,
        submit_forms: bool,
        ajax_spider: bool,
        ajax_max_duration_min: i32,
        ajax_max_depth: i32,
        ajax_max_states: i32,
        attack_strength: String,
        alert_threshold: String,
        injectable_mask: i32,
        rpc_mask: i32,
        delay_ms: i32,
        scan_duration_min: i32,
        more: Option<Options>,
    ) -> ScanConfig {
        ScanConfig {
            name,
            crawl_depth,
            crawl_duration_min,
            submit_forms,
            ajax_spider,
            ajax_max_duration_min,
            ajax_max_depth,
            ajax_max_states,
            attack_strength,
            alert_threshold,
            injectable_mask,
            rpc_mask,
            delay_ms,
            scan_duration_min,
            more: more.unwrap_or_else(Options::default_options),
        }
    }

    /// The same configuration with other options.
    pub fn with(&self, o: Option<Options>) -> ScanConfig {
        ScanConfig::new_with_more(
            self.name.clone(),
            self.crawl_depth,
            self.crawl_duration_min,
            self.submit_forms,
            self.ajax_spider,
            self.ajax_max_duration_min,
            self.ajax_max_depth,
            self.ajax_max_states,
            self.attack_strength.clone(),
            self.alert_threshold.clone(),
            self.injectable_mask,
            self.rpc_mask,
            self.delay_ms,
            self.scan_duration_min,
            o,
        )
    }
}

/// A parameter the audit leaves alone: where it is ("Cookie", "Body parameter", ...),
/// how its name is matched ("Is" or "Matches regex") and the name or expression.
/// `allTests` tells the two lists of the configuration page apart; the engine
/// has one list, and sends no payload to a parameter on it.
// Note: Java's nested `record Skip(String, String, String, boolean)` is this module-level
// struct. The three Strings are null-accepting in Java and are Option here; the record's
// accessors are the public fields. Clone stands in for List.copyOf's element copy.
#[derive(Clone, PartialEq, Eq)]
pub struct Skip {
    pub parameter: Option<String>,
    pub match_type: Option<String>,
    pub expression: Option<String>,
    pub all_tests: bool,
}

impl Skip {
    /// The engine's number for the place: -1 is anywhere.
    pub fn type_id(&self) -> i32 {
        match self.parameter.as_deref().unwrap_or("") {
            "URL parameter" => 1,
            "Body parameter" => 2,
            "Cookie" => 4,
            "HTTP header" => 8,
            "JSON parameter" => 37,
            _ => -1, // any parameter; the engine has no type of its own for an XML attribute
        }
    }

    /// The name as the engine matches it: a whole-name expression, whatever the case.
    pub fn regex(&self) -> String {
        let e = self.expression.as_deref().unwrap_or("").trim();
        // Note: java.util.regex.Pattern.quote(s) is exactly "\Q" + s + "\E", and Rust's
        // regex crate reads the same \Q...\E literal span.
        let quoted = if self.match_type.as_deref() == Some("Matches regex") {
            e.to_string()
        } else {
            format!("\\Q{}\\E", e)
        };
        format!("(?i){}", quoted)
    }
}

/// The settings of a custom configuration beyond the tier dials.
/// A timeout of -1 leaves the engine's own; 0 turns it off. A limit of 0 is no limit.
/// An empty User-Agent leaves the engine's own. A null list of skipped parameters leaves the
/// engine's own list.
// Note: Java's nested `record Options(...)` is this module-level struct. `java.util.List<Skip>`
// is an Option<Vec<Skip>> because the component is null-accepting; the accessors are the fields.
#[derive(PartialEq, Eq)]
pub struct Options {
    pub robots: bool,          // read robots.txt for addresses
    pub sitemap: bool,         // read sitemap.xml for addresses
    pub hidden_links: bool,    // follow links found in comments
    pub click_all: bool,       // browser crawl: click every element, not only links, buttons and inputs
    pub user_agent: String,
    pub crawl_timeout_secs: i32,
    pub audit_timeout_secs: i32,
    pub max_locations: i32,    // stop a site's crawl at this many unique locations
    pub max_requests: i32,     // stop a site's crawl at this many requests
    pub skips: Option<Vec<Skip>>,
    pub graphql_common: bool,  // ask the usual GraphQL addresses of each site for a schema
    pub sitemap_max: i32,      // take at most this many addresses from a site map (0 = all of them)
    pub api_definitions: bool, // read the API definitions a crawl finds: the two below; off turns both off
    pub wsdl: bool,            // read the SOAP WSDL a crawl finds, and request its operations
    pub graphql: bool,         // ask a GraphQL endpoint for its schema (the usual addresses, when graphqlCommon is on)
}

impl Options {
    // Note: Java's `static final Options DEFAULT` cannot be a Rust `static` (String and Vec
    // fields); this accessor builds the same value on each call.
    pub fn default_options() -> Options {
        Options::new(
            true, true, true, false, None, -1, -1, 0, 0, None, false, 0, true, true, true,
        )
    }

    /// Whether a site's WSDL is read: the group and the box are both ticked.
    pub fn reads_wsdl(&self) -> bool {
        self.api_definitions && self.wsdl
    }

    /// Whether the usual GraphQL addresses are asked for a schema: the group, the box and the
    /// usual addresses are all ticked.
    pub fn asks_graphql(&self) -> bool {
        self.api_definitions && self.graphql && self.graphql_common
    }

    // Note: Java's compact canonical constructor. The null-accepting `userAgent` and `skips`
    // components become Option arguments; `""` replaces a null User-Agent and java.util.List.copyOf
    // is a cloned Vec, a copy as well.
    pub fn new(
        robots: bool,
        sitemap: bool,
        hidden_links: bool,
        click_all: bool,
        user_agent: Option<String>,
        crawl_timeout_secs: i32,
        audit_timeout_secs: i32,
        max_locations: i32,
        max_requests: i32,
        skips: Option<Vec<Skip>>,
        graphql_common: bool,
        sitemap_max: i32,
        api_definitions: bool,
        wsdl: bool,
        graphql: bool,
    ) -> Options {
        Options {
            robots,
            sitemap,
            hidden_links,
            click_all,
            user_agent: user_agent.unwrap_or_default(),
            crawl_timeout_secs,
            audit_timeout_secs,
            max_locations,
            max_requests,
            skips: skips.clone(),
            graphql_common,
            sitemap_max,
            api_definitions,
            wsdl,
            graphql,
        }
    }
}

// Injection points (ZAP ScannerParam injectable bitmask).
pub const INJECT_QUERY: i32 = 1;
pub const INJECT_BODY: i32 = 2;
pub const INJECT_PATH: i32 = 4;
pub const INJECT_HEADERS: i32 = 8;
pub const INJECT_COOKIE: i32 = 16;
/// Every injection point: query, body, URL path, headers and cookies.
pub const INJECT_ALL: i32 =
    INJECT_QUERY | INJECT_BODY | INJECT_PATH | INJECT_HEADERS | INJECT_COOKIE;

// Request-body content types (ZAP ScannerParam enabled-RPC bitmask). These
// only fire when a request actually carries that content type, so enabling
// them everywhere costs nothing on a traditional form-based site but makes a
// scan test JSON/XML API parameters rather than silently skipping them.
pub const RPC_MULTIPART: i32 = 1;
pub const RPC_XML: i32 = 2;
pub const RPC_JSON: i32 = 4;
pub const RPC_GWT: i32 = 8;
pub const RPC_ODATA: i32 = 16;
/// Every request-body content type we can test.
pub const RPC_ALL: i32 = RPC_MULTIPART | RPC_XML | RPC_JSON | RPC_GWT | RPC_ODATA;

/// The configuration for a named tier. Coverage (every vector, every rule) and
/// the reporting threshold are held constant across all tiers; only crawl
/// depth, the AJAX discovery budget and the per-rule attack strength vary.
/// An unknown name falls back to "Balanced".
///
/// The names [`ScanConfig::preset`] has a configuration for.
// Note: Java's `static final List<String> PRESET_NAMES = List.of(...)` is unmodifiable; a
// `static` array of &'static str carries the same fixed list.
pub static PRESET_NAMES: [&str; 4] = ["Lightweight", "Fast", "Balanced", "Deep"];

// Note: Java declares preset/balanced/crawlDefault here, after the nested records and the
// constants; the order is kept with a second impl block for ScanConfig.
impl ScanConfig {
    pub fn preset(name: Option<&str>) -> ScanConfig {
        match name.unwrap_or("") {
            "Lightweight" => ScanConfig::new(
                "Lightweight".to_string(),
                2,
                1,
                true,
                true,
                2,
                5,
                20,
                "LOW".to_string(),
                "MEDIUM".to_string(),
                INJECT_ALL,
                RPC_ALL,
                0,
                0,
            ),
            "Fast" => ScanConfig::new(
                "Fast".to_string(),
                5,
                3,
                true,
                true,
                5,
                10,
                40,
                "MEDIUM".to_string(),
                "MEDIUM".to_string(),
                INJECT_ALL,
                RPC_ALL,
                0,
                0,
            ),
            // No time limit on either crawl: Deep ends when it runs out of pages.
            "Deep" => ScanConfig::new(
                "Deep".to_string(),
                0,
                0,
                true,
                true,
                0,
                0,
                0,
                "INSANE".to_string(),
                "MEDIUM".to_string(),
                INJECT_ALL,
                RPC_ALL,
                0,
                0,
            ),
            "Balanced" => ScanConfig::balanced(),
            _ => ScanConfig::balanced(),
        }
    }

    fn balanced() -> ScanConfig {
        ScanConfig::new(
            "Balanced".to_string(),
            10,
            5,
            true,
            true,
            10,
            10,
            0,
            "HIGH".to_string(),
            "MEDIUM".to_string(),
            INJECT_ALL,
            RPC_ALL,
            0,
            0,
        )
    }

    /// The configuration the plain crawl ("Spider") button uses: a moderate crawl
    /// with no audit settings that matter (it never audits). Mirrors "Fast"'s
    /// discovery budget.
    pub fn crawl_default() -> ScanConfig {
        ScanConfig::preset(Some("Fast"))
    }
}
