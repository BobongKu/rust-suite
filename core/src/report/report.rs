//! The issue report: a summary table of severity against confidence, a bar
//! chart, a table of contents, then every issue with what was chosen of its
//! background, remediation, references, classifications, and its requests and
//! responses with the relevant part marked. One self-contained HTML file.

use std::collections::HashSet;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{SecondsFormat, Utc};
use regex::Regex;

use crate::core::bytes::str as latin1_str;
use crate::core::classifications::Classifications;
use crate::core::http_message::HttpMessage;
use crate::core::issue::Issue;

// Note: Java has nested enum declarations; Report.Messages is module-level Messages here.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
/// Which part of a request or response the report shows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Messages {
    None,
    Extract,
    Full,
}

// Note: Java has nested enum declarations; Report.Organise is module-level Organise here.
// Note: Java enum values are immutable singletons; Clone/Copy/PartialEq/Eq give the same value use.
/// How the report groups its issues.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Organise {
    ByType,
    BySeverity,
    BySite,
}

/// Everything the report wizard lets the user choose.
// Note: Java has nested classes; Report.Options is module-level Options here. Java's implicit
// no-argument constructor is Default, whose field defaults are the initialisers the original declares.
pub struct Options {
    pub html: bool,
    pub base64: bool,
    pub background: bool,
    pub remediation: bool,
    pub references: bool,
    pub detail: bool,
    pub classifications: bool,
    pub requests: Messages,
    pub responses: Messages,
    pub request_limit: i32,
    pub response_limit: i32,
    // 0: no limit
    // null: every type
    pub types: Option<HashSet<String>>,
    pub false_positives: bool,
    pub title: String,
    pub organise: Organise,
    pub contents_levels: i32,
    pub summary_table: bool,
    pub summary_chart: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            html: true,
            base64: true,
            background: true,
            remediation: true,
            references: true,
            detail: true,
            classifications: true,
            requests: Messages::Extract,
            responses: Messages::Extract,
            request_limit: 0,
            response_limit: 0,
            types: None,
            false_positives: false,
            title: "Open Suite Scanner Report".to_string(),
            organise: Organise::ByType,
            contents_levels: 2,
            summary_table: true,
            summary_chart: true,
        }
    }
}

// Note: Java's `body.trim().split("\\R\\s*\\R")` compiles the pattern on each call; the regex
// crate wants a compiled Regex, so it is built once. \R is spelled as the alternation Java documents.
static PARAGRAPH_BREAK: OnceLock<Regex> = OnceLock::new();

/// The issue report: a self-contained HTML file, and the same findings as XML.
// Note: Java's private Report() {} constructor has no Rust counterpart; the type has no state.
pub struct Report;

impl Report {
    /// The issues the options let through, most serious first.
    pub fn chosen<'a>(issues: &'a [Issue], o: &Options) -> Vec<&'a Issue> {
        let mut out: Vec<&Issue> = Vec::new();
        for i in issues {
            if i.false_positive() && !o.false_positives {
                continue;
            }
            if let Some(types) = &o.types {
                // Note: HashSet.contains(null) is false in Java; a title is Option in Rust.
                let keep = match i.title() {
                    Some(title) => types.contains(title),
                    None => false,
                };
                if !keep {
                    continue;
                }
            }
            out.push(i);
        }
        // Note: Comparator.comparingInt(...).thenComparing(...) is evaluated lazily, as here.
        out.sort_by(|a, b| match Self::order(a).cmp(&Self::order(b)) {
            std::cmp::Ordering::Equal => a
                .title()
                // Note: Java's thenComparing(Issue::title) throws on a null title; unwrap mirrors it.
                .unwrap()
                .cmp(b.title().unwrap()),
            other => other,
        });
        out
    }

    fn order(i: &Issue) -> i32 {
        // Note: Java's enum ordinal() is the declaration index; a field-less enum casts to it.
        if i.false_positive() {
            99
        } else {
            i.severity().unwrap() as i32 * 3 + i.confidence().unwrap() as i32
        }
    }

    const SEV: [&'static str; 5] = ["High", "Medium", "Low", "Information", "False positive"];
    const SEV_COLOUR: [&'static str; 5] = ["#D51F3D", "#FF6633", "#26649D", "#B0AFAF", "#C9CDD2"];
    const CONF: [&'static str; 3] = ["Certain", "Firm", "Tentative"];

    fn sev_index(i: &Issue) -> usize {
        if i.false_positive() {
            4
        } else {
            i.severity().unwrap() as usize
        }
    }

    pub fn esc(s: &str) -> String {
        // Note: Java's `s == null` guard returns ""; an &str cannot be null, and the one
        // null-capable caller (a null title used as a group key) keeps an empty key instead.
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    /// esc() for XML 1.0 output: also drops characters the format forbids (C0 controls other than tab, CR, LF; U+FFFE/U+FFFF; unpaired surrogates).
    pub fn xml_esc(s: &str) -> String {
        Self::strip_invalid_xml(&Self::esc(s))
    }

    pub fn strip_invalid_xml(s: &str) -> String {
        // Note: Java walks UTF-16 code units and keeps a well-formed surrogate pair while
        // dropping an unpaired one; Rust chars are scalar values, so no surrogate can occur and
        // those two branches never fire. The XML 1.0 character test is otherwise identical.
        let mut out = String::new();
        let mut dropping = false;
        for (k, c) in s.char_indices() {
            let ok = (c as u32) >= 0x20 && c != '\u{FFFE}' && c != '\u{FFFF}'
                || c == '\t'
                || c == '\n'
                || c == '\r';
            if !ok {
                if !dropping {
                    out.push_str(&s[..k]);
                    dropping = true;
                }
            } else if dropping {
                out.push(c);
            }
        }
        if dropping {
            out
        } else {
            s.to_string()
        }
    }

    fn site_of(i: &Issue) -> String {
        match i.service() {
            Some(service) => service.url(),
            // Note: Java's `i.host() == null ? "" : i.host()`; Issue.host() is "" when there is
            // no service, which is the same text the null arm renders.
            None => i.host().to_string(),
        }
    }

    /// The top-level heading an issue goes under, by the chosen organisation.
    fn group_of(i: &Issue, o: &Options) -> String {
        match o.organise {
            // Note: Java's LinkedHashMap accepts a null title as a key, which esc() renders as
            // ""; an empty key groups the same findings and renders identically.
            Organise::ByType => i.title().unwrap_or("").to_string(),
            Organise::BySeverity => Self::SEV[Self::sev_index(i)].to_string(),
            Organise::BySite => Self::site_of(i),
        }
    }

    fn entry_title(i: &Issue, o: &Options) -> String {
        // Note: Java string concatenation renders a null title as "null".
        let title = i.title().unwrap_or("null");
        let where_ = format!(
            "{}{}{}",
            Self::site_of(i),
            i.path(),
            match i.param() {
                Some(param) if !java_is_blank(param) => format!(" [{}]", param),
                _ => String::new(),
            }
        );
        if o.organise == Organise::ByType {
            where_
        } else {
            format!(
                "{} {}",
                title,
                if o.organise == Organise::BySite {
                    i.path().to_string()
                } else {
                    where_
                }
            )
        }
    }

    /// The Open Suite mark, drawn in the page itself so the report stays one file.
    const LOGO: &'static str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 2 16 11\" width=\"54\" height=\"37\" aria-hidden=\"true\"><defs><mask id=\"osp\"><rect width=\"16\" height=\"16\" fill=\"#fff\"/><g transform=\"translate(8.45 8.75) scale(.84) translate(-8.5 -8.35)\" stroke=\"#000\" stroke-width=\"1.45\" stroke-linecap=\"round\" stroke-linejoin=\"round\" fill=\"none\"><path d=\"M5.4 6.2l2.6 2.1-2.6 2.1\"/><path d=\"M9 10.5h2.6\"/></g></mask></defs><path d=\"M4.406 3.342A5.53 5.53 0 0 1 8 2c2.69 0 4.923 2 5.166 4.579C14.758 6.804 16 8.137 16 9.773 16 11.569 14.502 13 12.687 13H3.781C1.708 13 0 11.366 0 9.318c0-1.763 1.266-3.223 2.942-3.593.143-.863.698-1.723 1.464-2.383\" fill=\"#26639C\" mask=\"url(#osp)\"/></svg>";

    pub fn html(all: &[Issue], o: &Options) -> String {
        let issues = Self::chosen(all, o);
        // Note: Java's LinkedHashMap keeps insertion order; a Vec of pairs does the same with
        // computeIfAbsent's lookup-and-append.
        let mut groups: Vec<(String, Vec<&Issue>)> = Vec::new();
        for &i in &issues {
            let key = Self::group_of(i, o);
            match groups.iter().position(|(k, _)| *k == key) {
                Some(at) => groups[at].1.push(i),
                None => groups.push((key, vec![i])),
            }
        }

        let mut b = String::with_capacity(64 * 1024);
        b.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<title>");
        b.push_str(&Self::esc(&o.title));
        b.push_str("</title>\n<style>\n");
        b.push_str("body{font:14px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c2733;margin:0;background:#fff}\n");
        b.push_str(".page{max-width:1100px;margin:0 auto;padding:10px 40px 60px}\n");
        b.push_str(".top{text-align:center;padding:34px 0 22px;border-bottom:2px solid #26639C}\n");
        b.push_str(".brand{display:inline-flex;align-items:center;gap:10px;font-size:30px;font-weight:700;letter-spacing:-.5px;color:#414143}.brand span{color:#26639C}\n");
        b.push_str(".top h1{margin:14px 0 0;font-size:24px;color:#414143}.top p{margin:6px 0 0;color:#5b6877}\n");
        b.push_str("table.m,table.chart{margin:14px auto}\n");
        b.push_str("h1.s{font-size:22px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid #dde3ea;color:#414143}\n");
        b.push_str("h2{font-size:19px;margin:30px 0 8px}h3{font-size:16px;margin:24px 0 6px}h4{font-size:14px;margin:18px 0 6px;color:#0B0B1E}\n");
        b.push_str("table.m{border-collapse:collapse}table.m th,table.m td{padding:6px 14px;text-align:center;border:1px solid #dde3ea}table.m th{background:#f3f5f8;font-weight:600}\n");
        b.push_str("table.m td.l,table.m th.l{text-align:left}\n");
        b.push_str(".b{display:inline-block;min-width:34px;padding:2px 8px;border-radius:3px;color:#fff;font-weight:600}\n");
        b.push_str(".bar{height:18px;border-radius:2px;display:inline-block;vertical-align:middle}.chart td{padding:4px 10px 4px 0}\n");
        b.push_str("table.k{border-collapse:collapse}table.k td{padding:3px 18px 3px 0;vertical-align:top}table.k td:first-child{color:#5b6877}\n");
        b.push_str("ul.toc{list-style:none;padding-left:0}ul.toc ul{list-style:none;padding-left:22px}ul.toc a{color:#1c2733;text-decoration:none}ul.toc a:hover{text-decoration:underline}\n");
        b.push_str("pre{background:#f6f8fa;border:1px solid #dde3ea;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-all;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace}\n");
        b.push_str("mark{background:#FFD9A8;color:inherit;padding:1px 0}.snip{color:#8a94a0}.rule{border-top:1px solid #dde3ea;margin:30px 0 0}\n");
        b.push_str(".nav{font-size:12px;float:right}.nav a{color:#26639C;margin-left:10px}a{color:#215789}\n");
        b.push_str("</style></head><body>\n");
        b.push_str("<div class=\"page\">\n<div class=\"top\"><div class=\"brand\">");
        b.push_str(Self::LOGO);
        b.push_str("<div>Open <span>Suite</span></div></div><h1>");
        b.push_str(&Self::esc(&o.title));
        b.push_str("</h1><p>Generated ");
        // Note: Java's SimpleDateFormat("d MMMM yyyy, HH:mm") in the default locale becomes its
        // chrono equivalent; %-d is the unpadded day of month and %B the full month name.
        b.push_str(&Self::esc(
            &chrono::Local::now().format("%-d %B %Y, %H:%M").to_string(),
        ));
        b.push_str(" &middot; ");
        b.push_str(&issues.len().to_string());
        b.push_str(if issues.len() == 1 {
            " issue"
        } else {
            " issues"
        });
        b.push_str("</p></div>\n");

        let mut grid = [[0i32; Self::CONF.len()]; Self::SEV.len()];
        for &i in &issues {
            grid[Self::sev_index(i)][i.confidence().unwrap() as usize] += 1;
        }
        let rows = if o.false_positives {
            Self::SEV.len()
        } else {
            Self::SEV.len() - 1
        };

        if o.summary_table || o.summary_chart {
            b.push_str("<h1 class=\"s\">Summary</h1>\n");
        }
        if o.summary_table {
            b.push_str("<p>The table below shows the numbers of issues identified in different categories. Issues are classified ");
            b.push_str("according to severity as High, Medium, Low or Information. This reflects the likely impact of each issue for a ");
            b.push_str("typical organisation. Issues are also classified according to confidence as Certain, Firm or Tentative. This ");
            b.push_str("reflects how reliable the technique was that identified the issue.</p>\n");
            b.push_str("<table class=\"m\"><tr><th></th><th></th><th colspan=\"3\">Confidence</th><th></th></tr>\n");
            b.push_str("<tr><th></th><th></th><th>Certain</th><th>Firm</th><th>Tentative</th><th>Total</th></tr>\n");
            for s in 0..rows {
                b.push_str("<tr>");
                if s == 0 {
                    b.push_str("<th rowspan=\"");
                    b.push_str(&rows.to_string());
                    b.push_str("\">Severity</th>");
                }
                b.push_str("<th class=\"l\">");
                b.push_str(Self::SEV[s]);
                b.push_str("</th>");
                let mut total = 0;
                for c in 0..Self::CONF.len() {
                    total += grid[s][c];
                    b.push_str("<td><span class=\"b\" style=\"background:");
                    b.push_str(Self::SEV_COLOUR[s]);
                    b.push_str(";opacity:");
                    b.push_str(if c == 0 {
                        "1"
                    } else if c == 1 {
                        ".8"
                    } else {
                        ".6"
                    });
                    b.push_str("\">");
                    b.push_str(&grid[s][c].to_string());
                    b.push_str("</span></td>");
                }
                b.push_str("<td><b>");
                b.push_str(&total.to_string());
                b.push_str("</b></td></tr>\n");
            }
            b.push_str("</table>\n");
        }
        if o.summary_chart {
            let mut max = 1;
            let mut totals = [0i32; Self::SEV.len()];
            for s in 0..rows {
                for c in 0..Self::CONF.len() {
                    totals[s] += grid[s][c];
                    max = std::cmp::max(max, totals[s]);
                }
            }
            b.push_str("<p>The chart below shows the aggregated numbers of issues identified in each category. Solid colour bars ");
            b.push_str("represent issues with a confidence level of Certain, and the bars fade as the confidence level falls.</p>\n<table class=\"chart\">\n");
            for s in 0..rows {
                b.push_str("<tr><td>");
                b.push_str(Self::SEV[s]);
                b.push_str("</td><td>");
                for c in 0..Self::CONF.len() {
                    let w = (600.0 * grid[s][c] as f64 / max as f64).round() as i32;
                    if w > 0 {
                        b.push_str("<span class=\"bar\" title=\"");
                        b.push_str(Self::CONF[c]);
                        b.push_str(": ");
                        b.push_str(&grid[s][c].to_string());
                        b.push_str("\" style=\"width:");
                        b.push_str(&w.to_string());
                        b.push_str("px;background:");
                        b.push_str(Self::SEV_COLOUR[s]);
                        b.push_str(";opacity:");
                        b.push_str(if c == 0 {
                            "1"
                        } else if c == 1 {
                            ".7"
                        } else {
                            ".45"
                        });
                        b.push_str("\"></span>");
                    }
                }
                b.push_str(" ");
                b.push_str(&totals[s].to_string());
                b.push_str("</td></tr>\n");
            }
            b.push_str("</table>\n");
        }

        if o.contents_levels > 0 {
            b.push_str("<h1 class=\"s\">Contents</h1>\n<ul class=\"toc\">\n");
            let mut g = 0;
            for (key, list) in &groups {
                g += 1;
                b.push_str("<li><a href=\"#g");
                b.push_str(&g.to_string());
                b.push_str("\">");
                b.push_str(&g.to_string());
                b.push_str(". ");
                b.push_str(&Self::esc(key));
                b.push_str("</a>");
                if o.contents_levels > 1 && (list.len() > 1 || o.organise != Organise::ByType) {
                    b.push_str("<ul>");
                    let mut n = 0;
                    for &i in list {
                        n += 1;
                        b.push_str("<li><a href=\"#g");
                        b.push_str(&g.to_string());
                        b.push_str("i");
                        b.push_str(&n.to_string());
                        b.push_str("\">");
                        b.push_str(&g.to_string());
                        b.push('.');
                        b.push_str(&n.to_string());
                        b.push_str(". ");
                        b.push_str(&Self::esc(&Self::entry_title(i, o)));
                        b.push_str("</a></li>");
                    }
                    b.push_str("</ul>");
                }
                b.push_str("</li>\n");
            }
            b.push_str("</ul>\n");
        }

        let mut g = 0;
        for (key, list) in &groups {
            g += 1;
            b.push_str("<div class=\"rule\"></div>\n<h2 id=\"g");
            b.push_str(&g.to_string());
            b.push_str("\">");
            b.push_str(&g.to_string());
            b.push_str(". ");
            b.push_str(&Self::esc(key));
            b.push_str("</h2>\n");
            let by_type = o.organise == Organise::ByType;
            if by_type {
                if list.len() > 1 {
                    b.push_str("<p>There are ");
                    b.push_str(&list.len().to_string());
                    b.push_str(" instances of this issue.</p>\n");
                }
                Self::common(&mut b, list[0], o);
            }
            let mut n = 0;
            for &i in list {
                n += 1;
                b.push_str("<h3 id=\"g");
                b.push_str(&g.to_string());
                b.push_str("i");
                b.push_str(&n.to_string());
                b.push_str("\"><span class=\"nav\">");
                let previous = if n > 1 {
                    format!("<a href=\"#g{}i{}\">Previous</a>", g, n - 1)
                } else {
                    String::new()
                };
                b.push_str(&previous);
                let next = if n < list.len() {
                    format!("<a href=\"#g{}i{}\">Next</a>", g, n + 1)
                } else {
                    String::new()
                };
                b.push_str(&next);
                b.push_str("</span>");
                b.push_str(&g.to_string());
                b.push('.');
                b.push_str(&n.to_string());
                b.push_str(". ");
                b.push_str(&Self::esc(&Self::entry_title(i, o)));
                b.push_str("</h3>\n");
                b.push_str("<h4>Summary</h4>\n<table class=\"k\">");
                b.push_str("<tr><td>Severity:</td><td><b style=\"color:");
                b.push_str(Self::SEV_COLOUR[Self::sev_index(i)]);
                b.push_str("\">");
                b.push_str(Self::SEV[Self::sev_index(i)]);
                b.push_str("</b></td></tr>");
                b.push_str("<tr><td>Confidence:</td><td><b>");
                b.push_str(i.confidence().unwrap().label());
                b.push_str("</b></td></tr>");
                b.push_str("<tr><td>Host:</td><td><b>");
                b.push_str(&Self::esc(&Self::site_of(i)));
                b.push_str("</b></td></tr>");
                b.push_str("<tr><td>Path:</td><td><b>");
                b.push_str(&Self::esc(i.path()));
                b.push_str("</b></td></tr>");
                match i.param() {
                    Some(param) if !java_is_blank(param) => {
                        b.push_str("<tr><td>Parameter:</td><td><b>");
                        b.push_str(&Self::esc(param));
                        b.push_str("</b></td></tr>");
                    }
                    _ => {}
                }
                if let Some(check) = i.check() {
                    b.push_str("<tr><td>Raised by:</td><td><b>custom check ");
                    b.push_str(&Self::esc(check));
                    b.push_str("</b></td></tr>");
                }
                b.push_str("</table>\n");
                if i.location_count() > 1 {
                    b.push_str("<h4>Affected locations (");
                    b.push_str(&i.location_count().to_string());
                    b.push_str(")</h4>\n<ul>");
                    for loc in i.locations() {
                        b.push_str("<li>");
                        b.push_str(&Self::site_of(i));
                        b.push_str(&Self::esc(&loc));
                        b.push_str("</li>");
                    }
                    b.push_str("</ul>\n");
                }
                if o.detail {
                    Self::text(&mut b, "Issue detail", Some(i.detail()));
                }
                if !by_type {
                    Self::common(&mut b, i, o);
                }
                Self::message(
                    &mut b,
                    "Request",
                    i.request(),
                    o.requests,
                    o.request_limit,
                    Some(if i.attack().is_empty() {
                        i.evidence()
                    } else {
                        i.attack()
                    }),
                );
                Self::message(
                    &mut b,
                    "Response",
                    i.response(),
                    o.responses,
                    o.response_limit,
                    Some(i.evidence()),
                );
            }
        }
        b.push_str("<div class=\"rule\"></div>\n<p style=\"color:#8a94a0;font-size:12px\">Report generated by Open Suite.</p>\n</div></body></html>\n");
        b
    }

    /// What is the same for every instance of a type: background, remediation, references, classifications.
    fn common(b: &mut String, i: &Issue, o: &Options) {
        if o.background {
            Self::text(b, "Issue background", Some(i.background()));
        }
        if o.remediation {
            Self::text(b, "Issue remediation", Some(i.remediation()));
        }
        if o.references {
            let refs = Classifications::references(Some(i));
            if !refs.is_empty() {
                b.push_str("<h4>References</h4>\n<ul>");
                for r in &refs {
                    b.push_str("<li>");
                    b.push_str(&Self::link(r, r));
                    b.push_str("</li>");
                }
                b.push_str("</ul>\n");
            }
        }
        if o.classifications {
            let cs = Classifications::of(Some(i));
            if !cs.is_empty() {
                b.push_str("<h4>Vulnerability classifications</h4>\n<ul>");
                for c in &cs {
                    b.push_str("<li>");
                    b.push_str(&Self::link(&c.label, &c.link));
                    b.push_str("</li>");
                }
                b.push_str("</ul>\n");
            }
        }
    }

    fn link(text: &str, to: &str) -> String {
        // Note: Java's `to == null` guard is unrepresentable for &str; every call site passes
        // a non-null link, and a null one would only take this same non-link branch.
        if !(to.starts_with("http://") || to.starts_with("https://")) {
            return Self::esc(text);
        }
        format!(
            "<a href=\"{}\">{}</a>",
            Self::esc(to),
            Self::esc(text)
        )
    }

    fn text(b: &mut String, title: &str, body: Option<&str>) {
        let Some(body) = body else {
            return;
        };
        if java_is_blank(body) {
            return;
        }
        b.push_str("<h4>");
        b.push_str(title);
        b.push_str("</h4>\n");
        let re = PARAGRAPH_BREAK.get_or_init(|| {
            Regex::new(r"(?:\r\n|[\n\x0B\x0C\r\u{85}\u{2028}\u{2029}])[ \t\n\x0B\x0C\r]*(?:\r\n|[\n\x0B\x0C\r\u{85}\u{2028}\u{2029}])")
                .unwrap()
        });
        for para in re.split(java_trim(body)) {
            b.push_str("<p>");
            b.push_str(&Self::esc(java_trim(para)).replace('\n', "<br>"));
            b.push_str("</p>\n");
        }
    }

    fn message(
        b: &mut String,
        title: &str,
        m: Option<&HttpMessage>,
        how: Messages,
        limit: i32,
        mark: Option<&str>,
    ) {
        let Some(m) = m else {
            return;
        };
        if how == Messages::None {
            return;
        }
        // Note: new String(m.raw(), ISO_8859_1) is the same byte-to-code-point mapping as
        // core::bytes::str.
        let s = latin1_str(Some(m.raw()));
        if s.is_empty() {
            return;
        }
        b.push_str("<h4>");
        b.push_str(title);
        b.push_str("</h4>\n<pre>");
        b.push_str(&if how == Messages::Full {
            Self::full(&s, mark, limit)
        } else {
            Self::extract(&s, mark, limit)
        });
        b.push_str("</pre>\n");
    }

    const SNIP: &'static str = "<span class=\"snip\">\n...[SNIP]...\n</span>";

    /// The whole message, cut at the limit, with the relevant part marked.
    pub fn full(s: &str, mark: Option<&str>, limit: i32) -> String {
        // Note: Java's String.length() and substring() count UTF-16 code units; Rust counts
        // scalar values, so the limit and the cut are made in chars here.
        let cut = limit > 0 && s.chars().count() > limit as usize;
        if cut {
            let head: String = s.chars().take(limit as usize).collect();
            format!("{}{}", Self::marked(&head, mark), Self::SNIP)
        } else {
            Self::marked(s, mark)
        }
    }

    /// The relevant extract: the headers, then only the part of the body around
    /// what the finding points at. With nothing to point at, the start of the body.
    pub fn extract(s: &str, mark: Option<&str>, limit: i32) -> String {
        let head_end = s.find("\r\n\r\n");
        let (head, body) = match head_end {
            Some(at) => (&s[..at + 4], &s[at + 4..]),
            None => (s, ""),
        };
        let mut out = Self::marked(head, mark);
        let budget: usize = if limit > 0 {
            std::cmp::max(0, limit - head.chars().count() as i32) as usize
        } else {
            usize::MAX
        };
        if body.is_empty() || budget == 0 {
            return out;
        }
        let chars: Vec<char> = body.chars().collect();
        let at = match mark {
            // Note: Java's `mark == null || mark.isEmpty()`; an empty mark always means "none".
            None => None,
            Some(m) if m.is_empty() => None,
            Some(m) => body.find(m).map(|byte| body[..byte].chars().count()),
        };
        let around = 240;
        let at = match at {
            None => {
                let take = std::cmp::min(std::cmp::min(chars.len(), 600), budget);
                out.push_str(&Self::esc(&chars[..take].iter().collect::<String>()));
                if take < chars.len() {
                    out.push_str(Self::SNIP);
                }
                return out;
            }
            Some(at) => at,
        };
        let mark_len = mark.unwrap().chars().count();
        let from = at.saturating_sub(around);
        let mut to = at + mark_len + around;
        if to - from > budget {
            to = std::cmp::max(at + std::cmp::min(mark_len, budget), from + budget);
        }
        to = std::cmp::min(to, chars.len());
        if from > 0 {
            out.push_str(Self::SNIP);
        }
        out.push_str(&Self::marked(
            &chars[from..to].iter().collect::<String>(),
            mark,
        ));
        if to < chars.len() {
            out.push_str(Self::SNIP);
        }
        out
    }

    /// Escaped text with every occurrence of `mark` wrapped as the relevant part.
    pub fn marked(s: &str, mark: Option<&str>) -> String {
        let mark = match mark {
            None => return Self::esc(s),
            Some(m) if java_is_blank(m) => return Self::esc(s),
            Some(m) => m,
        };
        let mut out = String::with_capacity(s.len() + 64);
        let mut from = 0;
        loop {
            match s[from..].find(mark) {
                None => break,
                Some(k) => {
                    let at = from + k;
                    out.push_str(&Self::esc(&s[from..at]));
                    out.push_str("<mark>");
                    out.push_str(&Self::esc(mark));
                    out.push_str("</mark>");
                    from = at + mark.len();
                }
            }
        }
        out.push_str(&Self::esc(&s[from..]));
        out
    }

    /// Issue data as XML, with requests and responses, Base64-encoded when asked.
    pub fn xml(all: &[Issue], o: &Options) -> String {
        let mut b = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<issues exportTime=\"");
        // Note: java.time.Instant.now().toString() is the UTC ISO-8601 instant with 0, 3, 6 or
        // 9 fractional digits; AutoSi and the trailing Z give the same text.
        b.push_str(&Self::esc(
            &Utc::now().to_rfc3339_opts(SecondsFormat::AutoSi, true),
        ));
        b.push_str("\">\n");
        for &i in &Self::chosen(all, o) {
            b.push_str("  <issue>\n");
            Self::el(&mut b, "name", i.title());
            Self::el(&mut b, "host", Some(&Self::site_of(i)));
            Self::el(&mut b, "path", Some(i.path()));
            Self::el(&mut b, "parameter", i.param());
            if let Some(check) = i.check() {
                Self::el(&mut b, "raisedBy", Some(&format!("custom check {}", check)));
            }
            Self::el(&mut b, "severity", Some(Self::SEV[Self::sev_index(i)]));
            Self::el(&mut b, "confidence", Some(i.confidence().unwrap().label()));
            if i.location_count() > 1 {
                b.push_str("    <locations>\n");
                for loc in i.locations() {
                    b.push_str("  ");
                    b.push_str(&Self::tag("location", &loc));
                }
                b.push_str("    </locations>\n");
            }
            if o.background {
                Self::el(&mut b, "issueBackground", Some(i.background()));
            }
            if o.remediation {
                Self::el(&mut b, "remediationBackground", Some(i.remediation()));
            }
            if o.detail {
                Self::el(&mut b, "issueDetail", Some(i.detail()));
            }
            if o.references {
                Self::el(
                    &mut b,
                    "references",
                    Some(&Classifications::references(Some(i)).join("\n")),
                );
            }
            if o.classifications {
                let mut c = String::new();
                for e in Classifications::of(Some(i)) {
                    c.push_str(&e.label);
                    c.push('\n');
                }
                Self::el(&mut b, "vulnerabilityClassifications", Some(java_trim(&c)));
            }
            Self::el(&mut b, "evidence", Some(i.evidence()));
            if o.requests != Messages::None && i.request().is_some()
                || o.responses != Messages::None && i.response().is_some()
            {
                b.push_str("    <requestresponse>\n");
                if o.requests != Messages::None {
                    if let Some(request) = i.request() {
                        Self::raw(&mut b, "request", request.raw(), o.request_limit, o.base64);
                    }
                }
                if o.responses != Messages::None {
                    if let Some(response) = i.response() {
                        Self::raw(
                            &mut b,
                            "response",
                            response.raw(),
                            o.response_limit,
                            o.base64,
                        );
                    }
                }
                b.push_str("    </requestresponse>\n");
            }
            b.push_str("  </issue>\n");
        }
        b.push_str("</issues>\n");
        b
    }

    fn raw(b: &mut String, tag: &str, bytes: &[u8], limit: i32, base64: bool) {
        // Note: Arrays.copyOf(bytes, limit) is the same truncation as this slice.
        let bytes = if limit > 0 && bytes.len() > limit as usize {
            &bytes[..limit as usize]
        } else {
            bytes
        };
        b.push_str("      <");
        b.push_str(tag);
        b.push_str(" base64=\"");
        b.push_str(if base64 { "true" } else { "false" });
        b.push_str("\">");
        if base64 {
            b.push_str(&BASE64.encode(bytes));
        } else {
            // Note: new String(bytes, ISO_8859_1) is the same byte-to-code-point mapping.
            b.push_str(&Self::xml_esc(&latin1_str(Some(bytes))));
        }
        b.push_str("</");
        b.push_str(tag);
        b.push_str(">\n");
    }

    fn el(b: &mut String, tag: &str, value: Option<&str>) {
        match value {
            Some(value) if !java_is_blank(value) => b.push_str(&Self::tag(tag, value)),
            _ => {}
        }
    }

    fn tag(tag: &str, value: &str) -> String {
        format!("    <{}>{}</{}>\n", tag, Self::xml_esc(value), tag)
    }
}

// Note: Java String.isBlank uses Character.isWhitespace (Unicode Zs/Zl/Zp minus
// no-break spaces, plus U+0009..U+000D and U+001C..U+001F), not Rust's Unicode
// White_Space; mirror it for exact isBlank parity.
fn java_is_blank(s: &str) -> bool {
    s.chars().all(java_is_whitespace)
}

// Note: Character.isWhitespace differs from char::is_whitespace for NEL,
// NBSP, FIGURE SPACE, NARROW NO-BREAK SPACE and U+001C..U+001F.
fn java_is_whitespace(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\u{0085}' | '\u{00A0}' | '\u{2007}' | '\u{202F}'))
        || matches!(c, '\u{001C}'..='\u{001F}')
}

// Note: Java String.trim strips only code units <= U+0020, not Unicode whitespace.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| (c as u32) <= 0x20)
}
