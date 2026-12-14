use url::Url;

use rustsuite_core::target::link_finder::LinkFinder;

/// Tests the link extraction behind the live passive crawl.

#[test]
fn href_src_and_action_values_are_resolved_against_the_page() {
    let l = LinkFinder::links(
        Some("http://example.com/a/page.html"),
        Some(r#"<a href="/x">x</a><img src='img/y.png'><form action=../post><script src=//cdn.example.net/s.js></script>"#),
    );
    let expected = vec![
        "http://example.com/x",
        "http://example.com/a/img/y.png",
        "http://example.com/post",
        "http://cdn.example.net/s.js",
    ];
    // Note: Rust assert! preserves Expect.equal's comparison and exact failure message.
    assert!(
        l == expected,
        "resolved links in document order: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        l.join(", ")
    );
}

#[test]
fn fragments_are_dropped_and_repeats_collapse() {
    let l = LinkFinder::links(
        Some("https://example.com/"),
        Some(r#"<a href='/a#top'></a><a href="/a"></a><a href='#here'></a>"#),
    );
    let expected = vec!["https://example.com/a"];
    assert!(
        l == expected,
        "one link: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        l.join(", ")
    );
}

#[test]
fn non_web_schemes_are_ignored() {
    let l = LinkFinder::links(
        Some("http://example.com/"),
        Some(r#"<a href='javascript:void(0)'></a><a href='mailto:a@example.com'></a><img src='data:image/png;base64,AAAA'><a href='ftp://example.com/f'></a>"#),
    );
    // Note: Rust assert! preserves Expect.isTrue's condition and exact failure message.
    assert!(l.is_empty(), "expected nothing kept");
}

#[test]
fn queries_are_kept_entities_decoded_and_default_ports_omitted() {
    let l = LinkFinder::links(
        Some("http://example.com:80/"),
        Some(r#"<a href='/s?q=1&amp;id=2'></a><a href='http://EXAMPLE.com:8080/z'></a>"#),
    );
    let expected = vec!["http://example.com/s?q=1&id=2", "http://example.com:8080/z"];
    assert!(
        l == expected,
        "normalised: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        l.join(", ")
    );
}

#[test]
fn a_link_that_is_only_a_query_keeps_the_pages_path() {
    let l = LinkFinder::links(
        Some("http://example.com/products"),
        Some(r#"<a href="?page=2">2</a>"#),
    );
    let expected = vec!["http://example.com/products?page=2"];
    assert!(
        l == expected,
        "the page's path with the new query: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        l.join(", ")
    );
    let q = LinkFinder::links(
        Some("http://example.com/products?sort=asc"),
        Some(r#"<a href='?page=3'>3</a>"#),
    );
    let expected = vec!["http://example.com/products?page=3"];
    assert!(
        q == expected,
        "the page's own query is replaced: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        q.join(", ")
    );
}

#[test]
fn a_query_only_reference_resolves_as_rfc_3986_section_5_4_1_gives_it() {
    let base = Url::parse("http://a/b/c/d;p?q").unwrap();
    let actual = LinkFinder::resolve(&base, "?y");
    assert!(
        actual.as_deref() == Some("http://a/b/c/d;p?y"),
        "?y: expected <http://a/b/c/d;p?y> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = LinkFinder::resolve(&base, "g?y");
    assert!(
        actual.as_deref() == Some("http://a/b/c/g?y"),
        "g?y: expected <http://a/b/c/g?y> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
}

#[test]
fn an_attribute_name_inside_another_word_is_not_a_link() {
    let l = LinkFinder::links(
        Some("http://example.com/"),
        Some(r#"<div data-nosrc="/no" xhref='/no2'><a href='/yes'></a></div>"#),
    );
    let expected = vec!["http://example.com/yes"];
    assert!(
        l == expected,
        "only the real attribute: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        l.join(", ")
    );
}

#[test]
fn path_on_gives_the_path_only_for_the_same_origin() {
    let actual = LinkFinder::path_on(Some("http://example.com"), Some("http://example.com/a?b=1"));
    assert!(
        actual.as_deref() == Some("/a?b=1"),
        "same site: expected </a?b=1> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = LinkFinder::path_on(
        Some("http://example.com"),
        Some("http://example.com.evil.net/a"),
    );
    assert!(
        actual.is_none(),
        "prefix of another host: expected <null> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = LinkFinder::path_on(Some("http://example.com"), Some("https://example.com/a"));
    assert!(
        actual.is_none(),
        "other scheme: expected <null> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
    let actual = LinkFinder::path_on(Some("http://example.com"), Some("http://example.com:8080/a"));
    assert!(
        actual.is_none(),
        "other port: expected <null> but was <{}>",
        actual.as_deref().unwrap_or("null")
    );
}

#[test]
fn a_link_broken_over_two_lines_is_still_one_link() {
    let l = LinkFinder::links(
        Some("http://example.com/products"),
        Some("<a href=\"/offers/spring\n?page=2\">x</a><a href='/a\t/b'>y</a>"),
    );
    let expected = vec![
        "http://example.com/offers/spring?page=2",
        "http://example.com/a/b",
    ];
    assert!(
        l == expected,
        "the line break and the tab are not part of either URL: expected <[{}]> but was <[{}]>",
        expected.join(", "),
        l.join(", ")
    );
}

#[test]
fn bad_input_gives_no_links() {
    assert!(
        LinkFinder::links(None, Some("<a href='/x'>")).is_empty(),
        "expected no base"
    );
    assert!(
        LinkFinder::links(Some("http://example.com/"), None).is_empty(),
        "expected no body"
    );
    assert!(
        LinkFinder::links(Some("http://example.com/"), Some("<a href='http://[bad'>")).is_empty(),
        "expected unparseable"
    );
}
