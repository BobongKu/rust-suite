use rustsuite_core::proxy::start_page::StartPage;

/// The page at http://opensuite/: the built-in browser's start page and the place the CA certificate is fetched from.

#[test]
fn it_is_a_banner_four_columns_that_each_lead_somewhere_and_the_certificate_at_the_foot() {
    let html = StartPage::html(8085, "x");
    // Note: Rust assert! preserves Expect.isTrue / Expect.equal conditions and exact failure messages.
    assert!(
        html.contains("<h1>Open Suite, <span>open source.</span></h1>"),
        "expected the name in the banner"
    );
    let cols = html.split("<h2>").count() - 1;
    assert!(
        cols == 4,
        "four columns: expected <4> but was <{}>",
        cols
    );
    let buttons = html.split("class=\"btn\"").count() - 1;
    assert!(
        buttons == 5,
        "one button in the banner and one in each column: expected <5> but was <{}>",
        buttons
    );
    assert!(
        html.contains("href=\"/cert/download\""),
        "expected the certificate link other browsers use"
    );
    assert!(
        !html.contains("<form") && !html.contains("<input") && !html.contains("<script"),
        "expected nothing to fill in or run"
    );
}

#[test]
fn it_loads_nothing_from_anywhere_else() {
    let html = StartPage::html(8080, "x");
    assert!(
        !html.contains("src=\"http") && !html.contains("url(http") && !html.contains("<link"),
        "expected no outside image, script, style or font: opening it adds nothing to the proxy history"
    );
}
