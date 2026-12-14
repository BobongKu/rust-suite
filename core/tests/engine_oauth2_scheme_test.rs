use rustsuite_core::engine::o_auth2_scheme::OAuth2Scheme;
use rustsuite_core::spider::cdp::JsonValue;

fn find(json: &str) -> Option<OAuth2Scheme> {
    let v = JsonValue::parse(json).unwrap();
    OAuth2Scheme::find(Some(&v))
}

#[test]
fn finds_the_openapi_3_client_credentials_flow() {
    let s = find(
        "{\"components\":{\"securitySchemes\":{\"o\":{\"type\":\"oauth2\",\"flows\":{\"clientCredentials\":\
         {\"tokenUrl\":\"https://auth.test/token\",\"scopes\":{\"read\":\"r\",\"write\":\"w\"}}}}}}}",
    );
    let s = s.expect("found");
    assert_eq!(s.token_url, "https://auth.test/token", "token url");
    assert_eq!(s.scopes, vec!["read", "write"], "scopes");
}

#[test]
fn finds_the_swagger_2_application_flow() {
    let s = find(
        "{\"securityDefinitions\":{\"o\":{\"type\":\"oauth2\",\"flow\":\"application\",\
         \"tokenUrl\":\"https://auth.test/t\",\"scopes\":{\"x\":\"x\"}}}}",
    );
    let s = s.expect("found");
    assert_eq!(s.token_url, "https://auth.test/t", "token url");
    assert_eq!(s.scopes, vec!["x"], "scopes");
}

#[test]
fn ignores_a_scheme_with_only_an_authorization_code_flow() {
    assert!(
        find(
            "{\"components\":{\"securitySchemes\":{\"o\":{\"type\":\"oauth2\",\"flows\":{\"authorizationCode\":\
             {\"authorizationUrl\":\"https://a/auth\",\"tokenUrl\":\"https://a/t\",\"scopes\":{}}}}}}}"
        )
        .is_none(),
        "not client credentials"
    );
}

#[test]
fn returns_none_when_there_are_no_security_schemes_or_they_are_malformed() {
    assert!(find("{\"paths\":{}}").is_none(), "none");
    assert!(
        find("{\"components\":{\"securitySchemes\":[1,2]}}").is_none(),
        "array"
    );
    assert!(
        find(
            "{\"components\":{\"securitySchemes\":{\"o\":{\"type\":\"oauth2\",\"flows\":{\"clientCredentials\":\"x\"}}}}}"
        )
        .is_none(),
        "flow not an object"
    );
}

#[test]
fn a_relative_token_url_is_made_whole_from_the_base_url_and_an_absolute_one_is_left_alone() {
    let rel = OAuth2Scheme {
        token_url: "/oauth/token".to_string(),
        scopes: Vec::new(),
    };
    assert_eq!(
        rel.resolved_against(Some("https://api.test/v1")).token_url,
        "https://api.test/oauth/token",
        "root-relative"
    );
    assert_eq!(
        OAuth2Scheme {
            token_url: "oauth/token".to_string(),
            scopes: Vec::new(),
        }
        .resolved_against(Some("https://api.test/v1"))
        .token_url,
        "https://api.test/v1/oauth/token",
        "path-relative"
    );
    assert_eq!(
        OAuth2Scheme {
            token_url: "https://auth.test/t".to_string(),
            scopes: Vec::new(),
        }
        .resolved_against(Some("https://api.test"))
        .token_url,
        "https://auth.test/t",
        "absolute"
    );
    assert_eq!(
        rel.resolved_against(Some("")).token_url,
        "/oauth/token",
        "no base: unchanged"
    );
}

#[test]
fn a_flow_without_scopes_gives_an_empty_list() {
    let s = find(
        "{\"components\":{\"securitySchemes\":{\"o\":{\"type\":\"oauth2\",\"flows\":{\"clientCredentials\":\
         {\"tokenUrl\":\"https://auth.test/token\"}}}}}}",
    );
    let s = s.expect("found");
    assert!(s.scopes.is_empty(), "no scopes");
}
