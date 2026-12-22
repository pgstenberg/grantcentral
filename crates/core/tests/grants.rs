//! Request-shape tests against a mock server, for grants and token usages the
//! end-to-end provider (e2e/) does not offer: JWT and SAML bearer grants,
//! client_secret_jwt, password, RFC 6750 body/query tokens, and DPoP nonces at
//! a resource server.

use grantcentral_core::report::{RunReport, Severity, StepStatus};
use grantcentral_core::{Project, RunOptions, jose};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const ISSUER: &str = "https://as.example";

fn token_response() -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("cache-control", "no-store")
        .set_body_json(json!({ "access_token": "at-1", "token_type": "Bearer", "expires_in": 60 }))
}

/// Writes a one-flow project into a temp dir and runs it.
async fn run(flow: &str, files: &[(&str, &str)]) -> (RunReport, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("gc-it-{}", grantcentral_core::random_b64(6)));
    std::fs::create_dir_all(dir.join("flows")).unwrap();
    std::fs::write(dir.join("flows/f.toml"), flow).unwrap();
    for (name, content) in files {
        std::fs::write(dir.join(name), content).unwrap();
    }
    let project = Project::open(&dir).unwrap();
    let mut h = grantcentral_core::start_run(project, "flows/f.toml".into(), RunOptions { vars: BTreeMap::new(), ..Default::default() });
    while h.events.recv().await.is_some() {}
    (h.task.await.unwrap(), dir)
}

fn form(req: &Request) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&req.body).into_owned().collect()
}

fn assert_passed(r: &RunReport) {
    assert!(r.passed, "{}", serde_json::to_string_pretty(r).unwrap());
}

#[tokio::test]
async fn jwt_bearer_grant_with_client_secret_jwt() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(path("/token")).respond_with(token_response()).mount(&server).await;
    let key = jose::generate("ES256").unwrap();
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"
client_secret = "a-long-shared-secret-for-hs256-0123456789"
auth_method = "client_secret_jwt"
signing_key = "key.json"
endpoints = {{ token_endpoint = "{}/token" }}

[[steps]]
type = "token"
grant_type = "jwt_bearer"
assertion_claims = {{ sub = "user-1" }}
scope = "read"
"#,
        server.uri()
    );
    let (r, _) = run(&flow, &[("key.json", &serde_json::to_string(&key).unwrap())]).await;
    assert_passed(&r);
    let reqs = server.received_requests().await.unwrap();
    let f = form(&reqs[0]);
    assert_eq!(f["grant_type"], "urn:ietf:params:oauth:grant-type:jwt-bearer");
    assert_eq!(f["scope"], "read");
    // RFC 7523 §3: the grant assertion is signed by the client key...
    let jwks = json!({ "keys": [jose::public(&key).unwrap()] });
    let (_, claims) = jose::verify(&f["assertion"], Some(&jwks), None).unwrap();
    assert_eq!((claims["iss"].as_str(), claims["sub"].as_str(), claims["aud"].as_str()), (Some("c1"), Some("user-1"), Some(ISSUER)));
    // ...and client authentication is an HS256 assertion with aud = issuer (RFC 7523bis).
    assert_eq!(f["client_assertion_type"], "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    let (h, ca) = jose::verify(&f["client_assertion"], None, Some("a-long-shared-secret-for-hs256-0123456789")).unwrap();
    assert_eq!(h["alg"], "HS256");
    assert_eq!(ca["aud"], ISSUER);
    assert_eq!(ca["sub"], "c1");
}

#[tokio::test]
async fn saml2_bearer_assertion_is_base64url_encoded() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(path("/token")).respond_with(token_response()).mount(&server).await;
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"
client_secret = "s3cret"
endpoints = {{ token_endpoint = "{}/token" }}

[[steps]]
type = "token"
grant_type = "saml2_bearer"
assertion = "<saml:Assertion ID='x'>…</saml:Assertion>"
"#,
        server.uri()
    );
    let (r, _) = run(&flow, &[]).await;
    assert_passed(&r);
    let reqs = server.received_requests().await.unwrap();
    let f = form(&reqs[0]);
    assert_eq!(f["grant_type"], "urn:ietf:params:oauth:grant-type:saml2-bearer");
    let decoded = base64_url_decode(&f["assertion"]);
    assert!(decoded.starts_with("<saml:Assertion"), "{decoded}");
    // client_secret_basic by default, credentials form-urlencoded first (RFC 6749 §2.3.1).
    let auth = reqs[0].headers.get("authorization").unwrap().to_str().unwrap();
    assert_eq!(auth, "Basic YzE6czNjcmV0");
}

fn base64_url_decode(s: &str) -> String {
    use base64::Engine as _;
    String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()).unwrap()
}

#[tokio::test]
async fn password_grant_and_token_response_checks() {
    let server = MockServer::start().await;
    // No Cache-Control: no-store, and a DPoP-less "Bearer" token while DPoP was requested.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "access_token": "at", "token_type": "Bearer" })))
        .mount(&server)
        .await;
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"
dpop = true
endpoints = {{ token_endpoint = "{}/token" }}

[[steps]]
type = "token"
grant_type = "password"
username = "alice"
password = "pw"
"#,
        server.uri()
    );
    let (r, _) = run(&flow, &[]).await;
    let step = &r.steps[0];
    assert_eq!(step.status, StepStatus::Failed);
    let failed = |name: &str| step.checks.iter().find(|c| c.name == name && !c.passed).map(|c| c.severity);
    assert_eq!(failed("token_type is DPoP"), Some(Severity::Error));
    assert_eq!(failed("Cache-Control: no-store"), Some(Severity::Warning));
    assert_eq!(failed("password grant avoided"), Some(Severity::Warning));
    let reqs = server.received_requests().await.unwrap();
    assert!(reqs[0].headers.contains_key("dpop"), "token request carries a DPoP proof");
    assert_eq!(form(&reqs[0])["client_id"], "c1", "public client sends client_id");
}

#[tokio::test]
async fn bearer_token_in_body_and_query() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(path("/token")).respond_with(token_response()).mount(&server).await;
    Mock::given(path("/res")).respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))).mount(&server).await;
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"
client_secret = "s"
endpoints = {{ token_endpoint = "{0}/token" }}

[[steps]]
type = "token"
grant_type = "client_credentials"

[[steps]]
type = "request"
url = "{0}/res"
auth = "bearer_body"
assert = ["body.ok"]

[[steps]]
type = "request"
url = "{0}/res?x=1"
auth = "bearer_query"
"#,
        server.uri()
    );
    let (r, _) = run(&flow, &[]).await;
    assert_passed(&r);
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs[1].method.as_str(), "POST", "RFC 6750 §2.2 uses a form-encoded POST");
    assert_eq!(form(&reqs[1])["access_token"], "at-1");
    assert!(reqs[2].url.query().unwrap().contains("access_token=at-1"));
    assert!(r.steps[2].checks.iter().any(|c| c.name == "bearer token in query avoided" && !c.passed));
}

#[tokio::test]
async fn dpop_nonce_from_resource_server() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "no-store")
                .set_body_json(json!({ "access_token": "dpop-at", "token_type": "DPoP" })),
        )
        .mount(&server)
        .await;
    // First call: ask for a nonce (RFC 9449 §9). Second: succeed.
    Mock::given(path("/res"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("www-authenticate", "DPoP error=\"use_dpop_nonce\", error_description=\"nonce required\"")
                .insert_header("dpop-nonce", "n-123"),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(path("/res")).and(header_exists("dpop")).respond_with(ResponseTemplate::new(200)).with_priority(2).mount(&server).await;
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"
dpop = true
endpoints = {{ token_endpoint = "{0}/token" }}

[[steps]]
type = "token"
grant_type = "client_credentials"

[[steps]]
type = "request"
url = "{0}/res?q=1"
assert = ["status == 200"]
"#,
        server.uri()
    );
    let (r, _) = run(&flow, &[]).await;
    assert_passed(&r);
    let reqs = server.received_requests().await.unwrap();
    let retry = &reqs[2];
    assert_eq!(retry.headers.get("authorization").unwrap().to_str().unwrap(), "DPoP dpop-at");
    let proof = retry.headers.get("dpop").unwrap().to_str().unwrap();
    let (h, c) = jose::decode(proof).unwrap();
    assert_eq!(h["typ"], "dpop+jwt");
    assert!(h["jwk"]["kty"].is_string() && h["jwk"]["d"].is_null(), "public key only");
    assert_eq!(c["nonce"], "n-123");
    assert_eq!(c["htm"], "GET");
    assert_eq!(c["htu"], format!("{}/res", server.uri()), "htu has no query (RFC 9449 §4.2)");
    use base64::Engine as _;
    let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"dpop-at"));
    assert_eq!(c["ath"], Value::String(ath));
}

/// A run without project files gives the same report as a run of the same flow and environment
/// from disk, and secret values passed in are used and redacted.
#[tokio::test]
async fn run_flow_with_matches_run_flow() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(path("/token")).respond_with(token_response()).mount(&server).await;
    let flow_src = r#"
name = "client credentials"
[[steps]]
type = "token"
grant_type = "client_credentials"
assert = ["body.access_token == 'at-1'"]
"#;
    let env_src = format!(
        r#"
[vars]
issuer = "{ISSUER}"
[secrets]
cs = {{ env = "GC_IT_NEVER_SET_CS" }}
[client]
issuer = "{{{{ issuer }}}}"
client_id = "c1"
client_secret = "{{{{ secrets.cs }}}}"
auth_method = "client_secret_post"
endpoints = {{ token_endpoint = "{}/token" }}
"#,
        server.uri()
    );

    // From disk, with the secret coming from an env variable.
    let dir = std::env::temp_dir().join(format!("gc-it-{}", grantcentral_core::random_b64(6)));
    std::fs::create_dir_all(dir.join("flows")).unwrap();
    std::fs::create_dir_all(dir.join("environments")).unwrap();
    std::fs::write(dir.join("flows/f.toml"), flow_src).unwrap();
    std::fs::write(dir.join("environments/it.toml"), &env_src).unwrap();
    let project = Project::open(&dir).unwrap();
    let opts = RunOptions { environment: Some("it".into()), ..Default::default() };
    // SAFETY: only this test reads this variable.
    unsafe { std::env::set_var("GC_IT_NEVER_SET_CS", "s3cr3t-value") };
    let mut h =
        grantcentral_core::start_run(project, "flows/f.toml".into(), RunOptions { environment: Some("it".into()), ..Default::default() });
    while h.events.recv().await.is_some() {}
    let from_disk = h.task.await.unwrap();
    unsafe { std::env::remove_var("GC_IT_NEVER_SET_CS") };

    // From memory, with the secret passed in (the env variable is gone now).
    let flow: grantcentral_core::model::Flow = grantcentral_core::project::parse("f", flow_src).unwrap();
    let env: grantcentral_core::model::EnvironmentFile = grantcentral_core::project::parse("it", &env_src).unwrap();
    let (etx, _erx) = tokio::sync::mpsc::unbounded_channel();
    let (_itx, irx) = tokio::sync::mpsc::unbounded_channel();
    let io = grantcentral_core::Io { events: etx, input: tokio::sync::Mutex::new(irx) };
    let input = grantcentral_core::FlowInput {
        file: "flows/f.toml",
        flow: &flow,
        environment: Some("it"),
        env: &env,
        secrets: BTreeMap::from([("cs".to_string(), "s3cr3t-value".to_string())]),
        root: &dir,
    };
    let from_memory = grantcentral_core::run_flow_with(input, &opts, &io).await;

    assert_passed(&from_disk);
    assert_passed(&from_memory);
    let normalize = |r: &RunReport| {
        let mut v = serde_json::to_value(r.redacted()).unwrap();
        for k in ["started_at", "duration_ms"] {
            v[k] = Value::Null;
        }
        for s in v["steps"].as_array_mut().unwrap() {
            s["duration_ms"] = Value::Null;
            s["result"]["headers"]["date"] = Value::Null;
            for e in s["exchanges"].as_array_mut().unwrap() {
                e["duration_ms"] = Value::Null;
                e["response_headers"].as_array_mut().unwrap().retain(|h| h[0] != "date");
            }
        }
        v
    };
    assert_eq!(normalize(&from_disk), normalize(&from_memory));
    let sent = server.received_requests().await.unwrap();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|r| form(r)["client_secret"] == "s3cr3t-value"));
    assert!(!serde_json::to_string(&from_memory.redacted()).unwrap().contains("s3cr3t-value"));
}

/// A `browse` step keeps the user agent's cookies; a `request` step with `cookies = true` sends
/// them back (and one without does not), so a flow can resubmit a login form with changed fields.
/// Token steps send extra headers.
#[tokio::test]
async fn browse_then_request_with_cookies_and_token_headers() {
    use wiremock::matchers::{body_string_contains, header};
    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/start"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/form").insert_header("set-cookie", "SID=s-123; Path=/"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/form"))
        .and(header("cookie", "SID=s-123"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<html><title>Second factor</title><form action="/submit" method="post"><input type="hidden" name="step" value="otp"><input name="code"></form></html>"#,
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/submit"))
        .and(header("cookie", "SID=s-123"))
        .and(body_string_contains("step=otp"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(header("x-forwarded-user", "alice"))
        .respond_with(token_response())
        .mount(&server)
        .await;
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"
endpoints = {{ token_endpoint = "{base}/token" }}

[[steps]]
id = "page"
type = "browse"
url = "{base}/start"
login = "http"
assert = ["title == 'Second factor'", "forms[0].fields.step == 'otp'", "status == 200"]

[[steps]]
id = "resubmit"
type = "request"
url = "{{{{ steps.page.forms[0].action }}}}"
auth = "none"
cookies = true
form = {{ step = "{{{{ steps.page.forms[0].fields.step }}}}", code = "" }}
assert = ["status == 200"]

[[steps]]
id = "no_cookies"
type = "request"
url = "{base}/submit"
auth = "none"
form = {{ step = "otp" }}
expect = "error"

[[steps]]
type = "token"
grant_type = "client_credentials"
headers = {{ X-Forwarded-User = "alice" }}
"#
    );
    let (r, _) = run(&flow, &[]).await;
    assert_passed(&r);
    let resubmit = &r.steps[1];
    assert!(serde_json::to_string(resubmit).unwrap().contains("SID=s-123"), "the sent cookie is in the report");
}

#[tokio::test]
async fn totp_code_is_redacted_from_the_report() {
    let server = MockServer::start().await;
    Mock::given(path("/otp")).respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true }))).mount(&server).await;
    let flow = format!(
        r#"
[client]
issuer = "{ISSUER}"
client_id = "c1"

[[steps]]
type = "request"
url = "{0}/otp"
method = "POST"
auth = "none"
form = {{ otp = "{{{{ totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ') }}}}" }}
"#,
        server.uri()
    );
    let (r, _) = run(&flow, &[]).await;
    assert_passed(&r);
    let sent = form(&server.received_requests().await.unwrap()[0])["otp"].clone();
    assert_eq!(sent.len(), 6);
    assert!(serde_json::to_string(&r).unwrap().contains(&sent), "the raw report holds the code");
    let out = serde_json::to_string(&r.redacted()).unwrap();
    assert!(!out.contains(&format!("otp={sent}")) && !out.contains(&format!("\"otp\":\"{sent}\"")), "{out}");
    assert!(!out.contains(&sent), "{out}");
}
