//! The virtual WebAuthn authenticator on `authorize` steps. The parsing and refusal tests run
//! everywhere; the browser test needs Chromium (`CHROME=/path/to/chrome`, `GRANTCENTRAL_NO_SANDBOX=true`
//! in containers) and is skipped without one.

use grantcentral_core::report::{RunReport, StepStatus};
use grantcentral_core::{Project, RunOptions};
use serde_json::Value;
use std::collections::BTreeMap;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn run(flow: &str, opts: RunOptions) -> RunReport {
    let dir = std::env::temp_dir().join(format!("gc-webauthn-{}", grantcentral_core::random_b64(6)));
    std::fs::create_dir_all(dir.join("flows")).unwrap();
    std::fs::write(dir.join("flows/f.toml"), flow).unwrap();
    let project = Project::open(&dir).unwrap();
    let mut h = grantcentral_core::start_run(project, "flows/f.toml".into(), opts);
    while h.events.recv().await.is_some() {}
    let r = h.task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// A throwaway test key (generated for this test; protects nothing).
const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg9k128w5a07BagADJ23DMfPk-0k2Wymu2qFA7OQ1m80ChRANCAARHXvlq6SaxLSU9vNyIAiRPWicYKgNGpOR3eA7du-HryhWcC_9bU-ZZLZJGshmI0mdl1GNHHk_apGx3msR5RP4n";

fn flow(authorization_endpoint: &str, authenticator: &str, login: &str) -> String {
    format!(
        r#"
[client]
issuer = "https://as.example"
client_id = "c1"
redirect_uri = "http://127.0.0.1/cb"
endpoints = {{ authorization_endpoint = "{authorization_endpoint}" }}

[[steps]]
type = "authorize"
login = "{login}"
expect = "error"
{authenticator}
"#
    )
}

fn step_error(r: &RunReport) -> String {
    r.steps[0].error.clone().or_else(|| r.error.clone()).unwrap_or_default()
}

#[tokio::test]
async fn http_driver_refuses_an_authenticator() {
    let r = run(&flow("http://127.0.0.1:1/authorize", "[steps.authenticator]\n", "http"), RunOptions::default()).await;
    assert!(step_error(&r).contains("needs login = \"chromium\""), "{}", serde_json::to_string_pretty(&r).unwrap());
    assert_eq!(r.steps[0].status, StepStatus::Passed); // expect = "error" and it did fail
}

#[tokio::test]
async fn unknown_fields_are_rejected() {
    let r = run(&flow("http://127.0.0.1:1/authorize", "[steps.authenticator]\nbogus = true\n", "chromium"), RunOptions::default()).await;
    assert!(!r.passed && r.error.is_some(), "{}", serde_json::to_string_pretty(&r).unwrap());
}

#[tokio::test]
async fn too_many_or_malformed_credentials_are_refused_before_a_browser_starts() {
    let cred = format!(r#"{{ id = "abc", rp_id = "localhost", private_key = "{KEY}" }}"#);
    let many = vec![cred.clone(); 17].join(", ");
    let r = run(
        &flow("http://127.0.0.1:1/authorize", &format!("[steps.authenticator]\ncredentials = [{many}]\n"), "chromium"),
        RunOptions::default(),
    )
    .await;
    assert!(step_error(&r).contains("at most 16"), "{}", step_error(&r));

    let bad = r#"{ id = "abc", rp_id = "localhost", private_key = "not base64 ***secret***" }"#;
    let r = run(
        &flow("http://127.0.0.1:1/authorize", &format!("[steps.authenticator]\ncredentials = [{bad}]\n"), "chromium"),
        RunOptions::default(),
    )
    .await;
    let e = step_error(&r);
    assert!(e.contains("private_key is not base64url") && !e.contains("secret"), "{e}");
}

/// A relying party page: registers a passkey (`mode=create`) or signs in with one (`mode=get`),
/// then redirects to the client's redirect URI like an authorization server would.
fn page() -> String {
    r#"<!doctype html><html><body><script>
const q = new URLSearchParams(location.search);
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const u8 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
(async () => {
  let note = '';
  try {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    if (q.get('login_hint') === 'create') {
      const c = await navigator.credentials.create({ publicKey: {
        rp: { name: 'rp', id: 'localhost' }, user: { id: u8('dXNlci0x'), name: 'u', displayName: 'u' },
        challenge, pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' } } });
      note = 'created:' + b64u(c.rawId);
    } else {
      const a = await navigator.credentials.get({ publicKey: { rpId: 'localhost', challenge, userVerification: 'required' } });
      note = 'asserted:' + b64u(a.rawId) + ':' + b64u(a.response.userHandle);
    }
  } catch (e) { note = 'error:' + e.name; }
  const r = new URL(q.get('redirect_uri'));
  r.searchParams.set('state', q.get('state')); r.searchParams.set('code', 'x'); r.searchParams.set('note', note);
  location.href = r;
})();
</script></body></html>"#
        .into()
}

fn chrome_opts() -> Option<RunOptions> {
    let path = std::env::var_os("CHROME").filter(|v| !v.is_empty())?;
    let mut o = RunOptions::default();
    o.chrome.path = Some(path.into());
    o.chrome.no_sandbox = std::env::var_os("GRANTCENTRAL_NO_SANDBOX").is_some_and(|v| v == "true" || v == "1");
    o.vars = BTreeMap::new();
    Some(o)
}

#[cfg(feature = "chromium")]
#[tokio::test]
async fn registers_then_asserts_with_a_virtual_authenticator() {
    let Some(opts) = chrome_opts() else {
        eprintln!("skipped: set CHROME to run the virtual authenticator test");
        return;
    };
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/authorize"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(page(), "text/html"))
        .mount(&server)
        .await;
    let ep = server.uri().replace("127.0.0.1", "localhost") + "/authorize";
    let flow = format!(
        r#"
[client]
issuer = "https://as.example"
client_id = "c1"
redirect_uri = "http://127.0.0.1/cb"
endpoints = {{ authorization_endpoint = "{ep}" }}

[[steps]]
id = "register"
type = "authorize"
login = "chromium"
login_hint = "create"
timeout = 60
authenticator = {{ is_user_verified = true }}
assert = ["callback.note is startingwith('created:')", "authenticator.credentials | length == 1", "authenticator.credentials[0].sign_count == 1", "authenticator.credentials[0].private_key is undefined"]

[[steps]]
id = "login"
type = "authorize"
login = "chromium"
login_hint = "get"
timeout = 60
authenticator = {{ is_user_verified = true }}
assert = ["callback.note is startingwith('asserted:')", "authenticator.credentials[0].sign_count == 2", "authenticator.credentials[0].id == steps.register.authenticator.credentials[0].id"]

[[steps]]
id = "unverified"
type = "authorize"
login = "chromium"
login_hint = "get"
timeout = 60
authenticator = {{ is_user_verified = false }}
assert = ["callback.note == 'error:NotAllowedError'"]
"#
    );
    let r = run(&flow, opts).await;
    let dump = serde_json::to_string_pretty(&r).unwrap();
    assert!(r.passed, "{dump}");
    let creds = &r.steps[1].result["authenticator"]["credentials"][0];
    assert!(creds.get("private_key").is_none(), "{dump}");
    assert_eq!(creds["rp_id"], Value::from("localhost"));
}

#[cfg(feature = "chromium")]
#[tokio::test]
async fn preloaded_credential_with_a_pinned_sign_count_is_used_and_its_key_never_reported() {
    let Some(opts) = chrome_opts() else {
        eprintln!("skipped: set CHROME to run the virtual authenticator test");
        return;
    };
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/authorize"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(page(), "text/html"))
        .mount(&server)
        .await;
    let ep = server.uri().replace("127.0.0.1", "localhost") + "/authorize";
    let step = format!(
        r#"
[client]
issuer = "https://as.example"
client_id = "c1"
redirect_uri = "http://127.0.0.1/cb"
endpoints = {{ authorization_endpoint = "{ep}" }}

[[steps]]
id = "login"
type = "authorize"
login = "chromium"
login_hint = "get"
timeout = 60
authenticator = {{ credentials = [{{ id = "Y3JlZC0x", rp_id = "localhost", private_key = "{KEY}", user_handle = "dXNlci0x", sign_count = 41 }}] }}
assert = ["callback.note == 'asserted:Y3JlZC0x:dXNlci0x'", "authenticator.credentials[0].sign_count == 42"]
"#
    );
    let r = run(&step, opts).await;
    let dump = serde_json::to_string_pretty(&r).unwrap();
    assert!(r.passed, "{dump}");
    assert!(!dump.contains(KEY) && !r.redacted().steps.iter().any(|s| s.result.to_string().contains(KEY)));
    assert!(r.redactions.iter().any(|k| k == KEY), "the private key is registered for redaction");
}
