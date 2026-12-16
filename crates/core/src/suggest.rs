//! Suggested variations: ask a configured model (OpenAI-compatible API) for negative variations
//! of a flow and save them as drafts. Behind the `suggest` feature and `[suggest] enabled = true`.
//!
//! What is sent: the flow's source with literal credentials replaced by secrets references, its
//! spec references, and, when given, a summary of a redacted report (step names, statuses,
//! failures and failed check ids; no HTTP exchanges). Never environment files or secret values.
//! What comes back is only written to `flows/drafts/` with `draft = true`; nothing runs it.

use crate::model::{Flow, SuggestConfig};
use crate::report::RunReport;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::path::Path;

const SYSTEM: &str = "You help test OAuth 2.0 and OpenID Connect authorization servers with GrantCentral, \
a client that runs flows written in TOML. Given a flow, propose negative variations: requests a secure \
server must refuse (a missing or wrong parameter, a replayed code, a manipulated redirect_uri, a broken PKCE \
verifier, a weaker grant, a widened scope or audience). Keep the flow's structure, step types and template \
references ({{ ... }}); never write secret values. Mark the step the server must refuse with expect = \"error\". \
Give each variation a name saying what it checks. Answer with one ```toml fenced block per variation and nothing else.";

/// Refuses unless enabled, and refuses non-loopback endpoints unless `allow_remote`.
pub fn check_config(cfg: &SuggestConfig) -> Result<url::Url> {
    if !cfg.enabled {
        bail!("suggestions are off: set [suggest] enabled = true in grantcentral.toml");
    }
    let u = url::Url::parse(&cfg.endpoint).context("[suggest] endpoint is not a URL")?;
    let loopback = match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if !loopback && !cfg.allow_remote {
        bail!("[suggest] endpoint {} is not on this machine; set allow_remote = true to send flows (secrets masked) there", cfg.endpoint);
    }
    Ok(u)
}

/// The user message: masked flow source, spec references, report summary.
pub fn prompt(flow_rel: &str, source: &str, report: Option<&RunReport>, count: usize) -> Result<String> {
    let flow: Flow = crate::project::parse(flow_rel, source)?;
    let mut doc: toml::Value = toml::from_str(source)?;
    crate::import::replace_literal_secrets(&mut doc, &mut vec![]);
    let mut out = format!("Propose {count} negative variations of this flow ({flow_rel}).\n\n```toml\n{}```\n", toml::to_string(&doc)?);
    if let Some(m) = &flow.meta
        && !m.spec.is_empty()
    {
        out.push_str(&format!("\nSpecification references: {}\n", m.spec.join(", ")));
    }
    if let Some(r) = report {
        let r = r.redacted();
        out.push_str(&format!("\nLast run: {}\n", if r.passed { "passed" } else { "failed" }));
        for s in &r.steps {
            let failed: Vec<String> = s.checks.iter().filter(|c| !c.passed).map(|c| format!("{} ({})", c.id, c.name)).collect();
            out.push_str(&format!(
                "- step {} [{}]: {:?}{}{}\n",
                s.name,
                s.kind,
                s.status,
                s.failure.as_deref().map(|f| format!(", {f}")).unwrap_or_default(),
                if failed.is_empty() { String::new() } else { format!(", failed checks: {}", failed.join("; ")) }
            ));
        }
    }
    Ok(out)
}

/// Asks the model; returns its answer text.
pub async fn ask(cfg: &SuggestConfig, user: &str) -> Result<String> {
    let base = check_config(cfg)?;
    let url = format!("{}/chat/completions", base.as_str().trim_end_matches('/'));
    let body = json!({
        "model": cfg.model,
        "temperature": 0.4,
        "messages": [{ "role": "system", "content": SYSTEM }, { "role": "user", "content": user }],
    });
    let mut req = crate::http::plain_client()?.post(&url).json(&body).timeout(std::time::Duration::from_secs(300));
    if let Some(var) = &cfg.api_key_env {
        let key = std::env::var(var).with_context(|| format!("[suggest] api_key_env: {var} is not set"))?;
        req = req.bearer_auth(key);
    }
    let resp = req.send().await.with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let v: Value = resp.json().await.with_context(|| format!("{url}: the answer is not JSON (HTTP {status})"))?;
    if !status.is_success() {
        bail!("{url}: HTTP {status}: {}", v["error"]["message"].as_str().unwrap_or(""));
    }
    v["choices"][0]["message"]["content"].as_str().map(str::to_string).ok_or_else(|| anyhow!("{url}: no message in the answer"))
}

/// The ```toml blocks of an answer (or the whole answer when it has none).
fn blocks(answer: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = answer;
    while let Some(i) = rest.find("```") {
        let after = &rest[i + 3..];
        let body_start = after.find('\n').map_or(after.len(), |n| n + 1);
        let Some(end) = after[body_start..].find("```") else { break };
        out.push(after[body_start..body_start + end].to_string());
        rest = &after[body_start + end + 3..];
    }
    if out.is_empty() && !answer.trim().is_empty() {
        out.push(answer.to_string());
    }
    out
}

#[derive(Debug, Default)]
pub struct Drafts {
    pub written: Vec<String>,
    pub skipped: Vec<String>,
}

/// Writes each valid proposal as `flows/drafts/<flow>-<n>.toml` with `draft = true`. Proposals
/// that are not valid flows are skipped; literal credentials a model invented are masked.
pub fn write_drafts(root: &Path, flow_rel: &str, answer: &str) -> Result<Drafts> {
    let stem = Path::new(flow_rel).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "flow".into());
    let mut out = Drafts::default();
    let mut n = 1;
    for (i, b) in blocks(answer).iter().enumerate() {
        let parsed: Result<toml::Value> = toml::from_str(b).map_err(Into::into);
        let mut doc = match parsed.and_then(|d| crate::project::parse::<Flow>("proposal", b).map(|_| d)) {
            Ok(d) => d,
            Err(e) => {
                out.skipped.push(format!("proposal {}: {e:#}", i + 1));
                continue;
            }
        };
        crate::import::replace_literal_secrets(&mut doc, &mut vec![]);
        let t = doc.as_table_mut().context("a flow is a table")?;
        t.insert("draft".into(), toml::Value::Boolean(true));
        let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("variation").to_string();
        t.insert("name".into(), toml::Value::String(if name.starts_with("Draft: ") { name } else { format!("Draft: {name}") }));
        t.remove("meta");
        let text = format!("# Suggested by a model from {flow_rel}. Review it, then remove `draft = true`.\n{}", toml::to_string(&doc)?);
        crate::project::parse::<Flow>("draft", &text).context("rewriting a proposal")?;
        let rel = loop {
            let rel = format!("flows/drafts/{stem}-{n}.toml");
            n += 1;
            if !root.join(&rel).exists() {
                break rel;
            }
        };
        std::fs::create_dir_all(root.join("flows/drafts"))?;
        std::fs::write(root.join(&rel), text)?;
        out.written.push(rel);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(endpoint: &str) -> SuggestConfig {
        SuggestConfig { enabled: true, endpoint: endpoint.into(), model: "m".into(), allow_remote: false, api_key_env: None }
    }

    #[test]
    fn only_loopback_unless_allowed() {
        assert!(check_config(&cfg("http://127.0.0.1:11434/v1")).is_ok());
        assert!(check_config(&cfg("http://localhost:11434/v1")).is_ok());
        assert!(check_config(&cfg("http://[::1]:8000/v1")).is_ok());
        assert!(check_config(&cfg("https://api.example.com/v1")).is_err());
        assert!(check_config(&SuggestConfig { allow_remote: true, ..cfg("https://api.example.com/v1") }).is_ok());
        assert!(check_config(&SuggestConfig { enabled: false, ..cfg("http://127.0.0.1/v1") }).is_err());
    }

    #[tokio::test]
    async fn drafts_only_and_no_secrets_sent() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let answer = "Here you go.\n```toml\nname = \"code reused\"\n[[steps]]\ntype = \"token\"\ncode = \"{{ steps.login.callback.code }}\"\nexpect = \"error\"\n```\n\
                      ```toml\n[[steps]]\ntype = \"not-a-step\"\n```\n```toml\nname = \"pw\"\n[[steps]]\ntype = \"token\"\ngrant_type = \"password\"\npassword = \"invented-pw\"\nexpect = \"error\"\n```";
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "choices": [{ "message": { "content": answer } }] })))
            .mount(&server)
            .await;
        let source = "name = \"login\"\n[client]\nclient_secret = \"hunter22-literal\"\n[meta]\nid = \"x\"\nspec = [\"RFC 9700 §2.1.1\"]\n[[steps]]\nid = \"login\"\ntype = \"authorize\"\n";
        let user = prompt("flows/login.toml", source, None, 3).unwrap();
        assert!(!user.contains("hunter22") && user.contains("{{ secrets.client_secret }}") && user.contains("RFC 9700"));
        let answer = ask(&cfg(&format!("{}/v1", server.uri())), &user).await.unwrap();

        let root = std::env::temp_dir().join(format!("gc-suggest-{}", crate::random_b64(6)));
        let d = write_drafts(&root, "flows/login.toml", &answer).unwrap();
        assert_eq!(d.written, ["flows/drafts/login-1.toml", "flows/drafts/login-2.toml"]);
        assert_eq!(d.skipped.len(), 1);
        for f in &d.written {
            let flow: Flow = crate::project::parse(f, &std::fs::read_to_string(root.join(f)).unwrap()).unwrap();
            assert!(flow.draft && flow.name.unwrap().starts_with("Draft: "));
        }
        assert!(!std::fs::read_to_string(root.join(&d.written[1])).unwrap().contains("invented-pw"));
        // One request to the model, and nothing else ran.
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(!String::from_utf8_lossy(&reqs[0].body).contains("hunter22"));
        std::fs::remove_dir_all(&root).ok();
    }
}
