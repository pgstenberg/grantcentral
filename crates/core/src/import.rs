//! `grantcentral import`: copy the flows a JSON report carries into a project.
//!
//! A report written with `--json` holds each flow's source. Importing writes them under
//! `flows/imported/<name>/`, so a flow someone else ran (a teammate, a CI job, a tool that
//! generates flows) can be opened, rerun and edited here. Safety: every flow is parsed with the
//! normal schema first and skipped if it does not parse; literal secret values (and values a
//! report masked as `***`) become `{{ secrets.<key> }}` references the user fills in; nothing
//! existing is overwritten unless asked.

use crate::model::Flow;
use crate::report::RunReport;
use anyhow::{Context, Result, bail};
use std::path::Path;
use toml::Value;

/// Keys whose string values are credentials when written literally.
const SECRET_KEYS: &[&str] = &[
    "client_secret",
    "password",
    "signing_key",
    "dpop_key",
    "decryption_key",
    "initial_access_token",
    "registration_access_token",
    "assertion",
    "subject_token",
    "actor_token",
    "access_token",
    "refresh_token",
    "token",
];

#[derive(Debug, Default)]
pub struct ImportSummary {
    /// Paths written, relative to the project.
    pub written: Vec<String>,
    /// Report entries skipped, with the reason.
    pub skipped: Vec<(String, String)>,
    /// Secret references created, as `path: secrets.name`.
    pub secrets: Vec<String>,
}

/// Reads a `--json` report: an array of run reports, or a single one.
pub fn read_reports(text: &str) -> Result<Vec<RunReport>> {
    let v: serde_json::Value = serde_json::from_str(text).context("the report is not JSON")?;
    Ok(match v {
        serde_json::Value::Array(_) => serde_json::from_value(v).context("not a GrantCentral JSON report")?,
        _ => vec![serde_json::from_value(v).context("not a GrantCentral JSON report")?],
    })
}

/// Writes each report's flow to `flows/imported/<name>/<file>` under `root`.
pub fn import(root: &Path, reports: &[RunReport], name: &str, origin: &str, force: bool) -> Result<ImportSummary> {
    let name = slug(name);
    if name.is_empty() {
        bail!("the import name must contain a letter or digit");
    }
    let mut out = ImportSummary::default();
    for r in reports {
        let Some(source) = &r.source else {
            out.skipped.push((r.file.clone(), "the report does not carry the flow's source".into()));
            continue;
        };
        if let Err(e) = crate::project::parse::<Flow>(&r.file, source) {
            out.skipped.push((r.file.clone(), format!("not a valid flow: {e:#}")));
            continue;
        }
        let mut doc: Value = match toml::from_str(source) {
            Ok(v) => v,
            Err(e) => {
                out.skipped.push((r.file.clone(), format!("not TOML: {e}")));
                continue;
            }
        };
        let rel = format!("flows/imported/{name}/{}", file_name(&r.file));
        let mut refs = vec![];
        replace_literal_secrets(&mut doc, &mut refs);
        if let Some(t) = doc.as_table_mut() {
            let tags = t.entry("tags").or_insert_with(|| Value::Array(vec![]));
            if let Some(a) = tags.as_array_mut()
                && !a.iter().any(|x| x.as_str() == Some("imported"))
            {
                a.push(Value::String("imported".into()));
            }
        }
        let header =
            format!("# Imported from {origin} ({}, {} when run).\n", r.flow.replace('\n', " "), if r.passed { "passed" } else { "failed" });
        let text = header + &toml::to_string(&doc)?;
        // The rewritten flow must still parse; a rewrite that breaks it is a bug, not the user's problem.
        crate::project::parse::<Flow>(&rel, &text).with_context(|| format!("rewriting {rel}"))?;
        let path = root.join(&rel);
        if path.exists() && !force {
            out.skipped.push((r.file.clone(), format!("{rel} exists (use --force to overwrite)")));
            continue;
        }
        std::fs::create_dir_all(path.parent().expect("has a parent"))?;
        std::fs::write(&path, text).with_context(|| format!("writing {rel}"))?;
        out.secrets.extend(refs.into_iter().map(|s| format!("{rel}: secrets.{s}")));
        out.written.push(rel);
    }
    Ok(out)
}

fn slug(s: &str) -> String {
    let s: String =
        s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' }).collect();
    s.trim_matches('-').to_string()
}

/// `flows/a/b.toml` -> `a-b.toml`; never a path that leaves the directory.
fn file_name(file: &str) -> String {
    let f = file.trim_start_matches("flows/").trim_end_matches(".toml");
    let s = slug(&f.replace(['/', '\\'], "-"));
    format!("{}.toml", if s.is_empty() { "flow" } else { &s })
}

/// Replaces literal credentials (`client_secret = "abc"`) with `{{ secrets.<key> }}` references.
pub(crate) fn replace_literal_secrets(v: &mut Value, refs: &mut Vec<String>) {
    match v {
        Value::Table(t) => {
            for (k, x) in t.iter_mut() {
                if let Value::String(s) = x
                    && SECRET_KEYS.contains(&k.as_str())
                    && !s.is_empty()
                    && !s.contains("{{")
                {
                    let mut name = k.clone();
                    let mut n = 2;
                    while refs.contains(&name) {
                        name = format!("{k}_{n}");
                        n += 1;
                    }
                    *s = format!("{{{{ secrets.{name} }}}}");
                    refs.push(name);
                } else {
                    replace_literal_secrets(x, refs);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| replace_literal_secrets(x, refs)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(file: &str, source: Option<&str>) -> RunReport {
        RunReport {
            flow: "f".into(),
            file: file.into(),
            environment: None,
            started_at: 0,
            duration_ms: 0,
            passed: true,
            error: None,
            steps: vec![],
            source: source.map(str::to_string),
            redactions: vec![],
        }
    }

    #[test]
    fn imports_valid_flows_without_secrets() {
        let root = std::env::temp_dir().join(format!("gc-import-{}", crate::random_b64(6)));
        let good = "name = \"pw\"\n[client]\nclient_secret = \"***\"\nclient_id = \"c\"\n[[steps]]\ntype = \"token\"\ngrant_type = \"password\"\nusername = \"alice\"\npassword = \"hunter22\"\n";
        let templated = "[[steps]]\ntype = \"token\"\nrefresh_token = \"{{ steps.t.body.refresh_token }}\"\n";
        let reports = vec![
            report("flows/negative/pw.toml", Some(good)),
            report("flows/t.toml", Some(templated)),
            report("flows/bad.toml", Some("[[steps]]\ntype = \"nope\"\n")),
            report("flows/none.toml", None),
            report("../../etc/passwd", Some(templated)),
        ];
        let s = import(&root, &reports, "Team Run!", "ci.json", false).unwrap();
        assert_eq!(
            s.written,
            ["flows/imported/team-run/negative-pw.toml", "flows/imported/team-run/t.toml", "flows/imported/team-run/etc-passwd.toml"]
        );
        assert_eq!(s.skipped.len(), 2);
        let pw = std::fs::read_to_string(root.join(&s.written[0])).unwrap();
        assert!(!pw.contains("hunter22") && !pw.contains("***"), "{pw}");
        assert!(pw.contains("{{ secrets.password }}") && pw.contains("{{ secrets.client_secret }}"));
        assert!(pw.starts_with("# Imported from ci.json") && pw.contains("\"imported\""));
        let t = std::fs::read_to_string(root.join(&s.written[1])).unwrap();
        assert!(t.contains("{{ steps.t.body.refresh_token }}"), "templates are kept");
        assert_eq!(s.secrets.len(), 2);

        // Nothing is overwritten without force.
        let again = import(&root, &reports[..1], "team-run", "ci.json", false).unwrap();
        assert!(again.written.is_empty() && again.skipped[0].1.contains("exists"));
        assert_eq!(import(&root, &reports[..1], "team-run", "ci.json", true).unwrap().written.len(), 1);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn reads_arrays_and_single_reports() {
        let one = serde_json::to_string(&report("f.toml", Some("x"))).unwrap();
        assert_eq!(read_reports(&one).unwrap().len(), 1);
        assert_eq!(read_reports(&format!("[{one},{one}]")).unwrap().len(), 2);
        assert!(read_reports("{\"a\":1}").is_err());
    }
}
