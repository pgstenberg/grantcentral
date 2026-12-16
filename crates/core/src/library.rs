//! Flow libraries: versioned directories of ready-made flows (negative tests, conformance checks)
//! that teams share. GrantCentral ships no library content; it reads libraries from local paths
//! listed in `grantcentral.toml` (`[[libraries]] path = "..."`) or given on the command line.

use crate::model::{Flow, LibraryFile};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Library {
    pub root: PathBuf,
    pub file: LibraryFile,
    pub entries: Vec<Entry>,
    /// Flows that failed to load, with the reason.
    pub problems: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub tags: Vec<String>,
    pub spec: Vec<String>,
    pub refuses: Option<String>,
    /// Relative to the library root.
    pub path: String,
}

/// Loads a library. A flow that does not parse, has no `[meta]` or repeats an id is listed in
/// `problems` and left out; `library.toml` itself must parse.
pub fn load(root: &Path) -> Result<Library> {
    let text = std::fs::read_to_string(root.join("library.toml")).with_context(|| format!("{}: no library.toml", root.display()))?;
    let file: LibraryFile = crate::project::parse("library.toml", &text)?;
    if slug(&file.name).is_empty() {
        bail!("library.toml: name must contain a letter or digit");
    }
    let mut files = vec![];
    collect(&root.join("flows"), &mut files)?;
    files.sort();
    let (mut entries, mut problems, mut ids) = (vec![], vec![], BTreeSet::new());
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        let flow: Flow = match std::fs::read_to_string(&f).map_err(anyhow::Error::from).and_then(|t| crate::project::parse(&rel, &t)) {
            Ok(flow) => flow,
            Err(e) => {
                problems.push((rel, format!("{e:#}")));
                continue;
            }
        };
        let Some(meta) = flow.meta else {
            problems.push((rel, "no [meta] table with an id".into()));
            continue;
        };
        if slug(&meta.id) != meta.id || meta.id.is_empty() {
            problems.push((rel, format!("meta.id {:?} must be lowercase letters, digits, - and _", meta.id)));
            continue;
        }
        if !ids.insert(meta.id.clone()) {
            problems.push((rel, format!("meta.id {} is used twice", meta.id)));
            continue;
        }
        entries.push(Entry {
            title: meta.title.or(flow.name).unwrap_or_else(|| meta.id.clone()),
            id: meta.id,
            tags: flow.tags,
            spec: meta.spec,
            refuses: meta.refuses,
            path: rel,
        });
    }
    Ok(Library { root: root.to_path_buf(), file, entries, problems })
}

/// Copies a library flow into the project as `flows/library/<library>/<id>.toml`, verbatim
/// apart from a first comment line naming the library and version.
pub fn add(project_root: &Path, lib: &Library, id: &str, force: bool) -> Result<String> {
    let Some(e) = lib.entries.iter().find(|e| e.id == id) else { bail!("{} has no flow with id {id}", lib.file.name) };
    let rel = format!("flows/library/{}/{}.toml", slug(&lib.file.name), e.id);
    let dest = project_root.join(&rel);
    if dest.exists() && !force {
        bail!("{rel} exists (use --force to overwrite)");
    }
    let text = std::fs::read_to_string(lib.root.join(&e.path))?;
    let header = format!("# From flow library {} {}\n", lib.file.name, lib.file.version.as_deref().unwrap_or(""));
    std::fs::create_dir_all(dest.parent().expect("has a parent"))?;
    std::fs::write(&dest, header.trim_end().to_string() + "\n" + &text).with_context(|| format!("writing {rel}"))?;
    Ok(rel)
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_dir() {
            collect(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "toml") {
            out.push(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn loads_lists_and_adds() {
        let base = std::env::temp_dir().join(format!("gc-lib-{}", crate::random_b64(6)));
        let lib = base.join("lib");
        write(&lib, "library.toml", "name = \"Negative tests\"\nversion = \"1.2.0\"\n");
        let pkce = "# keep me\nname = \"PKCE required\"\ntags = [\"pkce\"]\n[meta]\nid = \"pkce-required\"\nspec = [\"RFC 9700 §2.1.1\"]\nrefuses = \"a code without PKCE\"\n[[steps]]\ntype = \"authorize\"\npkce = \"none\"\nexpect = \"error\"\n";
        write(&lib, "flows/pkce.toml", pkce);
        write(&lib, "flows/sub/dup.toml", "[meta]\nid = \"pkce-required\"\n[[steps]]\ntype = \"discover\"\n");
        write(&lib, "flows/nometa.toml", "[[steps]]\ntype = \"discover\"\n");
        write(&lib, "flows/bad.toml", "[[steps]]\ntype = \"nope\"\n");
        let l = load(&lib).unwrap();
        assert_eq!(l.entries.len(), 1);
        let e = &l.entries[0];
        assert_eq!(
            (e.id.as_str(), e.title.as_str(), e.refuses.as_deref()),
            ("pkce-required", "PKCE required", Some("a code without PKCE"))
        );
        assert_eq!(l.problems.len(), 3, "{:?}", l.problems);

        let project = base.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let rel = add(&project, &l, "pkce-required", false).unwrap();
        assert_eq!(rel, "flows/library/negative-tests/pkce-required.toml");
        let text = std::fs::read_to_string(project.join(&rel)).unwrap();
        assert!(text.starts_with("# From flow library Negative tests 1.2.0\n# keep me\n"), "{text}");
        crate::project::parse::<Flow>(&rel, &text).unwrap();
        assert!(add(&project, &l, "pkce-required", false).is_err(), "no overwrite");
        assert!(add(&project, &l, "pkce-required", true).is_ok());
        assert!(add(&project, &l, "missing", false).is_err());
        std::fs::remove_dir_all(&base).ok();
    }
}
