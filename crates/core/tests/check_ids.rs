//! Check ids are part of the report format: every check has one, it is well formed, and one id
//! always names the same check. This scans the sources, so a new `run.check` call without an id,
//! or reusing an id for a different check, fails here rather than in someone's CI history.

use std::collections::BTreeMap;

const SOURCES: &[(&str, &str)] = &[
    ("audit.rs", include_str!("../src/oauth/audit.rs")),
    ("authorize.rs", include_str!("../src/oauth/authorize.rs")),
    ("discovery.rs", include_str!("../src/oauth/discovery.rs")),
    ("endpoints.rs", include_str!("../src/oauth/endpoints.rs")),
    ("mod.rs", include_str!("../src/oauth/mod.rs")),
    ("token.rs", include_str!("../src/oauth/token.rs")),
];

/// The first argument of each `check(` call: a string literal or a `format!(..)`/`&format!(..)`.
fn calls(src: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut rest = src;
    while let Some(i) = rest.find("check(") {
        let before = &rest[..i];
        rest = &rest[i + "check(".len()..];
        // Skip definitions (`fn check(`) and the closure binding (`let mut check = ...`).
        if before.ends_with("fn ") || !(before.ends_with('.') || before.ends_with(' ') || before.ends_with('\n')) {
            continue;
        }
        let args = rest.trim_start();
        let (id, after) = first_arg(args);
        let (name, _) = first_arg(after.trim_start().trim_start_matches(',').trim_start());
        out.push((id, name));
    }
    out
}

fn first_arg(s: &str) -> (String, &str) {
    let mut depth = 0i32;
    let mut in_str = false;
    for (i, c) in s.char_indices() {
        match c {
            '"' if !s[..i].ends_with('\\') => in_str = !in_str,
            '(' if !in_str => depth += 1,
            ')' if !in_str => depth -= 1,
            ',' if !in_str && depth == 0 => return (s[..i].trim().to_string(), &s[i + 1..]),
            _ => {}
        }
    }
    (s.trim().to_string(), "")
}

fn literal(arg: &str) -> Option<&str> {
    let a = arg.trim_start_matches('&');
    let a = a.strip_prefix("format!(").map(|x| x.trim_end_matches(')')).unwrap_or(a);
    let a = a.split(',').next()?.trim();
    a.strip_prefix('"')?.strip_suffix('"')
}

#[test]
fn every_check_has_a_stable_well_formed_id() {
    let mut seen: BTreeMap<String, (String, &str)> = BTreeMap::new();
    let mut count = 0;
    for (file, src) in SOURCES {
        let src = src.split("#[cfg(test)]").next().unwrap();
        for (id, name) in calls(src) {
            count += 1;
            let lit = literal(&id).unwrap_or_else(|| panic!("{file}: check id is not a literal or format!: {id}"));
            assert!(!lit.is_empty(), "{file}: empty check id for {name}");
            assert!(
                lit.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._{}#".contains(c)) && lit.contains('.'),
                "{file}: malformed check id {lit:?}"
            );
            assert!(!lit.contains(' '), "{file}: {lit:?} looks like a name, not an id");
            if let Some((prev, prev_file)) = seen.get(lit) {
                assert_eq!(prev, &name, "check id {lit} names two checks ({prev_file} and {file})");
            }
            seen.insert(lit.to_string(), (name, file));
        }
    }
    assert!(count >= 85, "expected every check call to be found, found {count}");
}
