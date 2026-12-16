// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Functions whose bodies are copies of each other.
//!
//! Every non-test function in every crate is read, and functions whose
//! bodies are token-for-token the same (comments and layout aside) are
//! grouped. A group of [`MIN_TOKENS`] tokens or more is a copy that a
//! shared helper should replace. Copies that exist today are listed in
//! [`BASELINE`]; `cargo xtask check` fails on a copy that is not listed,
//! and on a listed one that is gone, so the list only ever shrinks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use quote::ToTokens as _;

use crate::modules;
use crate::workspace::Workspace;

/// The smallest body, in tokens, that counts as a copy. Smaller bodies
/// (a field read, a `Self::new(..)` call, a one-line format) repeat
/// legitimately all over the workspace.
pub const MIN_TOKENS: usize = 40;

/// The baseline file, relative to the repository root.
pub const BASELINE: &str = "xtask/duplicates.txt";

/// One function: `crate path/to/file.rs Owner::name`.
pub type Location = String;

/// Groups of two or more functions with the same body, each sorted, and
/// the groups sorted.
pub fn find(ws: &Workspace) -> Result<Vec<Vec<Location>>> {
    let mut by_body: BTreeMap<String, BTreeSet<Location>> = BTreeMap::new();
    for c in ws.crates.values() {
        for (rel, file) in modules::parsed_files(c)? {
            let mut found = Vec::new();
            items(&file.items, None, &mut found);
            for (name, body) in found {
                let _ = by_body
                    .entry(body)
                    .or_default()
                    .insert(location(&c.name, &rel, &name));
            }
        }
    }
    let mut groups: Vec<Vec<Location>> = by_body
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|g| g.into_iter().collect())
        .collect();
    groups.sort();
    Ok(groups)
}

fn location(krate: &str, file: &Path, name: &str) -> Location {
    // `/` on every platform, so the baseline reads the same everywhere.
    let file = file
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    format!("{krate} {file} {name}")
}

/// Collect `(name, body)` for every function in `items` that is not test
/// code and whose body has at least [`MIN_TOKENS`] tokens. Inline modules
/// are entered; `mod x;` files are read by the caller.
fn items(list: &[syn::Item], owner: Option<&str>, out: &mut Vec<(String, String)>) {
    for item in list {
        match item {
            syn::Item::Fn(f) if !modules::is_test(&f.attrs) => {
                push(out, owner, &f.sig.ident, &f.block);
            }
            syn::Item::Impl(imp) if !modules::is_test(&imp.attrs) => {
                let ty = imp.self_ty.to_token_stream().to_string().replace(' ', "");
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(m) = ii
                        && !modules::is_test(&m.attrs)
                    {
                        push(out, Some(&ty), &m.sig.ident, &m.block);
                    }
                }
            }
            syn::Item::Trait(t) if !modules::is_test(&t.attrs) => {
                for ti in &t.items {
                    if let syn::TraitItem::Fn(m) = ti
                        && !modules::is_test(&m.attrs)
                        && let Some(block) = &m.default
                    {
                        push(out, Some(&t.ident.to_string()), &m.sig.ident, block);
                    }
                }
            }
            syn::Item::Mod(m) if !modules::is_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let inner_owner = match owner {
                        Some(o) => format!("{o}::{}", m.ident),
                        None => m.ident.to_string(),
                    };
                    items(inner, Some(&inner_owner), out);
                }
            }
            _ => {}
        }
    }
}

fn push(
    out: &mut Vec<(String, String)>,
    owner: Option<&str>,
    name: &syn::Ident,
    block: &syn::Block,
) {
    let tokens = block.to_token_stream();
    if leaf_count(tokens.clone()) < MIN_TOKENS {
        return;
    }
    let name = match owner {
        Some(o) => format!("{o}::{name}"),
        None => name.to_string(),
    };
    out.push((name, tokens.to_string()));
}

/// Tokens in a stream, counting into groups but not the delimiters.
fn leaf_count(tokens: proc_macro2::TokenStream) -> usize {
    tokens
        .into_iter()
        .map(|t| match t {
            proc_macro2::TokenTree::Group(g) => leaf_count(g.stream()),
            _ => 1,
        })
        .sum()
}

/// Read the baseline: one group per line, its locations joined by ` = `.
/// Blank lines and `#` comments are skipped.
pub fn read_baseline(root: &Path) -> Result<BTreeSet<Vec<Location>>> {
    let path = root.join(BASELINE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Ok(parse_baseline(&text))
}

fn parse_baseline(text: &str) -> BTreeSet<Vec<Location>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut group: Vec<Location> = l.split(" = ").map(|s| s.trim().to_string()).collect();
            group.sort();
            group
        })
        .collect()
}

/// One baseline line for a group.
pub fn baseline_line(group: &[Location]) -> String {
    group.join(" = ")
}

/// Compare the groups found with the baseline: groups that are new, and
/// baseline groups that no longer exist.
pub fn compare(
    found: &[Vec<Location>],
    baseline: &BTreeSet<Vec<Location>>,
) -> (Vec<Vec<Location>>, Vec<Vec<Location>>) {
    let found_set: BTreeSet<&Vec<Location>> = found.iter().collect();
    let new = found
        .iter()
        .filter(|g| !baseline.contains(*g))
        .cloned()
        .collect();
    let gone = baseline
        .iter()
        .filter(|g| !found_set.contains(g))
        .cloned()
        .collect();
    (new, gone)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn found(src: &str) -> Vec<(String, String)> {
        let file = syn::parse_file(src).unwrap();
        let mut out = Vec::new();
        items(&file.items, None, &mut out);
        out
    }

    /// A body comfortably over the threshold.
    const BODY: &str = "{ let mut out = String::new(); for b in bytes { out.push_str(&format!(\"{b:02x}\")); \
         if out.len() > 64 { break; } } let trimmed = out.trim().to_string(); \
         if trimmed.is_empty() { return None; } Some(trimmed) }";

    #[test]
    fn same_body_under_another_name_and_layout_is_found() {
        let src = format!(
            "fn a(bytes: &[u8]) -> Option<String> {BODY}\n\
             impl S {{ pub fn b(bytes: &[u8]) -> Option<String> {} }}\n",
            // Different line breaks and a comment: the tokens are the same.
            BODY.replace("; ", ";\n    // note\n    ")
        );
        let fns = found(&src);
        assert_eq!(fns.len(), 2);
        assert_eq!(fns[0].1, fns[1].1);
        assert_eq!(fns[1].0, "S::b");
    }

    #[test]
    fn tests_and_short_bodies_are_left_out() {
        let src = format!(
            "#[cfg(test)] mod tests {{ fn a(bytes: &[u8]) -> Option<String> {BODY} }}\n\
             #[test] fn t() {BODY}\n\
             fn short() -> u8 {{ 1 + 2 }}\n"
        );
        assert!(found(&src).is_empty());
    }

    #[test]
    fn baseline_round_trips_and_compares_both_ways() {
        let text = "# comment\n\nb x.rs f = a y.rs g\n";
        let baseline = parse_baseline(text);
        let listed = vec!["a y.rs g".to_string(), "b x.rs f".to_string()];
        assert!(baseline.contains(&listed));
        assert_eq!(baseline_line(&listed), "a y.rs g = b x.rs f");

        let new_group = vec!["c z.rs h".to_string(), "d z.rs i".to_string()];
        let (new, gone) = compare(std::slice::from_ref(&new_group), &baseline);
        assert_eq!(new, vec![new_group]);
        assert_eq!(gone, vec![listed.clone()]);
        let (new, gone) = compare(std::slice::from_ref(&listed), &baseline);
        assert!(new.is_empty() && gone.is_empty());
    }
}
