// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! `cargo xtask affected <base>`: which crates a change reaches.
//!
//! The changed files (against the merge base with `<base>`, including
//! uncommitted work) are mapped to the crates that own them, then the
//! dependency graph is walked backwards: every crate that builds against
//! a changed crate, directly or through others, is affected too, and so
//! are the crates whose tests, examples or benches use one of those.
//! CI prints the report in the job summary of every pull request, so a
//! reviewer sees how far a change reaches before reading it.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::workspace::Workspace;

/// Files at the repository root that every crate builds with: a change to
/// any of them affects the whole workspace.
const WORKSPACE_WIDE: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "clippy.toml",
    ".cargo/config.toml",
];

/// How far a set of changed files reaches.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The workspace-wide files that changed; when any did, every crate is
    /// affected.
    pub workspace_wide: Vec<String>,
    /// Crates with a changed file other than Markdown.
    pub changed: BTreeSet<String>,
    /// Crates that build against a changed crate, directly or through
    /// other crates, and did not change themselves.
    pub dependents: BTreeSet<String>,
    /// Crates whose tests, examples or benches use a changed or dependent
    /// crate, while the crate itself does not build against one.
    pub tests_only: BTreeSet<String>,
    /// Crates where only Markdown changed.
    pub docs_only: BTreeSet<String>,
    /// Whether `CHANGELOG.md` changed.
    pub changelog: bool,
}

impl Report {
    /// Every affected crate: changed, dependent or tests only. All of them
    /// when a workspace-wide file changed.
    pub fn all<'a>(&'a self, ws: &'a Workspace) -> BTreeSet<&'a str> {
        if !self.workspace_wide.is_empty() {
            return ws.crates.keys().map(String::as_str).collect();
        }
        self.changed
            .iter()
            .chain(&self.dependents)
            .chain(&self.tests_only)
            .map(String::as_str)
            .collect()
    }
}

/// Map changed files (relative to the repository root) to the crates they
/// reach.
pub fn affected(ws: &Workspace, files: &[PathBuf]) -> Report {
    let mut report = Report::default();
    let mut docs = BTreeSet::new();
    for file in files {
        if let Some(name) = file.to_str()
            && WORKSPACE_WIDE.contains(&name)
        {
            report.workspace_wide.push(name.to_string());
            continue;
        }
        if file == Path::new("CHANGELOG.md") {
            report.changelog = true;
            continue;
        }
        let owner = ws
            .crates
            .values()
            .find(|c| file.starts_with(ws.relative(&c.dir)));
        if let Some(c) = owner {
            if file.extension().is_some_and(|e| e == "md") {
                let _ = docs.insert(c.name.clone());
            } else {
                let _ = report.changed.insert(c.name.clone());
            }
        }
    }

    // Walk dependents breadth first: anything that builds against a
    // reached crate is reached.
    let mut reached: BTreeSet<String> = report.changed.clone();
    let mut frontier: Vec<String> = reached.iter().cloned().collect();
    while let Some(name) = frontier.pop() {
        for (dependent, _) in ws.dependents(&name) {
            if reached.insert(dependent.name.clone()) {
                frontier.push(dependent.name.clone());
            }
        }
    }
    report.tests_only = ws
        .crates
        .values()
        .filter(|c| !reached.contains(&c.name) && c.dev_deps.iter().any(|d| reached.contains(d)))
        .map(|c| c.name.clone())
        .collect();
    report.dependents = reached.difference(&report.changed).cloned().collect();
    // Documentation changes are worth listing only for crates the change
    // does not otherwise reach.
    if report.workspace_wide.is_empty() {
        report.docs_only = docs
            .into_iter()
            .filter(|d| !reached.contains(d) && !report.tests_only.contains(d))
            .collect();
    }
    report
}

/// Files changed since the merge base of `base` and `HEAD`, including
/// uncommitted changes. Renames are listed as the old and the new path.
pub fn changed_files(root: &Path, base: &str) -> Result<Vec<PathBuf>> {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            "--merge-base",
            base,
        ])
        .output()
        .context("running git diff")?;
    if !output.status.success() {
        bail!(
            "git diff against `{base}` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8(output.stdout).context("git printed a non-UTF-8 path")?;
    Ok(text
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .collect())
}

/// The report as Markdown, for a CI job summary or a terminal.
pub fn markdown(ws: &Workspace, report: &Report, base: &str) -> String {
    let total = ws.crates.len();
    let list = |names: &BTreeSet<String>| {
        names
            .iter()
            .map(|n| format!("`{n}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!("## Crates this change affects (against `{base}`)\n\n");
    if !report.workspace_wide.is_empty() {
        let _ = writeln!(
            out,
            "**All {total} crates**: {} changed, and every crate builds with it.\n",
            report
                .workspace_wide
                .iter()
                .map(|f| format!("`{f}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    } else if report.changed.is_empty() && report.tests_only.is_empty() {
        out.push_str("No crate's code changed.\n\n");
    } else {
        let sections = [
            ("Changed", &report.changed),
            ("Build against a changed crate", &report.dependents),
            ("Only their tests use an affected crate", &report.tests_only),
        ];
        for (title, names) in sections {
            if !names.is_empty() {
                let _ = writeln!(out, "- **{title} ({}):** {}", names.len(), list(names));
            }
        }
        let reached = report.all(ws).len();
        let _ = writeln!(out, "\n{reached} of {total} crates affected.\n");
    }
    if !report.docs_only.is_empty() {
        let _ = writeln!(out, "Documentation only: {}.\n", list(&report.docs_only));
    }
    if !report.changed.is_empty() && !report.changelog {
        out.push_str(
            "Crate code changed but `CHANGELOG.md` did not. Add an entry under \
             `[Unreleased]` unless the change is invisible to users.\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::workspace::Crate;

    /// A workspace of `(name, deps, dev_deps)` under `/ws/crates`.
    fn ws(crates: &[(&str, &[&str], &[&str])]) -> Workspace {
        let crates: BTreeMap<String, Crate> = crates
            .iter()
            .map(|(name, deps, dev)| {
                let dir = PathBuf::from(format!("/ws/crates/{name}"));
                (
                    (*name).to_string(),
                    Crate {
                        name: (*name).to_string(),
                        group: "g".to_string(),
                        readme: dir.join("README.md"),
                        dir,
                        targets: Vec::new(),
                        deps: deps.iter().map(|d| ((*d).to_string(), false)).collect(),
                        dev_deps: dev.iter().map(|d| (*d).to_string()).collect(),
                        description: String::new(),
                        features: BTreeMap::new(),
                    },
                )
            })
            .collect();
        Workspace {
            root: "/ws".into(),
            groups: Vec::new(),
            crates,
            member_dependencies: Default::default(),
            repository: None,
        }
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    fn files(paths: &[&str]) -> Vec<PathBuf> {
        paths.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn dependents_are_reached_through_other_crates() {
        let ws = ws(&[
            ("core", &[], &[]),
            ("cot", &["core"], &[]),
            ("router", &["cot"], &[]),
            ("http", &[], &["router"]),
            ("lone", &[], &[]),
        ]);
        let report = affected(&ws, &files(&["crates/core/src/lib.rs"]));
        assert_eq!(report.changed, set(&["core"]));
        assert_eq!(report.dependents, set(&["cot", "router"]));
        assert_eq!(report.tests_only, set(&["http"]));
        assert_eq!(
            report.all(&ws).into_iter().collect::<Vec<_>>(),
            ["core", "cot", "http", "router"]
        );
    }

    #[test]
    fn markdown_and_files_outside_crates_reach_nothing() {
        let ws = ws(&[("core", &[], &[]), ("cot", &["core"], &[])]);
        let report = affected(
            &ws,
            &files(&["crates/core/README.md", "docs/guide.md", ".github/ci.yml"]),
        );
        assert!(report.changed.is_empty());
        assert!(report.dependents.is_empty());
        assert_eq!(report.docs_only, set(&["core"]));
        assert!(report.all(&ws).is_empty());
    }

    #[test]
    fn a_workspace_wide_file_reaches_every_crate() {
        let ws = ws(&[("core", &[], &[]), ("cot", &[], &[])]);
        let report = affected(&ws, &files(&["Cargo.lock", "crates/core/README.md"]));
        assert_eq!(report.workspace_wide, ["Cargo.lock"]);
        assert_eq!(report.all(&ws).len(), 2);
        assert!(report.docs_only.is_empty());
        // A crate's own Cargo.toml is that crate's, not the workspace's.
        let report = affected(&ws, &files(&["crates/cot/Cargo.toml"]));
        assert!(report.workspace_wide.is_empty());
        assert_eq!(report.changed, set(&["cot"]));
    }

    #[test]
    fn a_crate_name_that_prefixes_another_is_not_confused_with_it() {
        let ws = ws(&[("core", &[], &[]), ("core-extra", &[], &[])]);
        let report = affected(&ws, &files(&["crates/core-extra/src/lib.rs"]));
        assert_eq!(report.changed, set(&["core-extra"]));
    }

    #[test]
    fn markdown_notes_a_missing_changelog_entry() {
        let ws = ws(&[("core", &[], &[])]);
        let report = affected(&ws, &files(&["crates/core/src/lib.rs"]));
        assert!(markdown(&ws, &report, "main").contains("`CHANGELOG.md` did not"));
        let report = affected(&ws, &files(&["crates/core/src/lib.rs", "CHANGELOG.md"]));
        assert!(!markdown(&ws, &report, "main").contains("CHANGELOG"));
    }
}
