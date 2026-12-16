// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Reads the workspace from `cargo metadata`: every crate under `crates/`,
//! its group, and the workspace crates it depends on.
//!
//! Facts come from where they are written: dependencies from each crate's
//! `Cargo.toml`, a crate's group from its `[package.metadata.rustgate]`, and
//! the group titles and drawing order from the root `Cargo.toml`
//! `[workspace.metadata.rustgate]`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// One architectural group, as listed in the root `Cargo.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct Group {
    /// Short id a crate names in its `[package.metadata.rustgate] group`.
    pub id: String,
    /// Title drawn on the group's box.
    pub title: String,
}

/// One workspace crate under `crates/`.
#[derive(Debug, Clone)]
pub struct Crate {
    /// Package name, e.g. `rustgate-core`.
    pub name: String,
    /// The crate's group id.
    pub group: String,
    /// Its README, `crates/<name>/README.md`.
    pub readme: PathBuf,
    /// The crate's directory.
    pub dir: PathBuf,
    /// Library and binary targets: a label (`lib`, `bin <name>`) and the
    /// target's root source file.
    pub targets: Vec<(String, PathBuf)>,
    /// Workspace crates it depends on (normal and build dependencies),
    /// mapped to whether every declaration of that dependency is optional.
    pub deps: BTreeMap<String, bool>,
    /// Workspace crates it lists only as dev-dependencies: its tests,
    /// examples and benches build against them, the crate itself does not.
    pub dev_deps: std::collections::BTreeSet<String>,
    /// The `description` from its `Cargo.toml`.
    pub description: String,
    /// Its `[features]`: each feature and what it turns on, as written.
    pub features: BTreeMap<String, Vec<String>>,
}

/// The workspace: groups in drawing order, and crates by name.
#[derive(Debug)]
pub struct Workspace {
    /// Repository root.
    pub root: PathBuf,
    /// Groups, in the order the workspace graph draws them.
    pub groups: Vec<Group>,
    /// Crates under `crates/`, by name.
    pub crates: BTreeMap<String, Crate>,
    /// Every dependency any workspace member declares (normal, dev or
    /// build), by package name and by the name it is renamed to.
    pub member_dependencies: std::collections::BTreeSet<String>,
    /// The `repository` URL the crates declare, if any: diagrams link each
    /// crate to its README there, since GitHub draws a diagram in a frame
    /// where relative links do not resolve.
    pub repository: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    workspace_root: PathBuf,
    #[serde(default)]
    metadata: Option<WorkspaceMetadata>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceMetadata {
    rustgate: Option<GroupList>,
}

#[derive(Debug, Deserialize)]
struct GroupList {
    groups: Vec<Group>,
    /// Dependencies allowed to point up the layers anyway.
    #[serde(default, rename = "layer-exceptions")]
    layer_exceptions: Vec<LayerException>,
}

/// A dependency from a crate on one in a group above its own, allowed by
/// the root `Cargo.toml` with the reason it is needed.
#[derive(Debug, Clone, Deserialize)]
pub struct LayerException {
    /// The depending crate.
    pub from: String,
    /// The crate it depends on.
    pub to: String,
    /// Why the dependency cannot point down the layers.
    pub reason: String,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    manifest_path: PathBuf,
    dependencies: Vec<Dependency>,
    targets: Vec<Target>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    metadata: Option<PackageMetadata>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct Target {
    kind: Vec<String>,
    name: String,
    src_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct PackageMetadata {
    rustgate: Option<CrateDescriptor>,
}

#[derive(Debug, Deserialize)]
struct CrateDescriptor {
    group: String,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    name: String,
    kind: Option<String>,
    optional: bool,
    #[serde(default)]
    rename: Option<String>,
}

impl Workspace {
    /// Load the workspace from `cargo metadata`.
    pub fn load() -> Result<Self> {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
        let output = Command::new(cargo)
            .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
            .output()
            .context("running cargo metadata")?;
        if !output.status.success() {
            bail!(
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let meta: Metadata =
            serde_json::from_slice(&output.stdout).context("parsing cargo metadata")?;
        Self::from_metadata(meta)
    }

    fn from_metadata(meta: Metadata) -> Result<Self> {
        let (groups, layer_exceptions) = meta
            .metadata
            .and_then(|m| m.rustgate)
            .map(|g| (g.groups, g.layer_exceptions))
            .context("root Cargo.toml has no [workspace.metadata.rustgate] groups")?;
        for g in &groups {
            // Group ids become Mermaid class and subgraph names.
            let valid = !g.id.is_empty()
                && g.id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            // Names the generated diagrams use themselves, and Mermaid
            // keywords, which it would read as syntax in `class` lines.
            const RESERVED: [&str; 14] = [
                "focus",
                "gated",
                "default",
                "end",
                "style",
                "class",
                "classdef",
                "click",
                "graph",
                "flowchart",
                "subgraph",
                "direction",
                "linkstyle",
                "call",
            ];
            if !valid || RESERVED.contains(&g.id.as_str()) {
                bail!(
                    "group id `{}` must be lowercase letters, digits and `_`, and not one of: {}",
                    g.id,
                    RESERVED.join(", ")
                );
            }
            if g.title.contains(['"', '`']) {
                bail!(
                    "group title `{}` must not contain quotes or backticks",
                    g.title
                );
            }
        }
        let crates_dir = meta.workspace_root.join("crates");
        let in_crates: Vec<&Package> = meta
            .packages
            .iter()
            .filter(|p| p.manifest_path.starts_with(&crates_dir))
            .collect();
        let names: Vec<&str> = in_crates.iter().map(|p| p.name.as_str()).collect();
        // Crates inherit `repository` from the workspace, so any one of them
        // gives it. Links use GitHub's `blob/main/...` layout, so only a
        // GitHub https URL makes crates clickable.
        let repository = in_crates
            .iter()
            .find_map(|p| p.repository.as_deref())
            .map(|r| r.trim_end_matches('/').trim_end_matches(".git").to_string())
            .filter(|r| {
                r.strip_prefix("https://github.com/").is_some_and(|rest| {
                    !rest.is_empty()
                        && rest.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')
                        })
                })
            });

        let mut crates = BTreeMap::new();
        for pkg in &in_crates {
            let group = pkg
                .metadata
                .as_ref()
                .and_then(|m| m.rustgate.as_ref())
                .map(|d| d.group.clone())
                .with_context(|| {
                    format!(
                        "{} has no [package.metadata.rustgate] group",
                        pkg.manifest_path.display()
                    )
                })?;
            if !groups.iter().any(|g| g.id == group) {
                bail!(
                    "{}: group `{group}` is not listed in the root [workspace.metadata.rustgate]",
                    pkg.manifest_path.display()
                );
            }
            let mut deps: BTreeMap<String, bool> = BTreeMap::new();
            let mut dev_deps = std::collections::BTreeSet::new();
            for dep in &pkg.dependencies {
                if !names.contains(&dep.name.as_str()) {
                    continue;
                }
                let runtime = matches!(dep.kind.as_deref(), None | Some("build"));
                if !runtime {
                    let _ = dev_deps.insert(dep.name.clone());
                    continue;
                }
                let optional = deps
                    .get(&dep.name)
                    .map_or(dep.optional, |prev| *prev && dep.optional);
                let _ = deps.insert(dep.name.clone(), optional);
            }
            let dir = pkg
                .manifest_path
                .parent()
                .context("manifest path has no parent")?;
            let targets = pkg
                .targets
                .iter()
                .filter_map(|t| {
                    // A library target can list several kinds at once
                    // (`["lib", "cdylib"]`); any library kind counts.
                    let is = |k: &str| t.kind.iter().any(|x| x == k);
                    if ["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"]
                        .iter()
                        .any(|k| is(k))
                    {
                        Some(("lib".to_string(), t.src_path.clone()))
                    } else if is("bin") {
                        Some((format!("bin {}", t.name), t.src_path.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            let _ = crates.insert(
                pkg.name.clone(),
                Crate {
                    name: pkg.name.clone(),
                    group,
                    readme: dir.join("README.md"),
                    dir: dir.to_path_buf(),
                    targets,
                    dev_deps: dev_deps
                        .into_iter()
                        .filter(|d| !deps.contains_key(d))
                        .collect(),
                    deps,
                    description: pkg.description.clone().unwrap_or_default(),
                    features: pkg.features.clone(),
                },
            );
        }
        check_layers(&groups, &crates, &layer_exceptions)?;
        let member_dependencies = meta
            .packages
            .iter()
            .flat_map(|p| &p.dependencies)
            .flat_map(|d| std::iter::once(d.name.clone()).chain(d.rename.clone()))
            .collect();
        Ok(Self {
            root: meta.workspace_root,
            groups,
            crates,
            member_dependencies,
            repository,
        })
    }

    /// Crates that depend on `name`, with whether that dependency is optional.
    pub fn dependents(&self, name: &str) -> Vec<(&Crate, bool)> {
        self.crates
            .values()
            .filter_map(|c| c.deps.get(name).map(|optional| (c, *optional)))
            .collect()
    }

    /// `[workspace.dependencies]` entries of the root `Cargo.toml` that no
    /// workspace member declares.
    pub fn unused_workspace_dependencies(&self, root_manifest: &str) -> Vec<String> {
        workspace_dependency_names(root_manifest)
            .into_iter()
            .filter(|name| !self.member_dependencies.contains(name))
            .collect()
    }

    /// The group with id `id`.
    pub fn group(&self, id: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    /// A path relative to the repository root, for messages.
    pub fn relative<'a>(&self, path: &'a Path) -> &'a Path {
        path.strip_prefix(&self.root).unwrap_or(path)
    }
}

/// The keys of the `[workspace.dependencies]` table in a root manifest:
/// `name = ...` lines in the table and `[workspace.dependencies.name]`
/// sub-tables.
fn workspace_dependency_names(manifest: &str) -> Vec<String> {
    const TABLE: &str = "[workspace.dependencies]";
    const SUB: &str = "[workspace.dependencies.";
    let mut names = Vec::new();
    let mut inside = false;
    // Open `{`/`[` of a value that spans lines: `key = ...` inside one is
    // part of that value, not a new entry.
    let mut depth = 0i32;
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if depth > 0 {
            depth += nesting(line);
            continue;
        }
        if line.starts_with('[') {
            inside = line == TABLE;
            if let Some(rest) = line.strip_prefix(SUB)
                && let Some(name) = rest.strip_suffix(']')
            {
                names.push(name.trim().trim_matches('"').to_string());
            }
            continue;
        }
        if !inside {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            depth = nesting(value);
            let key = key.trim().trim_matches('"');
            // A key, not the continuation of a multi-line value.
            if !key.is_empty()
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                names.push(key.to_string());
            }
        }
    }
    names
}

/// Brackets and braces a line opens minus those it closes, outside
/// strings.
fn nesting(line: &str) -> i32 {
    let mut depth = 0;
    let mut in_string = false;
    for c in line.chars() {
        match c {
            '"' => in_string = !in_string,
            '{' | '[' if !in_string => depth += 1,
            '}' | ']' if !in_string => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// Fail if a crate depends (normal or build dependency) on a crate in a
/// group above its own, unless `exceptions` allows that exact edge. Groups
/// are listed top to bottom, so a crate may depend on its own group and the
/// groups after it. An exception that no longer matches an upward edge is
/// an error too, so the list cannot outlive what it excuses.
fn check_layers(
    groups: &[Group],
    crates: &BTreeMap<String, Crate>,
    exceptions: &[LayerException],
) -> Result<()> {
    if let Some(e) = exceptions.iter().find(|e| e.reason.trim().is_empty()) {
        bail!(
            "layer-exceptions entry {} -> {} needs a reason",
            e.from,
            e.to
        );
    }
    let rank = |id: &str| groups.iter().position(|g| g.id == id);
    let mut upward = Vec::new();
    let mut used = vec![false; exceptions.len()];
    for c in crates.values() {
        for dep in c.deps.keys() {
            let Some(d) = crates.get(dep) else { continue };
            if rank(&d.group) >= rank(&c.group) {
                continue;
            }
            match exceptions
                .iter()
                .position(|e| e.from == c.name && e.to == d.name)
            {
                Some(i) => used[i] = true,
                None => upward.push(format!(
                    "  {} ({}) depends on {} ({})",
                    c.name, c.group, d.name, d.group
                )),
            }
        }
    }
    let stale: Vec<String> = exceptions
        .iter()
        .zip(&used)
        .filter(|(_, used)| !**used)
        .map(|(e, _)| format!("  {} -> {}", e.from, e.to))
        .collect();
    if upward.is_empty() && stale.is_empty() {
        return Ok(());
    }
    let mut msg = String::new();
    if !upward.is_empty() {
        msg.push_str(&format!(
            "dependencies point up the crate layers (groups in the root Cargo.toml are \
             listed top to bottom; a crate may depend only on its own group and the ones \
             below it):\n{}\nMove the code that needs the higher crate up a layer, put a \
             crate in a different group, or, if neither is possible, add the edge to \
             [workspace.metadata.rustgate] layer-exceptions with the reason.\n",
            upward.join("\n")
        ));
    }
    if !stale.is_empty() {
        msg.push_str(&format!(
            "layer-exceptions lists edges that are no longer upward dependencies; remove \
             them:\n{}\n",
            stale.join("\n")
        ));
    }
    bail!("{}", msg.trim_end())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn groups() -> Vec<Group> {
        ["top", "mid", "low"]
            .iter()
            .map(|id| Group {
                id: (*id).to_string(),
                title: id.to_uppercase(),
            })
            .collect()
    }

    fn krate(name: &str, group: &str, deps: &[&str]) -> (String, Crate) {
        (
            name.to_string(),
            Crate {
                name: name.to_string(),
                group: group.to_string(),
                readme: PathBuf::new(),
                dir: PathBuf::new(),
                targets: Vec::new(),
                deps: deps.iter().map(|d| ((*d).to_string(), false)).collect(),
                dev_deps: Default::default(),
                description: String::new(),
                features: BTreeMap::new(),
            },
        )
    }

    #[test]
    fn workspace_dependency_names_reads_keys_not_values() {
        let manifest = "\
[workspace]
members = [\"a\"]

[workspace.dependencies]
tokio = { version = \"1\", features = [
    \"rt\",
] }
# commented = \"1\"
rustls = { version = \"0.23\", default-features = false, features = [\"std\"] }
multi = {
    version = \"1\",
    default-features = false,
}
plain = \"2\"

[workspace.dependencies.sub]
version = \"3\"

[workspace.lints.rust]
unsafe_code = \"forbid\"
";
        assert_eq!(
            workspace_dependency_names(manifest),
            ["tokio", "rustls", "multi", "plain", "sub"]
        );
    }

    fn exception(from: &str, to: &str) -> LayerException {
        LayerException {
            from: from.to_string(),
            to: to.to_string(),
            reason: "test".to_string(),
        }
    }

    #[test]
    fn downward_and_same_group_dependencies_pass() {
        let crates = BTreeMap::from([
            krate("a", "top", &["b", "c"]),
            krate("b", "mid", &["c", "b2"]),
            krate("b2", "mid", &[]),
            krate("c", "low", &[]),
        ]);
        assert!(check_layers(&groups(), &crates, &[]).is_ok());
    }

    #[test]
    fn an_upward_dependency_fails_and_names_the_edge() {
        let crates = BTreeMap::from([krate("a", "top", &[]), krate("c", "low", &["a"])]);
        let err = check_layers(&groups(), &crates, &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("c (low) depends on a (top)"), "{err}");
    }

    #[test]
    fn an_exception_allows_exactly_its_edge() {
        let crates = BTreeMap::from([
            krate("a", "top", &[]),
            krate("b", "mid", &["a"]),
            krate("c", "low", &["a"]),
        ]);
        let err = check_layers(&groups(), &crates, &[exception("c", "a")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("b (mid) depends on a (top)"), "{err}");
        assert!(!err.contains("c (low)"), "{err}");
        assert!(
            check_layers(
                &groups(),
                &crates,
                &[exception("c", "a"), exception("b", "a")]
            )
            .is_ok()
        );
    }

    #[test]
    fn an_exception_needs_a_reason() {
        let crates = BTreeMap::from([krate("a", "top", &[]), krate("c", "low", &["a"])]);
        let mut e = exception("c", "a");
        e.reason = " ".to_string();
        let err = check_layers(&groups(), &crates, &[e])
            .unwrap_err()
            .to_string();
        assert!(err.contains("needs a reason"), "{err}");
    }

    #[test]
    fn a_stale_exception_fails() {
        let crates = BTreeMap::from([krate("a", "top", &["c"]), krate("c", "low", &[])]);
        let err = check_layers(&groups(), &crates, &[exception("c", "a")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("no longer upward"), "{err}");
        assert!(err.contains("c -> a"), "{err}");
    }
}
