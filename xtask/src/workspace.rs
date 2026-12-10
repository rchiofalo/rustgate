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
    /// The `description` from its `Cargo.toml`.
    pub description: String,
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
        let groups = meta
            .metadata
            .and_then(|m| m.rustgate)
            .map(|g| g.groups)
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
            for dep in &pkg.dependencies {
                let runtime = matches!(dep.kind.as_deref(), None | Some("build"));
                if !runtime || !names.contains(&dep.name.as_str()) {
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
                    deps,
                    description: pkg.description.clone().unwrap_or_default(),
                },
            );
        }
        Ok(Self {
            root: meta.workspace_root,
            groups,
            crates,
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

    /// The group with id `id`.
    pub fn group(&self, id: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    /// A path relative to the repository root, for messages.
    pub fn relative<'a>(&self, path: &'a Path) -> &'a Path {
        path.strip_prefix(&self.root).unwrap_or(path)
    }
}
