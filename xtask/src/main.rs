// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Repository tasks for rustgate.
//!
//! - `cargo xtask sync`: write the generated blocks into every README: the
//!   workspace graph in the root README, and at the end of each crate's
//!   README its dependency graph, its module graph and every function it
//!   defines.
//! - `cargo xtask check`: fail if any generated block is out of date. CI
//!   runs it; on failure, run `cargo xtask sync` and commit.
//!
//! The graphs are generated from `Cargo.toml`: dependencies from each
//! crate's manifest, its group from `[package.metadata.rustgate]`, and the
//! group titles from the root `[workspace.metadata.rustgate]`.

mod modules;
mod render;
mod workspace;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

use crate::render::{MD_BEGIN, MD_END};
use crate::workspace::Workspace;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let mode = std::env::args().nth(1);
    let check = match mode.as_deref() {
        Some("sync") => false,
        Some("check") => true,
        _ => bail!("usage: cargo xtask <sync|check>"),
    };
    let ws = Workspace::load()?;
    let mut changes: Vec<(PathBuf, String)> = Vec::new();
    let mut cycles: Vec<String> = Vec::new();
    let mut undocumented: Vec<String> = Vec::new();

    let root_readme = ws.root.join("README.md");
    let text = read(&root_readme)?;
    let block = render::workspace_block(&ws);
    // Only the generated block is checked: hand-written diagrams elsewhere
    // in the README are not this tool's to judge.
    render::validate(&block)
        .map_err(|e| anyhow::anyhow!("README.md: generated diagram is malformed: {e}"))?;
    let new = render::splice(&text, &block)
        .map_err(|e| anyhow::anyhow!("README.md: {e}"))?
        .with_context(|| {
            format!(
                "README.md has no generated block ({MD_BEGIN} ... {MD_END}) under ## Architecture"
            )
        })?;
    update(&ws, &root_readme, &text, new, &mut changes);

    // The docs site's crate page carries the same graph and the crate list.
    let site_page = ws.root.join("docs-site/src/architecture/crates.md");
    if site_page.exists() {
        let text = read(&site_page)?;
        let block = render::site_crates_block(&ws);
        render::validate(&block).map_err(|e| {
            anyhow::anyhow!("docs-site crates page: generated diagram is malformed: {e}")
        })?;
        let new = render::splice(&text, &block)
            .map_err(|e| anyhow::anyhow!("docs-site crates page: {e}"))?
            .with_context(|| {
                format!(
                    "{} has no generated block",
                    ws.relative(&site_page).display()
                )
            })?;
        update(&ws, &site_page, &text, new, &mut changes);
    }

    for c in ws.crates.values() {
        if !c.readme.exists() {
            anyhow::bail!(
                "{} has no README.md: every crate needs one. Create it with a title and a short \
                 description, then run `cargo xtask sync` to add the generated maps.",
                c.name
            );
        }
        let text = read(&c.readme)?;
        let mut targets = Vec::new();
        for (label, root) in &c.targets {
            let mods = modules::read(&c.dir, root)?;
            for cycle in modules::cycles(&mods) {
                cycles.push(format!("  {} ({label}): {}", c.name, cycle.join(", ")));
            }
            for (name, file) in modules::undocumented(&mods) {
                undocumented.push(format!(
                    "  {} ({label}): {name} in {}",
                    c.name,
                    file.display()
                ));
            }
            targets.push((label.clone(), mods));
        }
        let block = render::crate_block(&ws, c, &targets);
        render::validate(&block).map_err(|e| {
            anyhow::anyhow!(
                "{}: generated diagram is malformed: {e}",
                ws.relative(&c.readme).display()
            )
        })?;
        // A README without a block gets one appended, like every other.
        let new = render::splice(&text, &block)
            .map_err(|e| anyhow::anyhow!("{}: {e}", ws.relative(&c.readme).display()))?
            .unwrap_or_else(|| format!("{}\n\n{block}\n", text.trim_end()));
        update(&ws, &c.readme, &text, new, &mut changes);
    }

    if !cycles.is_empty() {
        bail!(
            "these modules use each other in a loop; move what one of them needs from the \
             other into a module both can use:\n{}",
            cycles.join("\n")
        );
    }
    if !undocumented.is_empty() {
        bail!(
            "these public functions have no doc comment; add a `///` line saying what each \
             one does:\n{}",
            undocumented.join("\n")
        );
    }
    if check {
        if changes.is_empty() {
            println!("all crate graphs are current");
            return Ok(ExitCode::SUCCESS);
        }
        eprintln!("these generated blocks are out of date; run `cargo xtask sync` and commit:");
        for (path, _) in &changes {
            eprintln!("  {}", path.display());
        }
        return Ok(ExitCode::FAILURE);
    }
    for (path, text) in &changes {
        let full = ws.root.join(path);
        std::fs::write(&full, text).with_context(|| format!("writing {}", full.display()))?;
    }
    println!("updated {} file(s)", changes.len());
    Ok(ExitCode::SUCCESS)
}

/// A README's text, with Windows line endings read as `\n` so a checkout
/// with `core.autocrlf` does not look stale.
fn read(path: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text.replace("\r\n", "\n"))
}

/// Note `path` as stale when its new text differs. Nothing is written
/// here: `run` writes every changed file only after all of them were
/// generated without error, so a failure part-way leaves no file half done.
fn update(
    ws: &Workspace,
    path: &Path,
    old: &str,
    new: String,
    changes: &mut Vec<(PathBuf, String)>,
) {
    if old != new {
        changes.push((ws.relative(path).to_path_buf(), new));
    }
}
