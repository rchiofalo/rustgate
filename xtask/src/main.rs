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
//! - `cargo xtask affected <base> [--names]`: list the crates a change
//!   reaches, against the merge base with `<base>`: those it changes, those
//!   that build against them and those whose tests use them. `--names`
//!   prints only the crate names, one per line. CI writes the report to the
//!   job summary of every pull request.
//!
//! The graphs are generated from `Cargo.toml`: dependencies from each
//! crate's manifest, its group from `[package.metadata.rustgate]`, and the
//! group titles from the root `[workspace.metadata.rustgate]`.

mod affected;
mod duplicates;
mod modules;
mod refs;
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let check = match args.first().map(String::as_str) {
        Some("sync") => false,
        Some("check") => true,
        Some("affected") => return affected(&args[1..]),
        _ => bail!("usage: cargo xtask <sync|check|affected <base> [--names]>"),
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

    // Problems `sync` cannot fix: each is a list of lines under a heading
    // that says what to do.
    let mut problems: Vec<(String, Vec<String>)> = Vec::new();
    if !cycles.is_empty() {
        problems.push((
            "these modules use each other in a loop; move what one of them needs from the \
             other into a module both can use:"
                .into(),
            cycles,
        ));
    }
    if !undocumented.is_empty() {
        problems.push((
            "these public functions have no doc comment; add a `///` line saying what each \
             one does:"
                .into(),
            undocumented,
        ));
    }
    references(&ws, &mut changes, &mut problems)?;
    dependencies(&ws, &mut problems)?;
    duplicates(&ws, &mut problems)?;

    if check {
        if !changes.is_empty() {
            eprintln!("these generated files are out of date; run `cargo xtask sync` and commit:");
            for (path, _) in &changes {
                eprintln!("  {}", path.display());
            }
        }
    } else {
        for (path, text) in &changes {
            let full = ws.root.join(path);
            std::fs::write(&full, text).with_context(|| format!("writing {}", full.display()))?;
        }
        println!("updated {} file(s)", changes.len());
    }
    for (heading, lines) in &problems {
        eprintln!("{heading}");
        for line in lines {
            eprintln!("  {line}");
        }
    }
    if !problems.is_empty() || (check && !changes.is_empty()) {
        return Ok(ExitCode::FAILURE);
    }
    if check {
        println!("all generated files are current and every check passed");
    }
    Ok(ExitCode::SUCCESS)
}

/// The generated reference pages, and the checks on the hand-written ones.
fn references(
    ws: &Workspace,
    changes: &mut Vec<(PathBuf, String)>,
    problems: &mut Vec<(String, Vec<String>)>,
) -> Result<()> {
    let cli_source = read(&ws.root.join(refs::CLI_SOURCE))?;
    let cli_page = ws.root.join(refs::CLI_PAGE);
    let old = if cli_page.exists() {
        read(&cli_page)?
    } else {
        String::new()
    };
    let (page, cli_problems) =
        refs::cli_page(&cli_source, &refs::Definitions::from_workspace(ws)?)?;
    update(ws, &cli_page, &old, page, changes);
    if !cli_problems.is_empty() {
        problems.push((
            format!(
                "{} cannot describe these arguments of {} faithfully:",
                refs::CLI_PAGE,
                refs::CLI_SOURCE
            ),
            cli_problems,
        ));
    }

    let features_page = ws.root.join(refs::FEATURES_PAGE);
    let text = read(&features_page)?;
    let new = refs::splice_features(&text, &refs::features_block(ws))?;
    let unlisted = refs::unlisted_server_features(ws, &new);
    update(ws, &features_page, &text, new, changes);
    if !unlisted.is_empty() {
        problems.push((
            format!(
                "these rustgate-server features are missing from the top-level tables of {}; \
                 add a row for each:",
                refs::FEATURES_PAGE
            ),
            unlisted.into_iter().map(|f| format!("`{f}`")).collect(),
        ));
    }

    let audit = refs::audit_problems(
        &refs::audit_events(ws)?,
        &read(&ws.root.join(refs::AUDIT_PAGE))?,
    );
    if !audit.is_empty() {
        problems.push((
            format!(
                "{} does not match the audit events in the code:",
                refs::AUDIT_PAGE
            ),
            audit,
        ));
    }
    let metrics = refs::metric_problems(
        &refs::metrics(ws)?,
        &read(&ws.root.join(refs::METRICS_PAGE))?,
    );
    if !metrics.is_empty() {
        problems.push((
            format!(
                "{} does not match the metrics the code registers:",
                refs::METRICS_PAGE
            ),
            metrics,
        ));
    }
    Ok(())
}

/// `[workspace.dependencies]` entries no member uses. Cargo's own lint for
/// this stays a warning (see the root `Cargo.toml`), so it is enforced here.
fn dependencies(ws: &Workspace, problems: &mut Vec<(String, Vec<String>)>) -> Result<()> {
    let manifest = read(&ws.root.join("Cargo.toml"))?;
    let unused = ws.unused_workspace_dependencies(&manifest);
    if !unused.is_empty() {
        problems.push((
            "these [workspace.dependencies] entries in Cargo.toml are used by no crate; \
             remove them:"
                .into(),
            unused,
        ));
    }
    Ok(())
}

/// Functions with copied bodies that the baseline does not list, and
/// baseline entries that are no longer copies.
fn duplicates(ws: &Workspace, problems: &mut Vec<(String, Vec<String>)>) -> Result<()> {
    let found = duplicates::find(ws)?;
    let baseline = duplicates::read_baseline(&ws.root)?;
    let (new, gone) = duplicates::compare(&found, &baseline);
    if !new.is_empty() {
        problems.push((
            format!(
                "these functions have the same body (at least {} tokens); move it into one \
                 shared function and call that. If the copy is deliberate, add the line \
                 shown to {} with a comment saying why:",
                duplicates::MIN_TOKENS,
                duplicates::BASELINE
            ),
            new.iter().map(|g| duplicates::baseline_line(g)).collect(),
        ));
    }
    if !gone.is_empty() {
        problems.push((
            format!(
                "these lines of {} no longer match a copy; remove them:",
                duplicates::BASELINE
            ),
            gone.iter().map(|g| duplicates::baseline_line(g)).collect(),
        ));
    }
    Ok(())
}

/// `cargo xtask affected <base> [--names]`: print the crates a change
/// reaches.
fn affected(args: &[String]) -> Result<ExitCode> {
    let (base, names) = match args {
        [base] => (base, false),
        [base, flag] if flag == "--names" => (base, true),
        _ => bail!("usage: cargo xtask affected <base> [--names]"),
    };
    let ws = Workspace::load()?;
    let files = affected::changed_files(&ws.root, base)?;
    let report = affected::affected(&ws, &files);
    if names {
        for name in report.all(&ws) {
            println!("{name}");
        }
    } else {
        print!("{}", affected::markdown(&ws, &report, base));
    }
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
