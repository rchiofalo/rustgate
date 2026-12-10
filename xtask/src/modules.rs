// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Reads a crate's modules and functions from its source with `syn`.
//!
//! Starting at a target's root file (`src/lib.rs`, `src/main.rs`), it
//! follows `mod` declarations to every module, and records which modules
//! each one uses (`crate::`, `super::`, `self::` and child paths) and every
//! function it defines: free functions, methods, trait methods, trait impl
//! methods, `extern` functions, functions nested inside other functions
//! (including methods of types declared there and functions in `const`
//! blocks), and functions written in the crate's own `macro_rules!`
//! bodies.
//!
//! Test code is left out: anything behind a `cfg` that requires `test`
//! (`cfg(test)`, `cfg(all(test, ...))`), and functions marked `#[test]`,
//! `#[tokio::test]` or similar. Code a build script generates or another
//! crate's macro expands to is not seen, since only this crate's source
//! files are read.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use syn::visit::Visit;

/// One module of a crate target.
#[derive(Debug, Clone)]
pub struct Module {
    /// Path inside the target: `""` for the root, `a::b` below it.
    pub path: String,
    /// Source file, relative to the crate directory.
    pub file: PathBuf,
    /// `cfg` gates on the module and its parents, outermost first, other
    /// than ones that only mean "not under test".
    pub cfg: Vec<String>,
    /// Modules this one uses, by path.
    pub uses: BTreeSet<String>,
    /// Functions defined in this module (not in its child modules).
    pub functions: Vec<Function>,
}

/// One function.
#[derive(Debug, Clone)]
pub struct Function {
    /// The function's name.
    pub name: String,
    /// What kind of function it is, e.g. `fn`, `method`, `trait method`.
    pub kind: String,
    /// The type, trait or function it belongs to, if any.
    pub owner: Option<String>,
    /// `pub`, `pub(crate)`, `private`, or `trait` for trait impl methods.
    pub visibility: String,
    /// `cfg` gates on the function and on the impl, trait or function
    /// around it, outermost first. The module's own gates are shown on the
    /// module.
    pub cfg: Vec<String>,
    /// The first sentence of its doc comment.
    pub doc: Option<String>,
}

/// Read a target's module tree, starting at its root file.
pub fn read(crate_dir: &Path, root_file: &Path) -> Result<Vec<Module>> {
    let text = read_source(root_file)?;
    let file =
        syn::parse_file(&text).with_context(|| format!("parsing {}", root_file.display()))?;
    let dir = root_file.parent().unwrap_or(Path::new("."));
    let mut found = Vec::new();
    walk(
        &file.items,
        &Where {
            crate_dir,
            source: root_file,
            children: dir,
            file_dir: dir,
            inline: false,
        },
        "",
        &[],
        &mut found,
    )?;
    let known: BTreeSet<String> = found.iter().map(|(m, _)| m.path.clone()).collect();
    Ok(found
        .into_iter()
        .map(|(mut module, raw)| {
            module.uses = raw
                .into_iter()
                .filter_map(|segs| resolve(&module.path, &segs, &known))
                .filter(|target| {
                    target != &module.path && !module.path.starts_with(&format!("{target}::"))
                })
                .collect();
            module
        })
        .collect())
}

fn read_source(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Where a module's items sit.
struct Where<'a> {
    crate_dir: &'a Path,
    /// The file the items were read from.
    source: &'a Path,
    /// Folder its `mod x;` children are looked up in.
    children: &'a Path,
    /// Folder of the file it was read from, for `#[path]`.
    file_dir: &'a Path,
    /// Whether it is an inline `mod x { ... }` block.
    inline: bool,
}

type Found = Vec<(Module, Vec<Vec<String>>)>;

fn walk(
    items: &[syn::Item],
    at: &Where<'_>,
    path: &str,
    cfg: &[String],
    out: &mut Found,
) -> Result<()> {
    let mut paths = Paths::default();
    let mut functions = Vec::new();
    for item in items {
        if is_test(item_attrs(item)) {
            continue;
        }
        if !matches!(item, syn::Item::Mod(_)) {
            paths.visit_item(item);
        }
        collect(item, &[], &mut functions);
    }
    let file = at
        .source
        .strip_prefix(at.crate_dir)
        .unwrap_or(at.source)
        .to_path_buf();
    out.push((
        Module {
            path: path.to_string(),
            file,
            cfg: cfg.to_vec(),
            uses: BTreeSet::new(),
            functions,
        },
        paths.0,
    ));
    for item in items {
        let syn::Item::Mod(m) = item else { continue };
        if is_test(&m.attrs) {
            continue;
        }
        let name = m.ident.to_string();
        let child = if path.is_empty() {
            name.clone()
        } else {
            format!("{path}::{name}")
        };
        let child_cfg = joined(cfg, &cfg_gates(&m.attrs));
        if let Some((_, inner)) = &m.content {
            let children = at.children.join(&name);
            walk(
                inner,
                &Where {
                    crate_dir: at.crate_dir,
                    source: at.source,
                    children: &children,
                    file_dir: at.file_dir,
                    inline: true,
                },
                &child,
                &child_cfg,
                out,
            )?;
            continue;
        }
        let (file, children) = if let Some(rel) = path_attr(&m.attrs) {
            let base = if at.inline { at.children } else { at.file_dir };
            let f = base.join(rel);
            let kids = f.parent().map(Path::to_path_buf).unwrap_or_default();
            (Some(f), kids)
        } else {
            let file = [
                at.children.join(format!("{name}.rs")),
                at.children.join(&name).join("mod.rs"),
            ]
            .into_iter()
            .find(|p| p.exists());
            (file, at.children.join(&name))
        };
        let Some(file) = file else {
            // A `mod x;` whose file is generated at build time (e.g. by a
            // build script): nothing to read.
            continue;
        };
        let text = read_source(&file)?;
        let parsed =
            syn::parse_file(&text).with_context(|| format!("parsing {}", file.display()))?;
        let file_dir = file
            .parent()
            .map_or_else(|| children.clone(), Path::to_path_buf);
        walk(
            &parsed.items,
            &Where {
                crate_dir: at.crate_dir,
                source: &file,
                children: &children,
                file_dir: &file_dir,
                inline: false,
            },
            &child,
            &child_cfg,
            out,
        )?;
    }
    Ok(())
}

/// `outer` followed by `inner`.
fn joined(outer: &[String], inner: &[String]) -> Vec<String> {
    outer.iter().chain(inner).cloned().collect()
}

/// Functions an item defines, including those nested in function bodies.
/// `cfg` holds the gates of whatever encloses the item inside its module
/// (an enclosing function), outermost first.
fn collect(item: &syn::Item, cfg: &[String], out: &mut Vec<Function>) {
    if is_test(item_attrs(item)) {
        return;
    }
    match item {
        syn::Item::Fn(f) => {
            let kind = fn_kind(&f.sig, "fn");
            let gates = push(out, &f.sig, &f.attrs, kind, None, visibility(&f.vis), cfg);
            nested(&f.block, &f.sig.ident.to_string(), &gates, out);
        }
        syn::Item::Impl(imp) => {
            let ty = type_name(&imp.self_ty);
            let (owner, trait_impl) = match &imp.trait_ {
                Some((_, path, _)) => (format!("{} for {ty}", path_name(path)), true),
                None => (ty, false),
            };
            let impl_cfg = joined(cfg, &cfg_gates(&imp.attrs));
            for ii in &imp.items {
                let syn::ImplItem::Fn(m) = ii else { continue };
                if is_test(&m.attrs) {
                    continue;
                }
                let (kind, vis) = if trait_impl {
                    (fn_kind(&m.sig, "trait impl method"), "trait".to_string())
                } else {
                    (fn_kind(&m.sig, "method"), visibility(&m.vis))
                };
                let gates = push(
                    out,
                    &m.sig,
                    &m.attrs,
                    kind,
                    Some(owner.clone()),
                    vis,
                    &impl_cfg,
                );
                nested(&m.block, &m.sig.ident.to_string(), &gates, out);
            }
        }
        syn::Item::Trait(t) => {
            let owner = format!("trait {}", t.ident);
            let trait_cfg = joined(cfg, &cfg_gates(&t.attrs));
            for ti in &t.items {
                let syn::TraitItem::Fn(m) = ti else { continue };
                if is_test(&m.attrs) {
                    continue;
                }
                let kind = if m.default.is_some() {
                    fn_kind(&m.sig, "trait method (default)")
                } else {
                    fn_kind(&m.sig, "trait method")
                };
                let gates = push(
                    out,
                    &m.sig,
                    &m.attrs,
                    kind,
                    Some(owner.clone()),
                    visibility(&t.vis),
                    &trait_cfg,
                );
                if let Some(block) = &m.default {
                    nested(block, &m.sig.ident.to_string(), &gates, out);
                }
            }
        }
        syn::Item::ForeignMod(fm) => {
            let block_cfg = joined(cfg, &cfg_gates(&fm.attrs));
            for fi in &fm.items {
                let syn::ForeignItem::Fn(f) = fi else {
                    continue;
                };
                let kind = fn_kind(&f.sig, "extern fn");
                let _ = push(
                    out,
                    &f.sig,
                    &f.attrs,
                    kind,
                    None,
                    visibility(&f.vis),
                    &block_cfg,
                );
            }
        }
        // Functions inside `const _: () = { ... }` and similar blocks.
        syn::Item::Const(c) => {
            let gates = joined(cfg, &cfg_gates(&c.attrs));
            let mut inner = InnerItems::default();
            inner.visit_expr(&c.expr);
            for item in inner.0 {
                collect(&item, &gates, out);
            }
        }
        // A `macro_rules!` written in this crate: the functions its body
        // defines are source this crate owns, so they are listed too.
        syn::Item::Macro(m) if m.mac.path.is_ident("macro_rules") => {
            let name = m
                .ident
                .as_ref()
                .map_or_else(|| "?".to_string(), ToString::to_string);
            let gates = joined(cfg, &cfg_gates(&m.attrs));
            let mut found = Vec::new();
            macro_fns(m.mac.tokens.clone(), &mut found);
            for (fname, vis) in found {
                out.push(Function {
                    name: fname,
                    kind: "fn in macro".to_string(),
                    owner: Some(format!("macro {name}!")),
                    visibility: vis,
                    cfg: gates.clone(),
                    doc: None,
                });
            }
        }
        _ => {}
    }
}

/// Items declared directly inside a block or expression: functions, impls,
/// traits, `extern` blocks and `const` items. Their own bodies are visited
/// when each is collected.
#[derive(Default)]
struct InnerItems(Vec<syn::Item>);

impl<'ast> Visit<'ast> for InnerItems {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        match item {
            syn::Item::Fn(_)
            | syn::Item::Impl(_)
            | syn::Item::Trait(_)
            | syn::Item::ForeignMod(_)
            | syn::Item::Const(_) => self.0.push(item.clone()),
            // A module declared inside a function: look inside it too.
            _ => syn::visit::visit_item(self, item),
        }
    }
}

/// Items declared inside a function body. A function is listed as nested
/// in `parent`; an impl, trait or `extern` block is listed under its own
/// owner, like one at module level.
fn nested(block: &syn::Block, parent: &str, cfg: &[String], out: &mut Vec<Function>) {
    let mut inner = InnerItems::default();
    inner.visit_block(block);
    for item in inner.0 {
        if let syn::Item::Fn(f) = &item {
            if is_test(&f.attrs) {
                continue;
            }
            let kind = fn_kind(&f.sig, "nested fn");
            let gates = push(
                out,
                &f.sig,
                &f.attrs,
                kind,
                Some(format!("fn {parent}")),
                "private".into(),
                cfg,
            );
            nested(&f.block, &f.sig.ident.to_string(), &gates, out);
        } else {
            collect(&item, cfg, out);
        }
    }
}

/// Record a function and return its full list of `cfg` gates (those of
/// what encloses it, then its own), for anything nested inside it.
fn push(
    out: &mut Vec<Function>,
    sig: &syn::Signature,
    attrs: &[syn::Attribute],
    kind: String,
    owner: Option<String>,
    visibility: String,
    enclosing_cfg: &[String],
) -> Vec<String> {
    let gates = joined(enclosing_cfg, &cfg_gates(attrs));
    out.push(Function {
        name: sig.ident.to_string(),
        kind,
        owner,
        visibility,
        cfg: gates.clone(),
        doc: doc_summary(attrs),
    });
    gates
}

/// `fn name` definitions inside a macro body, with the visibility written
/// right before them. `$name` metavariables are skipped: they are not names.
fn macro_fns(tokens: proc_macro2::TokenStream, out: &mut Vec<(String, String)>) {
    use proc_macro2::TokenTree;
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, tt) in trees.iter().enumerate() {
        match tt {
            TokenTree::Group(g) => macro_fns(g.stream(), out),
            TokenTree::Ident(kw) if kw == "fn" => {
                let Some(TokenTree::Ident(name)) = trees.get(i + 1) else {
                    continue;
                };
                // Walk back over qualifiers (`async`, `const`, `unsafe`,
                // `extern "C"`) to what is written before them.
                let mut j = i;
                while j > 0 {
                    match &trees[j - 1] {
                        TokenTree::Ident(q)
                            if q == "async" || q == "const" || q == "unsafe" || q == "extern" =>
                        {
                            j -= 1
                        }
                        TokenTree::Literal(_) => j -= 1,
                        _ => break,
                    }
                }
                let vis = match (
                    j.checked_sub(2).map(|k| &trees[k]),
                    j.checked_sub(1).map(|k| &trees[k]),
                ) {
                    (Some(TokenTree::Ident(p)), Some(TokenTree::Group(g))) if p == "pub" => {
                        format!("pub({})", g.stream())
                    }
                    (_, Some(TokenTree::Ident(p))) if p == "pub" => "pub".to_string(),
                    _ => "private".to_string(),
                };
                out.push((name.to_string(), vis));
            }
            _ => {}
        }
    }
}

/// An item's attributes, for the kinds that have any.
fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::ExternCrate(i) => &i.attrs,
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::ForeignMod(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Macro(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::TraitAlias(i) => &i.attrs,
        syn::Item::Type(i) => &i.attrs,
        syn::Item::Union(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

/// Test-only code: a `cfg` that requires `test`, or a test attribute such
/// as `#[test]`, `#[tokio::test]` or `#[rstest]`.
fn is_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        let last = a
            .path()
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if matches!(last.as_str(), "test" | "rstest" | "bench" | "test_case") {
            return true;
        }
        a.path().is_ident("cfg") && a.parse_args::<syn::Meta>().is_ok_and(|m| requires_test(&m))
    })
}

/// Whether a `cfg` predicate can only hold under `test`.
fn requires_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::List(list) => {
            let args = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            );
            let Ok(args) = args else { return false };
            if list.path.is_ident("all") {
                args.iter().any(requires_test)
            } else if list.path.is_ident("any") {
                !args.is_empty() && args.iter().all(requires_test)
            } else {
                // `not(...)` and anything else never requires `test`.
                false
            }
        }
        syn::Meta::NameValue(_) => false,
    }
}

/// Every `cfg(...)` on an item, as `cfg(...)` with normalised spacing.
/// `cfg(not(test))` is dropped: it is true in every non-test build.
fn cfg_gates(attrs: &[syn::Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .filter_map(|a| a.meta.require_list().ok())
        .map(|l| normalize_tokens(&l.tokens.to_string()))
        .filter(|t| t != "not(test)")
        .map(|t| format!("cfg({t})"))
        .collect()
}

/// Token text with a fixed spacing that does not depend on how
/// `proc_macro2` prints tokens: no spaces except after `,` and around
/// `=`, and string literals kept as written.
fn normalize_tokens(tokens: &str) -> String {
    let mut out = String::new();
    let mut in_str = false;
    let mut escaped = false;
    for c in tokens.chars() {
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            c if c.is_whitespace() => {}
            ',' => out.push_str(", "),
            '=' => out.push_str(" = "),
            _ => out.push(c),
        }
    }
    out
}

/// The first sentence of an item's doc comment: its first paragraph, up
/// to the first full stop followed by a space or the end.
fn doc_summary(attrs: &[syn::Attribute]) -> Option<String> {
    let mut lines = Vec::new();
    for a in attrs {
        if !a.path().is_ident("doc") {
            continue;
        }
        let syn::Meta::NameValue(nv) = &a.meta else {
            continue;
        };
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) = &nv.value
        else {
            continue;
        };
        for line in s.value().lines() {
            let line = line.trim();
            if line.is_empty() {
                if !lines.is_empty() {
                    return summary(&lines.join(" "));
                }
            } else {
                lines.push(line.to_string());
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        summary(&lines.join(" "))
    }
}

/// Text up to its first sentence end, or all of it. A sentence ends at a
/// `.` followed by a space or the end, outside code spans and parentheses,
/// and not right after an abbreviation such as `e.g.` or `i.e.`.
fn summary(paragraph: &str) -> Option<String> {
    const ABBREVIATIONS: [&str; 6] = ["e.g", "i.e", "vs", "cf", "approx", "incl"];
    let mut in_code = false;
    let mut depth = 0usize;
    let chars: Vec<char> = paragraph.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        match c {
            '`' => in_code = !in_code,
            '(' if !in_code => depth += 1,
            ')' if !in_code => depth = depth.saturating_sub(1),
            '.' if !in_code && depth == 0 && chars.get(i + 1).is_none_or(|n| *n == ' ') => {
                let word: String = chars[..i]
                    .iter()
                    .rev()
                    .take_while(|w| !w.is_whitespace() && **w != '(')
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                if !ABBREVIATIONS.contains(&word.to_lowercase().as_str()) {
                    return Some(chars[..=i].iter().collect());
                }
            }
            _ => {}
        }
    }
    Some(paragraph.to_string())
}

/// `kind`, prefixed with `const`, `async` and `unsafe` as the signature says.
fn fn_kind(sig: &syn::Signature, kind: &str) -> String {
    let mut out = String::new();
    if sig.constness.is_some() {
        out.push_str("const ");
    }
    if sig.asyncness.is_some() {
        out.push_str("async ");
    }
    if sig.unsafety.is_some() {
        out.push_str("unsafe ");
    }
    out.push_str(kind);
    out
}

fn visibility(vis: &syn::Visibility) -> String {
    match vis {
        syn::Visibility::Public(_) => "pub".into(),
        syn::Visibility::Restricted(r) => {
            let path = path_name(&r.path);
            if r.in_token.is_some() {
                format!("pub(in {path})")
            } else {
                format!("pub({path})")
            }
        }
        syn::Visibility::Inherited => "private".into(),
    }
}

/// A short, readable name for a type: its path with generic arguments.
fn type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) => path_name(&p.path),
        syn::Type::Reference(r) => format!("&{}", type_name(&r.elem)),
        syn::Type::Slice(s) => format!("[{}]", type_name(&s.elem)),
        syn::Type::Array(a) => format!("[{}; _]", type_name(&a.elem)),
        syn::Type::Tuple(t) => format!(
            "({})",
            t.elems.iter().map(type_name).collect::<Vec<_>>().join(", ")
        ),
        syn::Type::TraitObject(t) => {
            let bounds: Vec<String> = t
                .bounds
                .iter()
                .filter_map(|b| match b {
                    syn::TypeParamBound::Trait(tb) => Some(path_name(&tb.path)),
                    _ => None,
                })
                .collect();
            format!("dyn {}", bounds.join(" + "))
        }
        _ => "_".into(),
    }
}

/// A path's last segment with its generic arguments, e.g. `Arc<Router>`.
fn path_name(path: &syn::Path) -> String {
    let Some(seg) = path.segments.last() else {
        return "_".into();
    };
    let mut out = seg.ident.to_string();
    if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
        let inner: Vec<String> = args
            .args
            .iter()
            .filter_map(|a| match a {
                syn::GenericArgument::Type(t) => Some(type_name(t)),
                _ => None,
            })
            .collect();
        if !inner.is_empty() {
            out.push('<');
            out.push_str(&inner.join(", "));
            out.push('>');
        }
    }
    out
}

/// The file a `#[path = "..."]` attribute names, if any.
fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("path") {
            return None;
        }
        let syn::Meta::NameValue(nv) = &a.meta else {
            return None;
        };
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) = &nv.value
        else {
            return None;
        };
        Some(s.value())
    })
}

/// The module a path names, if it names one of `known`.
fn resolve(from: &str, segs: &[String], known: &BTreeSet<String>) -> Option<String> {
    let mut base: Vec<String> = if from.is_empty() {
        Vec::new()
    } else {
        from.split("::").map(str::to_string).collect()
    };
    let mut rest = segs;
    match rest.first().map(String::as_str) {
        Some("crate") => {
            base.clear();
            rest = rest.get(1..).unwrap_or_default();
        }
        Some("self") => rest = rest.get(1..).unwrap_or_default(),
        Some("super") => {
            while rest.first().map(String::as_str) == Some("super") {
                let _ = base.pop();
                rest = rest.get(1..).unwrap_or_default();
            }
        }
        Some(first)
            if known.contains(&if from.is_empty() {
                first.to_string()
            } else {
                format!("{from}::{first}")
            }) => {}
        _ => return None,
    }
    let mut best = None;
    let mut cur = base;
    for s in rest {
        cur.push(s.clone());
        let joined = cur.join("::");
        if known.contains(&joined) {
            best = Some(joined);
        }
    }
    best
}

/// Every path a module's items mention, for working out which modules it
/// uses.
#[derive(Debug, Default)]
struct Paths(Vec<Vec<String>>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        use_tree(&u.tree, &mut prefix, &mut self.0);
    }

    fn visit_path(&mut self, p: &'ast syn::Path) {
        self.0
            .push(p.segments.iter().map(|s| s.ident.to_string()).collect());
        syn::visit::visit_path(self, p);
    }
}

fn use_tree(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            use_tree(&p.tree, prefix, out);
            let _ = prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(n.ident.to_string());
            out.push(full);
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(r.ident.to_string());
            out.push(full);
        }
        syn::UseTree::Glob(_) => out.push(prefix.clone()),
        syn::UseTree::Group(g) => {
            for t in &g.items {
                use_tree(t, prefix, out);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn functions(src: &str) -> Vec<Function> {
        let file = syn::parse_file(src).unwrap();
        let mut out = Vec::new();
        for item in &file.items {
            collect(item, &[], &mut out);
        }
        out
    }

    fn names(src: &str) -> Vec<String> {
        functions(src).into_iter().map(|f| f.name).collect()
    }

    #[test]
    fn every_kind_of_function_is_collected() {
        let src = r#"
            /// Free function. More detail.
            pub fn free() {
                fn inner() {}
                struct Local;
                impl Local { fn local_method(&self) {} }
            }
            struct S;
            impl S { pub(crate) fn method(&self) {} async fn later() {} }
            trait T { fn required(&self); fn provided(&self) {} }
            impl T for S { fn required(&self) {} }
            #[cfg(feature = "x")]
            const fn gated() {}
            const _: () = { fn in_const() {} };
            extern "C" { fn ffi(); }
            macro_rules! make { () => { pub(crate) fn generated() {} fn $name() {} } }
            macro_rules! quiet { () => { pub struct X; fn private_one() {} } }
        "#;
        assert_eq!(
            names(src),
            [
                "free",
                "inner",
                "local_method",
                "method",
                "later",
                "required",
                "provided",
                "required",
                "gated",
                "in_const",
                "ffi",
                "generated",
                "private_one"
            ]
        );
        let all = functions(src);
        let by = |n: &str| all.iter().find(|f| f.name == n).unwrap();
        assert_eq!(by("free").doc.as_deref(), Some("Free function."));
        assert_eq!(by("inner").owner.as_deref(), Some("fn free"));
        assert_eq!(by("local_method").owner.as_deref(), Some("Local"));
        assert_eq!(by("method").visibility, "pub(crate)");
        assert_eq!(by("later").kind, "async method");
        assert_eq!(by("gated").kind, "const fn");
        assert_eq!(by("gated").cfg, ["cfg(feature = \"x\")"]);
        assert_eq!(by("ffi").kind, "extern fn");
        assert_eq!(by("generated").owner.as_deref(), Some("macro make!"));
        assert_eq!(by("generated").visibility, "pub(crate)");
        // `pub` belongs to the struct, not to the function after it.
        assert_eq!(by("private_one").visibility, "private");
    }

    #[test]
    fn test_code_is_left_out() {
        let src = r#"
            fn kept() {}
            #[test]
            fn a_test() {}
            #[tokio::test(flavor = "multi_thread")]
            async fn an_async_test() {}
            #[cfg(test)]
            fn helper() {}
            #[cfg(all(test, feature = "x"))]
            fn helper_with_feature() {}
            #[cfg(not(test))]
            fn production_only() {}
            #[cfg(any(test, feature = "x"))]
            fn also_production() {}
            #[cfg(test)]
            impl Kept { fn test_only(&self) {} }
            struct Kept;
            impl Kept { #[cfg(test)] fn also_test_only() { fn nested_in_test() {} } fn real(&self) {} }
            trait Tr { #[cfg(test)] fn t() { fn nested_too() {} } }
            #[cfg(test)]
            macro_rules! test_macro { () => { fn from_test_macro() {} } }
        "#;
        assert_eq!(
            names(src),
            ["kept", "production_only", "also_production", "real"]
        );
        let all = functions(src);
        // `cfg(not(test))` holds in every real build, so it is not shown.
        assert!(
            all.iter()
                .find(|f| f.name == "production_only")
                .unwrap()
                .cfg
                .is_empty()
        );
    }

    #[test]
    fn cfg_gates_combine_from_every_level() {
        let src = r#"
            #[cfg(a)]
            #[cfg(b)]
            fn two() { fn inherits() {} }
            #[cfg(c)]
            impl S { #[cfg(d)] fn both(&self) {} }
            #[cfg(e)]
            trait T { fn from_trait(&self) {} }
        "#;
        let all = functions(src);
        let cfg = |n: &str| all.iter().find(|f| f.name == n).unwrap().cfg.clone();
        assert_eq!(cfg("two"), ["cfg(a)", "cfg(b)"]);
        assert_eq!(cfg("inherits"), ["cfg(a)", "cfg(b)"]);
        assert_eq!(cfg("both"), ["cfg(c)", "cfg(d)"]);
        assert_eq!(cfg("from_trait"), ["cfg(e)"]);
    }

    #[test]
    fn cfg_text_does_not_depend_on_token_spacing() {
        assert_eq!(
            normalize_tokens("all ( feature = \"a b\" , unix )"),
            "all(feature = \"a b\", unix)"
        );
        assert_eq!(normalize_tokens("feature=\"x\""), "feature = \"x\"");
    }

    #[test]
    fn doc_summary_is_the_first_sentence() {
        assert_eq!(
            summary("Does a thing. Then more.").as_deref(),
            Some("Does a thing.")
        );
        assert_eq!(
            summary("Uses `a.b` here. Rest").as_deref(),
            Some("Uses `a.b` here.")
        );
        assert_eq!(summary("No full stop").as_deref(), Some("No full stop"));
        assert_eq!(
            summary("Returns true when on (i.e. enabled). More.").as_deref(),
            Some("Returns true when on (i.e. enabled).")
        );
        assert_eq!(
            summary("Borrow the table, e.g. for tests. More.").as_deref(),
            Some("Borrow the table, e.g. for tests.")
        );
    }

    #[test]
    fn module_uses_resolve_to_known_modules() {
        let known: BTreeSet<String> = ["a", "a::b", "c"].iter().map(ToString::to_string).collect();
        let segs = |p: &str| p.split("::").map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            resolve("c", &segs("crate::a::b::Thing"), &known).as_deref(),
            Some("a::b")
        );
        // A sibling reached through `super`; the parent itself is drawn as
        // a solid edge, not a "uses" one.
        assert_eq!(
            resolve("a::b", &segs("super::super::c::Thing"), &known).as_deref(),
            Some("c")
        );
        assert_eq!(resolve("c", &segs("std::sync::Arc"), &known), None);
    }
}
