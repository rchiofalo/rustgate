// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! Reads a crate's modules and functions from its source with `syn`.
//!
//! Starting at a target's root file (`src/lib.rs`, `src/main.rs`), it
//! follows `mod` declarations to every module, and records which modules
//! each one uses (`crate::`, `super::`, `self::` and child paths) and every
//! function it defines: free functions, methods, trait methods, trait impl
//! methods, and functions nested inside other functions.
//!
//! Test code is left out: `#[cfg(test)]` modules and items, and functions
//! marked `#[test]`, `#[tokio::test]` or similar. Functions a macro
//! generates are not seen, since only the source is read.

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
    /// A `cfg` gate on the module (or a parent), other than `test`.
    pub cfg: Option<String>,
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
    /// `pub`, `pub(crate)`, `private`, or `trait` for trait items and impls.
    pub visibility: String,
    /// A `cfg` gate on the function, other than `test`.
    pub cfg: Option<String>,
    /// The first line of its doc comment.
    pub doc: Option<String>,
    /// Line of its name in the source file.
    pub line: usize,
}

/// Read a target's module tree, starting at its root file.
pub fn read(crate_dir: &Path, root_file: &Path) -> Result<Vec<Module>> {
    let text = fs::read_to_string(root_file)
        .with_context(|| format!("reading {}", root_file.display()))?;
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
        None,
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
    cfg: Option<String>,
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
        collect(item, &mut functions);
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
            cfg: cfg.clone(),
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
        let child_cfg = cfg_gate(&m.attrs).or_else(|| cfg.clone());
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
                child_cfg,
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
        let text =
            fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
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
            child_cfg,
            out,
        )?;
    }
    Ok(())
}

/// Functions an item defines, including those nested in function bodies.
fn collect(item: &syn::Item, out: &mut Vec<Function>) {
    match item {
        syn::Item::Fn(f) => {
            let kind = fn_kind(&f.sig, "fn");
            push(out, &f.sig, &f.attrs, kind, None, visibility(&f.vis));
            nested(&f.block, &f.sig.ident.to_string(), out);
        }
        syn::Item::Impl(imp) => {
            if is_test(&imp.attrs) {
                return;
            }
            let ty = type_name(&imp.self_ty);
            let (owner, trait_impl) = match &imp.trait_ {
                Some((_, path, _)) => (format!("{} for {ty}", path_name(path)), true),
                None => (ty, false),
            };
            let impl_cfg = cfg_gate(&imp.attrs);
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
                let before = out.len();
                push(out, &m.sig, &m.attrs, kind, Some(owner.clone()), vis);
                if let Some(f) = out.get_mut(before)
                    && f.cfg.is_none()
                {
                    f.cfg.clone_from(&impl_cfg);
                }
                nested(&m.block, &m.sig.ident.to_string(), out);
            }
        }
        syn::Item::Trait(t) => {
            let owner = format!("trait {}", t.ident);
            for ti in &t.items {
                let syn::TraitItem::Fn(m) = ti else { continue };
                let kind = if m.default.is_some() {
                    fn_kind(&m.sig, "trait method (default)")
                } else {
                    fn_kind(&m.sig, "trait method")
                };
                push(
                    out,
                    &m.sig,
                    &m.attrs,
                    kind,
                    Some(owner.clone()),
                    visibility(&t.vis),
                );
                if let Some(block) = &m.default {
                    nested(block, &m.sig.ident.to_string(), out);
                }
            }
        }
        // A `macro_rules!` written in this crate: the functions its body
        // defines are source this crate owns, so they are listed too.
        syn::Item::Macro(m) if m.mac.path.is_ident("macro_rules") => {
            let name = m
                .ident
                .as_ref()
                .map_or_else(|| "?".to_string(), ToString::to_string);
            let mut found = Vec::new();
            macro_fns(m.mac.tokens.clone(), &mut found);
            for (fname, vis, line) in found {
                out.push(Function {
                    name: fname,
                    kind: "fn in macro".to_string(),
                    owner: Some(format!("macro {name}!")),
                    visibility: vis,
                    cfg: cfg_gate(&m.attrs),
                    doc: None,
                    line,
                });
            }
        }
        _ => {}
    }
}

/// `fn name` definitions inside a macro body, with the visibility written
/// before them. `$name` metavariables are skipped: they are not names.
fn macro_fns(tokens: proc_macro2::TokenStream, out: &mut Vec<(String, String, usize)>) {
    use proc_macro2::TokenTree;
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, tt) in trees.iter().enumerate() {
        match tt {
            TokenTree::Group(g) => macro_fns(g.stream(), out),
            TokenTree::Ident(kw) if kw == "fn" => {
                let Some(TokenTree::Ident(name)) = trees.get(i + 1) else {
                    continue;
                };
                if i > 0
                    && matches!(trees.get(i - 1), Some(TokenTree::Punct(p)) if p.as_char() == '$')
                {
                    continue;
                }
                let vis = trees[..i]
                    .iter()
                    .rev()
                    .take(6)
                    .collect::<Vec<_>>()
                    .windows(2)
                    .find_map(|w| match (w[1], w[0]) {
                        (TokenTree::Ident(p), TokenTree::Group(g)) if p == "pub" => {
                            Some(format!("pub({})", g.stream()))
                        }
                        _ => None,
                    })
                    .or_else(|| {
                        trees[..i]
                            .iter()
                            .rev()
                            .take(4)
                            .any(|t| matches!(t, TokenTree::Ident(p) if p == "pub"))
                            .then(|| "pub".to_string())
                    })
                    .unwrap_or_else(|| "private".to_string());
                out.push((name.to_string(), vis, name.span().start().line));
            }
            _ => {}
        }
    }
}

/// Functions declared inside a function body.
fn nested(block: &syn::Block, parent: &str, out: &mut Vec<Function>) {
    #[derive(Default)]
    struct Inner(Vec<syn::ItemFn>);
    impl<'ast> Visit<'ast> for Inner {
        fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
            self.0.push(f.clone());
        }
        // Closures and nested items of nested functions are reached
        // through the recursive call in `nested`.
    }
    let mut inner = Inner::default();
    for stmt in &block.stmts {
        inner.visit_stmt(stmt);
    }
    for f in inner.0 {
        if is_test(&f.attrs) {
            continue;
        }
        let kind = fn_kind(&f.sig, "nested fn");
        push(
            out,
            &f.sig,
            &f.attrs,
            kind,
            Some(format!("fn {parent}")),
            "private".into(),
        );
        nested(&f.block, &f.sig.ident.to_string(), out);
    }
}

fn push(
    out: &mut Vec<Function>,
    sig: &syn::Signature,
    attrs: &[syn::Attribute],
    kind: String,
    owner: Option<String>,
    visibility: String,
) {
    if is_test(attrs) {
        return;
    }
    out.push(Function {
        name: sig.ident.to_string(),
        kind,
        owner,
        visibility,
        cfg: cfg_gate(attrs),
        doc: first_doc_line(attrs),
        line: sig.ident.span().start().line,
    });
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

fn item_attrs(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Fn(i) => &i.attrs,
        syn::Item::Impl(i) => &i.attrs,
        syn::Item::Mod(i) => &i.attrs,
        syn::Item::Trait(i) => &i.attrs,
        syn::Item::Struct(i) => &i.attrs,
        syn::Item::Enum(i) => &i.attrs,
        syn::Item::Use(i) => &i.attrs,
        syn::Item::Const(i) => &i.attrs,
        syn::Item::Static(i) => &i.attrs,
        _ => &[],
    }
}

/// Test-only code: `#[cfg(test)]`, or a test attribute such as `#[test]`,
/// `#[tokio::test]` or `#[rstest]`.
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
        a.path().is_ident("cfg")
            && a.meta
                .require_list()
                .map(|l| l.tokens.to_string().replace(' ', ""))
                .is_ok_and(|t| t == "test")
    })
}

/// The `cfg(...)` on an item, other than `cfg(test)`, as written.
fn cfg_gate(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("cfg") {
            return None;
        }
        let tokens = a.meta.require_list().ok()?.tokens.to_string();
        if tokens.replace(' ', "") == "test" {
            return None;
        }
        Some(format!("cfg({})", tidy(&tokens)))
    })
}

/// Token text with the spaces `to_string` adds around punctuation removed.
fn tidy(tokens: &str) -> String {
    tokens
        .replace(" ,", ",")
        .replace("( ", "(")
        .replace(" (", "(")
        .replace(" )", ")")
}

fn first_doc_line(attrs: &[syn::Attribute]) -> Option<String> {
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
        let line = s.value();
        let line = line.trim();
        if !line.is_empty() {
            return Some(line.to_string());
        }
    }
    None
}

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
            if !is_test(item_attrs(item)) {
                collect(item, &mut out);
            }
        }
        out
    }

    fn names(src: &str) -> Vec<String> {
        functions(src).into_iter().map(|f| f.name).collect()
    }

    #[test]
    fn every_kind_of_function_is_collected() {
        let src = r#"
            /// Free function.
            pub fn free() { fn inner() {} }
            struct S;
            impl S { pub(crate) fn method(&self) {} async fn later() {} }
            trait T { fn required(&self); fn provided(&self) {} }
            impl T for S { fn required(&self) {} }
            #[cfg(feature = "x")]
            const fn gated() {}
            macro_rules! make { () => { pub(crate) fn generated() {} fn $name() {} } }
        "#;
        assert_eq!(
            names(src),
            [
                "free",
                "inner",
                "method",
                "later",
                "required",
                "provided",
                "required",
                "gated",
                "generated"
            ]
        );
        let all = functions(src);
        let by = |n: &str| all.iter().find(|f| f.name == n).unwrap();
        assert_eq!(by("free").doc.as_deref(), Some("Free function."));
        assert_eq!(by("inner").owner.as_deref(), Some("fn free"));
        assert_eq!(by("method").visibility, "pub(crate)");
        assert_eq!(by("later").kind, "async method");
        assert_eq!(by("gated").kind, "const fn");
        assert_eq!(by("gated").cfg.as_deref(), Some("cfg(feature = \"x\")"));
        assert_eq!(by("generated").owner.as_deref(), Some("macro make!"));
        assert_eq!(by("generated").visibility, "pub(crate)");
    }

    #[test]
    fn test_code_is_left_out() {
        let src = r#"
            fn kept() {}
            #[test]
            fn a_test() {}
            #[tokio::test]
            async fn an_async_test() {}
            #[cfg(test)]
            fn helper() {}
            #[cfg(test)]
            impl Kept { fn test_only(&self) {} }
            struct Kept;
            impl Kept { #[cfg(test)] fn also_test_only() {} fn real(&self) {} }
        "#;
        assert_eq!(names(src), ["kept", "real"]);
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
