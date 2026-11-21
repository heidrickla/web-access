use proc_macro2::{Span, TokenStream, TokenTree};
use regex_automata::meta::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Item, Meta, Token, UseTree};

fn cfg_values(meta: &Meta) -> (bool, bool) {
    // (can be true, can be false) in a production build on any target.
    if meta.path().is_ident("test") {
        return (false, true);
    }
    let Meta::List(list) = meta else {
        return (true, true);
    };
    let args = list
        .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
        .expect("valid cfg predicate");
    if list.path.is_ident("all") {
        (
            args.iter().all(|m| cfg_values(m).0),
            args.iter().any(|m| cfg_values(m).1),
        )
    } else if list.path.is_ident("any") {
        (
            args.iter().any(|m| cfg_values(m).0),
            args.iter().all(|m| cfg_values(m).1),
        )
    } else if list.path.is_ident("not") && args.len() == 1 {
        let (yes, no) = cfg_values(&args[0]);
        (no, yes)
    } else {
        (true, true)
    }
}

fn production(attrs: &[Attribute]) -> bool {
    attrs.iter().all(|attr| {
        if attr.path().is_ident("cfg") {
            cfg_values(&attr.parse_args().expect("valid cfg attribute")).0
        } else {
            attr.path().segments.last().unwrap().ident != "test"
        }
    })
}

struct Source<'a> {
    path: &'a Path,
    module_dir: PathBuf,
    rules: &'a Regex,
    production: bool,
    check_names: bool,
    test_modules: &'a mut BTreeSet<PathBuf>,
    production_modules: &'a mut BTreeSet<PathBuf>,
    violations: Vec<String>,
}

impl Source<'_> {
    fn check(&mut self, kind: &str, name: &str, span: Span) {
        if self.check_names && self.rules.is_match(format!("{kind} {name}").as_str()) {
            self.violations.push(format!(
                "{}:{}: {kind} {name}",
                self.path.display(),
                span.start().line
            ));
        }
    }

    fn import(&mut self, tree: &UseTree, prefix: &str) {
        let name = match tree {
            UseTree::Path(node) => {
                return self.import(&node.tree, &format!("{prefix}{}::", node.ident.unraw()))
            }
            UseTree::Group(node) => {
                for child in &node.items {
                    self.import(child, prefix);
                }
                return;
            }
            UseTree::Name(node) => &node.ident,
            UseTree::Rename(node) => &node.ident,
            UseTree::Glob(node) => {
                return self.check("import", &format!("{prefix}*"), node.star_token.span)
            }
        };
        let full = if name == "self" {
            prefix.trim_end_matches("::").to_owned()
        } else {
            format!("{prefix}{}", name.unraw())
        };
        self.check("import", &full, name.span());
        self.check("path", &full, name.span());
    }

    fn macro_paths(&mut self, tokens: TokenStream) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        let mut i = 0;
        while i < tokens.len() {
            match &tokens[i] {
                TokenTree::Group(group) => self.macro_paths(group.stream()),
                TokenTree::Ident(ident) => {
                    let start = i;
                    if ident == "use" {
                        if let Some(end) = tokens[i..]
                            .iter()
                            .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ';'))
                        {
                            if let Ok(item) = syn::parse2::<syn::ItemUse>(
                                tokens[i..=i + end].iter().cloned().collect(),
                            ) {
                                self.visit_item_use(&item);
                                i += end + 1;
                                continue;
                            }
                        }
                    }
                    let mut name = ident.unraw().to_string();
                    while let [TokenTree::Punct(a), TokenTree::Punct(b), TokenTree::Ident(segment), ..] =
                        &tokens[i + 1..]
                    {
                        if (a.as_char(), b.as_char()) != (':', ':') {
                            break;
                        }
                        name.push_str("::");
                        name.push_str(&segment.unraw().to_string());
                        i += 3;
                    }
                    self.check("path", &name, ident.span());
                    if start > 0
                        && matches!(&tokens[start - 1], TokenTree::Punct(p) if p.as_char() == '.')
                    {
                        self.check("method", &name, ident.span());
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
}

impl<'ast> Visit<'ast> for Source<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = match item {
            Item::Mod(item) => return self.visit_item_mod(item),
            Item::Const(item) => &item.attrs,
            Item::Enum(item) => &item.attrs,
            Item::ExternCrate(item) => &item.attrs,
            Item::Fn(item) => &item.attrs,
            Item::ForeignMod(item) => &item.attrs,
            Item::Impl(item) => &item.attrs,
            Item::Macro(item) => &item.attrs,
            Item::Static(item) => &item.attrs,
            Item::Struct(item) => &item.attrs,
            Item::Trait(item) => &item.attrs,
            Item::TraitAlias(item) => &item.attrs,
            Item::Type(item) => &item.attrs,
            Item::Union(item) => &item.attrs,
            Item::Use(item) => &item.attrs,
            _ => return visit::visit_item(self, item),
        };
        if self.production && production(attrs) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let production = self.production && production(&item.attrs);
        let new_dir = self.module_dir.join(item.ident.to_string());
        if let Some((_, items)) = &item.content {
            let old_dir = std::mem::replace(&mut self.module_dir, new_dir);
            let previous = std::mem::replace(&mut self.production, production);
            for child in items {
                self.visit_item(child);
            }
            self.production = previous;
            self.module_dir = old_dir;
        } else if production {
            self.production_modules.insert(new_dir);
        } else {
            self.test_modules.insert(new_dir);
        }
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.import(&item.tree, "");
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        self.check("import", &item.ident.unraw().to_string(), item.ident.span());
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<_> = path
            .segments
            .iter()
            .map(|s| s.ident.unraw().to_string())
            .collect();
        self.check("path", &segments.join("::"), path.segments[0].ident.span());
        visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if production(&call.attrs) {
            self.check(
                "method",
                &call.method.unraw().to_string(),
                call.method.span(),
            );
            visit::visit_expr_method_call(self, call);
        }
    }

    fn visit_expr_block(&mut self, block: &'ast syn::ExprBlock) {
        if production(&block.attrs) {
            visit::visit_expr_block(self, block);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_paths(mac.tokens.clone());
    }
}

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn only_the_socket_module_names_socket_openers() {
    let patterns: Vec<_> = include_str!("socket_boundary.patterns")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| format!("^(?:{line})$"))
        .collect();
    let rules = Regex::new_many(&patterns).unwrap();
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    assert!(!files.is_empty(), "no Rust sources scanned");
    files.push(PathBuf::from("build.rs"));
    files.sort();
    let mut test_modules = BTreeSet::new();
    let mut production_modules = BTreeSet::new();
    let mut findings = Vec::new();
    for path in &files {
        let file = syn::parse_file(&fs::read_to_string(path).unwrap())
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let stem = path.file_stem().unwrap().to_str().unwrap();
        let mut module_dir = path.parent().unwrap().to_path_buf();
        if !matches!(stem, "main" | "lib" | "mod") {
            module_dir.push(stem);
        }
        let mut source = Source {
            path,
            module_dir,
            rules: &rules,
            production: production(&file.attrs),
            check_names: path != Path::new("src").join("socket.rs").as_path(),
            test_modules: &mut test_modules,
            production_modules: &mut production_modules,
            violations: Vec::new(),
        };
        for item in &file.items {
            source.visit_item(item);
        }
        findings.push((path, source.violations));
    }
    let test_only: Vec<_> = test_modules.difference(&production_modules).collect();
    let violations: Vec<_> = findings
        .into_iter()
        .filter(|(path, _)| {
            !test_only.iter().any(|module| {
                path.with_extension("").as_path() == module.as_path() || path.starts_with(module)
            })
        })
        .flat_map(|(_, violations)| violations)
        .collect();
    assert!(
        violations.is_empty(),
        "Route application socket acquisition through src/socket.rs:\n{}",
        violations.join("\n")
    );
}
