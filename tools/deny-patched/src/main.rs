//! Runs `cargo deny check advisories` on a crate graph in which every crate cargo took from a path or
//! git source in place of a published one (a `[patch]` fork, a git dependency) stands as the
//! crates.io package of the same name and version. cargo-deny matches advisories and yanks against
//! crates.io packages only, so without this a forked crate drops out of the check. Nothing lists the
//! patched crates: they are read from the resolve graph of `cargo metadata` on every run, so adding
//! or bumping a patch needs no change here.
//!
//! With --foreign-workspace the graph's workspace is a third party's, pinned by git revision (the
//! browser client's IronRDP): its members are checked as their crates.io releases too.
//!
//! Usage: deny-patched [--manifest-path <Cargo.toml> | --metadata <file.json>] [--config <deny.toml>]
//!                     [--foreign-workspace] [--cargo-deny <program>]
//!                     [--deny-arg <cargo-deny option>]... [-- <cargo metadata arguments>]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use serde_json::Value;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE: &str = "sparse+https://index.crates.io/";
const MANIFEST_MESSAGE: &str = "[ERROR] unable to parse manifest for ";

#[derive(Debug, Default)]
struct Options {
    manifest_path: Option<PathBuf>,
    metadata: Option<PathBuf>,
    config: Option<PathBuf>,
    foreign_workspace: bool,
    cargo_deny: Option<OsString>,
    deny_args: Vec<OsString>,
    cargo_args: Vec<OsString>,
}

fn parse_args(mut it: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut args = Options::default();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.to_str() {
            Some("--manifest-path") => args.manifest_path = Some(value("--manifest-path")?.into()),
            Some("--metadata") => args.metadata = Some(value("--metadata")?.into()),
            Some("--config") => args.config = Some(value("--config")?.into()),
            Some("--foreign-workspace") => args.foreign_workspace = true,
            Some("--cargo-deny") => args.cargo_deny = Some(value("--cargo-deny")?),
            Some("--deny-arg") => args.deny_args.push(value("--deny-arg")?),
            Some("--") => {
                args.cargo_args = it.collect();
                break;
            }
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    if args.metadata.is_some() && (args.manifest_path.is_some() || !args.cargo_args.is_empty()) {
        return Err(
            "--metadata reads a saved graph; it takes no manifest or cargo arguments".into(),
        );
    }
    Ok(args)
}

fn is_crates_io(source: &Value) -> bool {
    matches!(source.as_str(), Some(CRATES_IO | CRATES_IO_SPARSE))
}

fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or(&Value::Null)
}

/// The name a dependent crate uses for the package's library, as the resolve graph's edges carry it.
fn lib_name(package: &Value) -> String {
    let lib_kinds = ["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];
    let lib = array(package, "targets").iter().find(|t| {
        array(t, "kind")
            .iter()
            .any(|k| lib_kinds.contains(&k.as_str().unwrap_or_default()))
    });
    lib.map_or_else(|| str_field(package, "name"), |t| str_field(t, "name"))
        .replace('-', "_")
}

/// Whether the dependency `dep`, as declared in a manifest, is the one the resolved `edge` to `to`
/// came from: the same package, under the same name in code, for one of the edge's kinds.
fn declares(dep: &Value, edge: &Value, to: &Value) -> bool {
    if str_field(dep, "name") != str_field(to, "name") {
        return false;
    }
    let extern_name = match dep.get("rename").and_then(Value::as_str) {
        Some(rename) => rename.replace('-', "_"),
        None => lib_name(to),
    };
    extern_name == str_field(edge, "name")
        && array(edge, "dep_kinds").iter().any(|k| {
            field(k, "kind") == field(dep, "kind") && field(k, "target") == field(dep, "target")
        })
}

/// For each package some dependency asked for from a registry or git source, by package id, the
/// packages that asked. Read from the resolve graph: which package each declared dependency
/// resolved to, not which packages share its name.
fn asked_from_a_source(metadata: &Value) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let packages: HashMap<&str, &Value> = array(metadata, "packages")
        .iter()
        .map(|p| (str_field(p, "id"), p))
        .collect();
    let nodes = metadata
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
        .ok_or("the metadata has no resolve graph; it needs cargo metadata without --no-deps")?;
    let mut asked: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in nodes {
        let from_id = str_field(node, "id");
        let from = packages
            .get(from_id)
            .ok_or_else(|| format!("the resolve graph names {from_id}, which is not a package"))?;
        for edge in array(node, "deps") {
            let to_id = str_field(edge, "pkg");
            let to = packages
                .get(to_id)
                .ok_or_else(|| format!("{from_id} depends on {to_id}, which is not a package"))?;
            if array(edge, "dep_kinds").is_empty() {
                return Err(format!(
                    "the edge {from_id} -> {to_id} has no dep_kinds (cargo 1.41 or later writes them)"
                ));
            }
            let declared: Vec<&Value> = array(from, "dependencies")
                .iter()
                .filter(|d| declares(d, edge, to))
                .collect();
            if declared.is_empty() {
                return Err(format!(
                    "no dependency {from_id} declares resolves to {to_id}; the graph is not one cargo wrote"
                ));
            }
            if declared.iter().any(|d| !field(d, "source").is_null()) {
                asked
                    .entry(to_id.to_owned())
                    .or_default()
                    .insert(str_field(from, "name").to_owned());
            }
        }
    }
    Ok(asked)
}

/// Gives the crates.io source to every package outside the workspace that came from git, or from a
/// path in place of a crate some dependency asks for from a registry or git (a `[patch]`). A path
/// crate that is only ever asked for by path is local code, not a release: it is listed, unchanged.
/// A member of a foreign workspace is checked as its release. A member of our own workspace that a
/// dependency asked for from a registry or git is an error: it would go unchecked.
fn present_as_published(metadata: &mut Value, foreign: bool) -> Result<Outcome, String> {
    let asked = asked_from_a_source(metadata)?;
    let members: BTreeSet<String> = metadata
        .get("workspace_members")
        .and_then(Value::as_array)
        .ok_or("the metadata has no workspace_members")?
        .iter()
        .filter_map(|id| id.as_str().map(str::to_owned))
        .collect();
    let packages = metadata
        .get_mut("packages")
        .and_then(Value::as_array_mut)
        .ok_or("the metadata has no packages")?;

    let mut outcome = Outcome::default();
    for package in packages.iter_mut() {
        let id = str_field(package, "id").to_owned();
        let name = str_field(package, "name");
        let version = str_field(package, "version");
        let manifest = str_field(package, "manifest_path");
        let line = |from: &str| format!("{name} {version} from {from}");
        if members.contains(&id) {
            if foreign {
                outcome
                    .changed
                    .push(line(&format!("the foreign workspace's member {manifest}")));
                package["source"] = Value::String(CRATES_IO.to_owned());
            } else if let Some(askers) = asked.get(&id) {
                return Err(format!(
                    "{} asks for {name} from a registry or git and gets the workspace member \
                     {name} {version}; exclude the patched copy from the workspace so it is \
                     checked as published",
                    askers.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            continue;
        }
        let Some(source) = package.get("source") else {
            return Err(format!("package {id} has no source field"));
        };
        if is_crates_io(source) {
            continue;
        }
        if let Some(source) = source.as_str() {
            outcome.changed.push(line(source));
        } else if asked.contains_key(&id) {
            outcome.changed.push(line(&format!("path {manifest}")));
        } else {
            outcome.local.push(line(&format!("path {manifest}")));
            continue;
        }
        package["source"] = Value::String(CRATES_IO.to_owned());
    }
    Ok(outcome)
}

#[derive(Debug, Default, PartialEq)]
struct Outcome {
    /// Packages now presented as their crates.io release.
    changed: Vec<String>,
    /// Path crates no dependency asks for from a registry or git, left as they are.
    local: Vec<String>,
}

/// (name, version) of each workspace member.
fn member_versions(metadata: &Value) -> BTreeSet<(String, String)> {
    let members: BTreeSet<&str> = array(metadata, "workspace_members")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    array(metadata, "packages")
        .iter()
        .filter(|p| members.contains(str_field(p, "id")))
        .map(|p| {
            (
                str_field(p, "name").to_owned(),
                str_field(p, "version").to_owned(),
            )
        })
        .collect()
}

/// The (name, version) a cargo-deny "unable to parse manifest" error names, if the line is one.
fn manifest_message_crate(line: &str) -> Option<(&str, &str)> {
    let (_, rest) = line.split_once(MANIFEST_MESSAGE)?;
    let (krate, _) = rest.split_once(": ")?;
    krate.split_once(" = ")
}

/// Copies cargo-deny's log to `out`, leaving out its "unable to parse manifest" errors for the
/// graph's workspace members: a graph read with --metadata was resolved on another machine, where
/// those manifests are. Each member can be named once; more such lines than members is an error.
fn filter_member_messages(
    log: impl BufRead,
    mut out: impl Write,
    members: &BTreeSet<(String, String)>,
) -> Result<usize, String> {
    let mut hidden = 0usize;
    for line in log.split(b'\n') {
        let line = line.map_err(|e| format!("reading cargo-deny's log: {e}"))?;
        let text = String::from_utf8_lossy(&line);
        let member = manifest_message_crate(&text)
            .is_some_and(|(n, v)| members.contains(&(n.to_owned(), v.to_owned())));
        if member {
            hidden += 1;
        } else {
            writeln!(out, "{text}").map_err(|e| format!("writing cargo-deny's log: {e}"))?;
        }
    }
    if hidden > members.len() {
        return Err(format!(
            "cargo-deny could not read {hidden} member manifests, but the graph has {} members",
            members.len()
        ));
    }
    Ok(hidden)
}

fn run_cargo_deny(
    cmd: &mut Command,
    elsewhere: Option<&BTreeSet<(String, String)>>,
) -> Result<std::process::ExitStatus, String> {
    let fail = |e: std::io::Error| format!("running cargo-deny: {e}");
    let Some(members) = elsewhere else {
        return cmd.status().map_err(fail);
    };
    let mut child = cmd.stderr(Stdio::piped()).spawn().map_err(fail)?;
    let stderr = child.stderr.take().ok_or("cargo-deny's log is not piped")?;
    let filtered = filter_member_messages(BufReader::new(stderr), std::io::stderr(), members);
    let status = child.wait().map_err(fail)?;
    let hidden = filtered?;
    if hidden > 0 {
        println!(
            "deny-patched: left out {hidden} cargo-deny errors naming workspace members whose \
             manifests are on the machine the graph was resolved on"
        );
    }
    Ok(status)
}

fn run(args: Options) -> Result<ExitCode, String> {
    let json = if let Some(path) = &args.metadata {
        std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?
    } else {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cmd = Command::new(cargo);
        cmd.args(["metadata", "--format-version", "1"]);
        if let Some(path) = &args.manifest_path {
            cmd.arg("--manifest-path").arg(path);
        }
        cmd.args(&args.cargo_args);
        let out = cmd
            .output()
            .map_err(|e| format!("starting cargo metadata: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "cargo metadata failed ({}):\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        out.stdout
    };
    let mut metadata: Value =
        serde_json::from_slice(&json).map_err(|e| format!("parsing the metadata: {e}"))?;
    let members = member_versions(&metadata);
    let outcome = present_as_published(&mut metadata, args.foreign_workspace)?;
    if outcome.changed.is_empty() {
        println!("deny-patched: no crate in the graph is patched or from git");
    }
    for line in &outcome.changed {
        println!("deny-patched: checked as its crates.io release: {line}");
    }
    for line in &outcome.local {
        println!("deny-patched: local path crate, not a release, left as it is: {line}");
    }

    let rewritten = std::env::temp_dir().join(format!("deny-patched-{}.json", std::process::id()));
    std::fs::write(&rewritten, metadata.to_string())
        .map_err(|e| format!("writing {}: {e}", rewritten.display()))?;
    let cargo_deny = args.cargo_deny.unwrap_or_else(|| "cargo-deny".into());
    let mut cmd = Command::new(&cargo_deny);
    cmd.arg("deny").arg("--metadata-path").arg(&rewritten);
    if let Some(config) = &args.config {
        cmd.arg("--config").arg(config);
    }
    cmd.args(&args.deny_args).args(["check", "advisories"]);
    let elsewhere = args.metadata.is_some().then_some(&members);
    let status = run_cargo_deny(&mut cmd, elsewhere);
    let _ = std::fs::remove_file(&rewritten);
    Ok(if status?.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)).and_then(run) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("deny-patched: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const APP: &str = "path+file:///w#app@0.1.0";

    fn lib(name: &str) -> Value {
        json!([{"name": name, "kind": ["lib"]}])
    }

    fn package(id: &str, name: &str, version: &str, source: &Value, deps: &Value) -> Value {
        json!({"id": id, "name": name, "version": version, "source": source,
               "manifest_path": format!("/{name}-{version}/Cargo.toml"),
               "targets": lib(name), "dependencies": deps})
    }

    fn dep(name: &str, source: &Value) -> Value {
        json!({"name": name, "source": source, "kind": null, "target": null})
    }

    fn edge(name: &str, pkg: &str) -> Value {
        json!({"name": name.replace('-', "_"), "pkg": pkg,
               "dep_kinds": [{"kind": null, "target": null}]})
    }

    /// A graph from packages and resolve edges (from id, extern name, to id), members first.
    fn graph(members: &[&str], packages: &[Value], edges: &[(&str, &str, &str)]) -> Value {
        let nodes: Vec<Value> = packages
            .iter()
            .map(|p| {
                let id = p["id"].as_str().unwrap();
                let deps: Vec<Value> = edges
                    .iter()
                    .filter(|(from, _, _)| *from == id)
                    .map(|(_, name, to)| edge(name, to))
                    .collect();
                json!({"id": id, "deps": deps})
            })
            .collect();
        json!({"workspace_members": members, "packages": packages,
               "resolve": {"nodes": nodes, "root": null}})
    }

    const RMCP: &str = "path+file:///w/patches/rmcp#3.11.0";
    const PDU: &str = "git+https://example.org/ironrdp?rev=abc#ironrdp-pdu@0.9.0";
    const HELPER: &str = "path+file:///w/helper#0.1.0";
    const SERDE: &str = "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0";

    fn example() -> Value {
        let git = json!("git+https://example.org/ironrdp?rev=abc");
        graph(
            &[APP],
            &[
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &Value::Null,
                    &json!([
                        dep("rmcp", &json!(CRATES_IO)),
                        dep("ironrdp-pdu", &git),
                        dep("helper", &Value::Null),
                        dep("serde", &json!(CRATES_IO))
                    ]),
                ),
                package(HELPER, "helper", "0.1.0", &Value::Null, &json!([])),
                package(RMCP, "rmcp", "3.11.0", &Value::Null, &json!([])),
                package(
                    PDU,
                    "ironrdp-pdu",
                    "0.9.0",
                    &json!("git+https://example.org/ironrdp?rev=abc#abc"),
                    &json!([]),
                ),
                package(SERDE, "serde", "1.0.0", &json!(CRATES_IO), &json!([])),
            ],
            &[
                (APP, "rmcp", RMCP),
                (APP, "ironrdp-pdu", PDU),
                (APP, "helper", HELPER),
                (APP, "serde", SERDE),
            ],
        )
    }

    fn sources(metadata: &Value) -> Vec<(String, Value)> {
        metadata["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["name"].as_str().unwrap().to_owned(), p["source"].clone()))
            .collect()
    }

    #[test]
    fn patched_and_git_crates_take_the_crates_io_source_and_local_ones_keep_theirs() {
        let mut metadata = example();
        let outcome = present_as_published(&mut metadata, false).unwrap();
        assert_eq!(
            outcome.changed,
            [
                "rmcp 3.11.0 from path /rmcp-3.11.0/Cargo.toml",
                "ironrdp-pdu 0.9.0 from git+https://example.org/ironrdp?rev=abc#abc"
            ]
        );
        assert_eq!(
            outcome.local,
            ["helper 0.1.0 from path /helper-0.1.0/Cargo.toml"]
        );
        assert_eq!(
            sources(&metadata),
            [
                ("app".to_owned(), Value::Null),
                ("helper".to_owned(), Value::Null),
                ("rmcp".to_owned(), json!(CRATES_IO)),
                ("ironrdp-pdu".to_owned(), json!(CRATES_IO)),
                ("serde".to_owned(), json!(CRATES_IO)),
            ]
        );
    }

    #[test]
    fn a_path_crate_patched_over_a_git_dependency_is_checked() {
        let mut metadata = example();
        metadata["packages"][0]["dependencies"][2]["source"] =
            json!("git+https://example.org/helper");
        let outcome = present_as_published(&mut metadata, false).unwrap();
        assert!(outcome.local.is_empty());
        assert!(outcome
            .changed
            .contains(&"helper 0.1.0 from path /helper-0.1.0/Cargo.toml".to_owned()));
    }

    #[test]
    fn a_graph_with_nothing_patched_is_left_as_it_is() {
        let mut metadata = graph(
            &[APP],
            &[
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &Value::Null,
                    &json!([dep("serde", &json!(CRATES_IO))]),
                ),
                package(SERDE, "serde", "1.0.0", &json!(CRATES_IO), &json!([])),
            ],
            &[(APP, "serde", SERDE)],
        );
        let before = metadata.clone();
        assert_eq!(
            present_as_published(&mut metadata, false).unwrap(),
            Outcome::default()
        );
        assert_eq!(metadata, before);
    }

    #[test]
    fn a_patched_crate_inside_the_workspace_is_refused() {
        let mut metadata = example();
        metadata["workspace_members"]
            .as_array_mut()
            .unwrap()
            .push(json!(RMCP));
        let err = present_as_published(&mut metadata, false).unwrap_err();
        assert!(
            err.contains("asks for rmcp from a registry or git"),
            "{err}"
        );
    }

    /// The reviewer's shape: a patched rand moved into the workspace while another rand comes from
    /// crates.io. A guard by name sees a rand outside the workspace and lets the member through.
    #[test]
    fn a_patched_member_is_refused_when_its_name_also_comes_from_crates_io() {
        const RAND_MEMBER: &str = "path+file:///w/patches/rand#rand@0.0.1";
        const RAND_08: &str = "registry+https://github.com/rust-lang/crates.io-index#rand@0.8.5";
        const OTHER: &str = "registry+https://github.com/rust-lang/crates.io-index#other@1.0.0";
        let mut metadata = graph(
            &[APP, RAND_MEMBER],
            &[
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &Value::Null,
                    &json!([
                        dep("rand", &json!(CRATES_IO)),
                        dep("other", &json!(CRATES_IO))
                    ]),
                ),
                package(RAND_MEMBER, "rand", "0.0.1", &Value::Null, &json!([])),
                package(
                    OTHER,
                    "other",
                    "1.0.0",
                    &json!(CRATES_IO),
                    &json!([dep("rand", &json!(CRATES_IO))]),
                ),
                package(RAND_08, "rand", "0.8.5", &json!(CRATES_IO), &json!([])),
            ],
            &[
                (APP, "rand", RAND_MEMBER),
                (APP, "other", OTHER),
                (OTHER, "rand", RAND_08),
            ],
        );
        let err = present_as_published(&mut metadata, false).unwrap_err();
        assert!(
            err.contains(
                "app asks for rand from a registry or git and gets the workspace member rand 0.0.1"
            ),
            "{err}"
        );
    }

    /// A member that shares a name with a crates.io crate, where no edge asks for the member from a
    /// registry, is our own code and no error.
    #[test]
    fn a_member_named_like_a_crates_io_crate_is_not_refused() {
        const RAND_MEMBER: &str = "path+file:///w/rand#rand@0.0.1";
        const RAND_08: &str = "registry+https://github.com/rust-lang/crates.io-index#rand@0.8.5";
        let mut metadata = graph(
            &[APP, RAND_MEMBER],
            &[
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &Value::Null,
                    &json!([dep("rand", &json!(CRATES_IO))]),
                ),
                package(
                    RAND_MEMBER,
                    "rand",
                    "0.0.1",
                    &Value::Null,
                    &json!([dep("app", &Value::Null)]),
                ),
                package(RAND_08, "rand", "0.8.5", &json!(CRATES_IO), &json!([])),
            ],
            &[(APP, "rand", RAND_08), (RAND_MEMBER, "app", APP)],
        );
        assert_eq!(
            present_as_published(&mut metadata, false).unwrap(),
            Outcome::default()
        );
    }

    /// A crate asked for from crates.io under one name and by path under another: the path one is
    /// local code, though a dependency of the same name is asked for from a registry.
    #[test]
    fn a_path_crate_is_local_when_only_a_renamed_namesake_comes_from_crates_io() {
        const LOCAL: &str = "path+file:///w/local/rand#rand@0.0.1";
        const RAND_08: &str = "registry+https://github.com/rust-lang/crates.io-index#rand@0.8.5";
        let mut renamed = dep("rand", &json!(CRATES_IO));
        renamed["rename"] = json!("rand08");
        let mut metadata = graph(
            &[APP],
            &[
                package(
                    APP,
                    "app",
                    "0.1.0",
                    &Value::Null,
                    &json!([renamed, dep("rand", &Value::Null)]),
                ),
                package(LOCAL, "rand", "0.0.1", &Value::Null, &json!([])),
                package(RAND_08, "rand", "0.8.5", &json!(CRATES_IO), &json!([])),
            ],
            &[(APP, "rand08", RAND_08), (APP, "rand", LOCAL)],
        );
        let outcome = present_as_published(&mut metadata, false).unwrap();
        assert_eq!(
            outcome.local,
            ["rand 0.0.1 from path /rand-0.0.1/Cargo.toml"]
        );
        assert!(outcome.changed.is_empty(), "{:?}", outcome.changed);
    }

    #[test]
    fn a_foreign_workspace_has_its_members_checked_as_releases() {
        let mut ours = example();
        present_as_published(&mut ours, false).unwrap();
        assert_eq!(ours["packages"][0]["source"], Value::Null);

        let mut foreign = example();
        let outcome = present_as_published(&mut foreign, true).unwrap();
        assert_eq!(foreign["packages"][0]["source"], json!(CRATES_IO));
        assert!(outcome.changed.contains(
            &"app 0.1.0 from the foreign workspace's member /app-0.1.0/Cargo.toml".to_owned()
        ));
    }

    #[test]
    fn an_edge_no_dependency_declares_is_an_error() {
        let mut metadata = example();
        metadata["packages"][0]["dependencies"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        let err = present_as_published(&mut metadata, false).unwrap_err();
        assert!(err.contains("no dependency"), "{err}");
    }

    fn filtered(log: &str, members: &[(&str, &str)]) -> (Result<usize, String>, String) {
        let members = members
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        let mut out = Vec::new();
        let result = filter_member_messages(log.as_bytes(), &mut out, &members);
        (result, String::from_utf8(out).unwrap())
    }

    const MEMBER_LINE: &str =
        "2026-11-19 00:40:55 [ERROR] unable to parse manifest for ironrdp = 0.17.0: failed to read";

    #[test]
    fn only_manifest_errors_naming_a_member_are_left_out() {
        let other =
            "2026-11-19 00:40:55 [ERROR] unable to parse manifest for picky = 7.0.0-rc.25: failed";
        let log = format!(
            "{MEMBER_LINE}\n{other}\nerror[vulnerability]: Synthetic advisory\n\
             2026-11-19 [ERROR] failed to fetch advisory database\n"
        );
        let (result, out) = filtered(&log, &[("ironrdp", "0.17.0")]);
        assert_eq!(result, Ok(1));
        assert_eq!(
            out,
            format!(
                "{other}\nerror[vulnerability]: Synthetic advisory\n\
                 2026-11-19 [ERROR] failed to fetch advisory database\n"
            )
        );
    }

    #[test]
    fn more_member_manifest_errors_than_members_is_an_error() {
        let log = format!("{MEMBER_LINE}\n{MEMBER_LINE}\n");
        let (result, _) = filtered(&log, &[("ironrdp", "0.17.0")]);
        assert!(result
            .unwrap_err()
            .contains("could not read 2 member manifests"));
    }

    #[test]
    fn options_parse_and_metadata_from_a_file_takes_no_cargo_arguments() {
        let args = |v: &[&str]| parse_args(v.iter().map(OsString::from));
        assert!(args(&["--metadata", "g.json", "--", "--locked"]).is_err());
        assert!(args(&["--metadata", "g.json", "--manifest-path", "Cargo.toml"]).is_err());
        let ok = args(&[
            "--manifest-path",
            "a/Cargo.toml",
            "--foreign-workspace",
            "--deny-arg",
            "--offline",
            "--",
            "--locked",
        ])
        .unwrap();
        assert!(ok.foreign_workspace);
        assert_eq!(ok.cargo_args, [OsString::from("--locked")]);
        assert_eq!(ok.deny_args, [OsString::from("--offline")]);
        assert!(args(&["--bogus"]).is_err());
    }
}
