//! Writes the browser client's built graph: the packages, edges and features ironrdp-web compiles
//! for wasm32. cargo metadata resolves IronRDP's whole workspace (every member, dev-dependencies,
//! features unified across members), and `cargo tree -p ironrdp-web -e normal,build` lists what the
//! client alone builds. This keeps the metadata's packages and resolve nodes that the tree reaches,
//! only the normal and build edges the tree shows, and each node's features as the tree has them.
//! scripts/build-client.sh writes the result as deny-client-graph.json, the graph the advisory
//! check reads, and as client-graph/Cargo.lock, with each package's checksum from the patched
//! workspace's lock, which the security watch reads as data.
//!
//! Usage: client-graph <metadata.json> <tree.txt> <workspace Cargo.lock> <graph out> <lock out>
//! where tree.txt is `cargo tree --prefix depth -f '{p}|{f}'` rooted at the client.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::ExitCode;

use serde_json::Value;

/// (name, version, from a path) of a package. cargo tree names a package by name and version and
/// adds the directory of a path package, so a workspace member and a crates.io release of the same
/// name and version (ironrdp-error 0.2.1 at IronRDP 90d07834) are told apart by the third field.
type Name = (String, String, bool);

/// What `cargo tree` reached from the client: each package with the union of the features it is
/// built with (a package built for the host and for wasm32 can have two sets), and each edge.
#[derive(Debug, Default)]
struct Tree {
    features: BTreeMap<Name, BTreeSet<String>>,
    edges: BTreeSet<(Name, Name)>,
}

/// Reads `cargo tree --prefix depth -f '{p}|{f}'`: a depth, `name vversion` and annotations (a path
/// package's directory among them), `|`, comma-separated features, and ` (*)` on a package whose
/// dependencies were listed above.
fn parse_tree(text: &str) -> Result<Tree, String> {
    let mut tree = Tree::default();
    let mut path: Vec<Name> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let line = line.strip_suffix(" (*)").unwrap_or(line);
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let depth: usize = line[..digits]
            .parse()
            .map_err(|_| format!("a tree line has no depth: {line}"))?;
        let (package, features) = line[digits..]
            .split_once('|')
            .ok_or_else(|| format!("a tree line has no features field: {line}"))?;
        let mut words = package.split_whitespace();
        let (Some(name), Some(version)) =
            (words.next(), words.next().and_then(|v| v.strip_prefix('v')))
        else {
            return Err(format!("a tree line names no package: {line}"));
        };
        let from_path = words.any(|w| w.starts_with("(/"));
        let key = (name.to_owned(), version.to_owned(), from_path);
        if depth > path.len() {
            return Err(format!("the tree skips a level at {line}"));
        }
        path.truncate(depth);
        if let Some(parent) = path.last() {
            tree.edges.insert((parent.clone(), key.clone()));
        }
        tree.features.entry(key.clone()).or_default().extend(
            features
                .split(',')
                .filter(|f| !f.is_empty())
                .map(str::to_owned),
        );
        path.push(key);
    }
    if tree.features.is_empty() {
        return Err("the tree lists no package".into());
    }
    Ok(tree)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("a graph entry has no {key}"))
}

fn array_mut<'a>(value: &'a mut Value, key: &str) -> Result<&'a mut Vec<Value>, String> {
    value
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .ok_or_else(|| format!("the metadata has no {key} array"))
}

/// The edge kinds the client build follows: normal (`kind` null) and build.
fn built_kind(kind: &Value) -> bool {
    kind["kind"].is_null() || kind["kind"].as_str() == Some("build")
}

/// The metadata reduced to the tree: its packages, resolve nodes, edges and features.
fn built_graph(mut metadata: Value, tree: &Tree) -> Result<Value, String> {
    let mut ids: HashMap<Name, String> = HashMap::new();
    let mut names: HashMap<String, Name> = HashMap::new();
    for p in metadata["packages"]
        .as_array()
        .ok_or("the metadata has no packages array")?
    {
        let name = (
            text(p, "name")?.to_owned(),
            text(p, "version")?.to_owned(),
            p["source"].is_null(),
        );
        let id = text(p, "id")?.to_owned();
        if ids.insert(name.clone(), id.clone()).is_some() && tree.features.contains_key(&name) {
            return Err(format!(
                "the metadata has two packages {} {}, which the tree cannot tell apart",
                name.0, name.1
            ));
        }
        names.insert(id, name);
    }
    let mut kept: BTreeSet<String> = BTreeSet::new();
    for name in tree.features.keys() {
        let id = ids.get(name).ok_or_else(|| {
            format!(
                "the tree reaches {} {}, which the metadata lacks",
                name.0, name.1
            )
        })?;
        kept.insert(id.clone());
    }
    let in_tree = |id: &str| names.get(id).filter(|_| kept.contains(id));

    array_mut(&mut metadata, "packages")?
        .retain(|p| p["id"].as_str().is_some_and(|id| kept.contains(id)));
    for key in ["workspace_members", "workspace_default_members"] {
        if let Some(members) = metadata.get_mut(key).and_then(Value::as_array_mut) {
            members.retain(|id| id.as_str().is_some_and(|id| kept.contains(id)));
        }
    }

    let mut found: BTreeSet<(Name, Name)> = BTreeSet::new();
    let resolve = metadata
        .get_mut("resolve")
        .ok_or("the metadata has no resolve graph")?;
    let nodes = array_mut(resolve, "nodes")?;
    nodes.retain(|n| n["id"].as_str().is_some_and(|id| kept.contains(id)));
    for node in nodes.iter_mut() {
        let from = names[text(node, "id")?].clone();
        let mut deps = Vec::new();
        for mut dep in std::mem::take(array_mut(node, "deps")?) {
            let Some(to) = in_tree(text(&dep, "pkg")?) else {
                continue;
            };
            let edge = (from.clone(), to.clone());
            if !tree.edges.contains(&edge) {
                continue;
            }
            array_mut(&mut dep, "dep_kinds")?.retain(built_kind);
            if dep["dep_kinds"].as_array().is_some_and(Vec::is_empty) {
                return Err(format!(
                    "the tree has {} {} -> {} {}, which the metadata has as a dev edge alone",
                    edge.0 .0, edge.0 .1, edge.1 .0, edge.1 .1
                ));
            }
            found.insert(edge);
            deps.push(dep);
        }
        let targets: BTreeSet<String> = deps
            .iter()
            .map(|d| text(d, "pkg").map(str::to_owned))
            .collect::<Result<_, _>>()?;
        node["deps"] = Value::Array(deps);
        array_mut(node, "dependencies")?
            .retain(|id| id.as_str().is_some_and(|id| targets.contains(id)));
        node["features"] = tree.features[&from].iter().cloned().collect();
    }
    if let Some((from, to)) = tree.edges.difference(&found).next() {
        return Err(format!(
            "the tree has {} {} -> {} {}, which the metadata's resolve graph lacks",
            from.0, from.1, to.0, to.1
        ));
    }
    Ok(metadata)
}

fn quoted(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

/// (name, version, source) of a package; a path package has no source.
type Key = (String, String, Option<String>);

fn package_keys(graph: &Value) -> Result<BTreeSet<Key>, String> {
    graph["packages"]
        .as_array()
        .ok_or("the graph has no packages array")?
        .iter()
        .map(|p| {
            Ok((
                text(p, "name")?.to_owned(),
                text(p, "version")?.to_owned(),
                p["source"].as_str().map(str::to_owned),
            ))
        })
        .collect()
}

/// The workspace lock reduced to the graph's packages, in the lock's order, with name, version,
/// source and checksum under the lock's version header.
fn client_lock(graph: &Value, workspace_lock: &str) -> Result<String, String> {
    let mut wanted = package_keys(graph)?;
    let lock: toml::Value =
        toml::from_str(workspace_lock).map_err(|e| format!("workspace lock: {e}"))?;
    let version = lock
        .get("version")
        .and_then(toml::Value::as_integer)
        .ok_or("the workspace lock has no version header")?;
    let mut out = format!(
        "# The browser client's built graph (deny-client-graph.json) as a Cargo.lock, written by\n\
         # tools/client-graph for the security watch. Data only: nothing builds from it.\n\
         version = {version}\n"
    );
    for p in lock
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let field = |k: &str| p.get(k).and_then(toml::Value::as_str);
        let (Some(name), Some(ver)) = (field("name"), field("version")) else {
            return Err("a workspace lock package has no name or version".into());
        };
        let source = field("source");
        if !wanted.remove(&(name.to_owned(), ver.to_owned(), source.map(str::to_owned))) {
            continue;
        }
        out.push_str(&format!(
            "\n[[package]]\nname = {}\nversion = {}\n",
            quoted(name),
            quoted(ver)
        ));
        if let Some(source) = source {
            out.push_str(&format!("source = {}\n", quoted(source)));
        }
        if let Some(checksum) = field("checksum") {
            out.push_str(&format!("checksum = {}\n", quoted(checksum)));
        }
    }
    if !wanted.is_empty() {
        let names: Vec<String> = wanted.iter().map(|(n, v, _)| format!("{n} {v}")).collect();
        return Err(format!(
            "the workspace lock is not the one the graph was resolved from; it lacks {}",
            names.join(", ")
        ));
    }
    Ok(out)
}

fn run(args: &[String]) -> Result<(), String> {
    let [metadata, tree, lock, graph_out, lock_out] = args else {
        return Err(
            "usage: client-graph <metadata.json> <tree.txt> <workspace Cargo.lock> <graph out> \
             <lock out>"
                .into(),
        );
    };
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let write = |p: &str, s: &str| std::fs::write(p, s).map_err(|e| format!("{p}: {e}"));
    let metadata: Value =
        serde_json::from_str(&read(metadata)?).map_err(|e| format!("{metadata}: {e}"))?;
    let graph = built_graph(metadata, &parse_tree(&read(tree)?)?)?;
    let lock_text = client_lock(&graph, &read(lock)?)?;
    write(graph_out, &format!("{graph}\n"))?;
    write(lock_out, &lock_text)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("client-graph: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn id(name: &str) -> String {
        format!("{CRATES_IO}#{name}@1.0.0")
    }

    fn package(name: &str) -> Value {
        json!({"id": id(name), "name": name, "version": "1.0.0", "source": CRATES_IO})
    }

    /// A workspace member: a path package, which has no source.
    fn member(name: &str) -> Value {
        json!({"id": id(name), "name": name, "version": "1.0.0", "source": null})
    }

    fn dep(to: &str, kinds: &[Option<&str>]) -> Value {
        let kinds: Vec<Value> = kinds
            .iter()
            .map(|k| json!({"kind": k, "target": null}))
            .collect();
        json!({"name": to, "pkg": id(to), "dep_kinds": kinds})
    }

    fn node(name: &str, deps: &[Value], features: &[&str]) -> Value {
        let ids: Vec<Value> = deps.iter().map(|d| d["pkg"].clone()).collect();
        json!({"id": id(name), "dependencies": ids, "deps": deps, "features": features})
    }

    /// A workspace in which `app` (the client) uses `built` normally and `tester` as a dev
    /// dependency, `built` uses `native` behind a feature another member turned on, and `other`
    /// is a member the client does not use.
    fn workspace() -> Value {
        let mut packages = ["app", "built", "native", "tester", "other"].map(package);
        packages[0] = member("app");
        json!({
            "packages": packages,
            "workspace_members": [id("app"), id("other")],
            "resolve": {"root": null, "nodes": [
                node("app", &[dep("built", &[None]), dep("tester", &[Some("dev")])], &["default"]),
                node("built", &[dep("native", &[None])], &["default", "native", "std"]),
                node("native", &[], &[]),
                node("tester", &[dep("built", &[None])], &[]),
                node("other", &[dep("built", &[None])], &[]),
            ]},
        })
    }

    const TREE: &str = "0app v1.0.0 (/w/app)|default\n1built v1.0.0|default,std\n";

    fn names(graph: &Value, key: &str) -> Vec<String> {
        graph[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                p.as_str()
                    .map_or_else(|| p["name"].as_str().unwrap().to_owned(), str::to_owned)
            })
            .collect()
    }

    #[test]
    fn the_graph_holds_what_the_client_builds_with_its_features() {
        let graph = built_graph(workspace(), &parse_tree(TREE).unwrap()).unwrap();
        assert_eq!(names(&graph, "packages"), ["app", "built"]);
        assert_eq!(names(&graph, "workspace_members"), [id("app")]);
        let nodes = graph["resolve"]["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(
            nodes[0]["deps"].as_array().unwrap().len(),
            1,
            "the dev edge is gone"
        );
        assert_eq!(nodes[0]["dependencies"], json!([id("built")]));
        assert_eq!(
            nodes[1]["deps"],
            json!([]),
            "native is behind a feature the client leaves off"
        );
        assert_eq!(nodes[1]["features"], json!(["default", "std"]));
    }

    #[test]
    fn a_package_built_twice_has_the_union_of_its_features() {
        let tree =
            parse_tree("0app v1.0.0 (/w/app)|\n1built v1.0.0|std\n1built v1.0.0|alloc (*)\n")
                .unwrap();
        let features = &tree.features[&("built".to_owned(), "1.0.0".to_owned(), false)];
        assert_eq!(features.iter().collect::<Vec<_>>(), ["alloc", "std"]);
    }

    #[test]
    fn a_member_and_a_release_of_the_same_name_and_version_are_told_apart() {
        let mut metadata = workspace();
        let release = format!("{CRATES_IO}#app@1.0.0-release");
        metadata["packages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": release, "name": "app", "version": "1.0.0", "source": CRATES_IO}));
        let graph = built_graph(metadata, &parse_tree(TREE).unwrap()).unwrap();
        assert_eq!(names(&graph, "packages"), ["app", "built"]);
        assert!(
            graph["packages"][0]["source"].is_null(),
            "the member is kept"
        );
    }

    #[test]
    fn two_releases_of_the_same_name_and_version_are_refused() {
        let mut metadata = workspace();
        let twin = "git+https://example.org/built#built@1.0.0";
        metadata["packages"].as_array_mut().unwrap().push(
            json!({"id": twin, "name": "built", "version": "1.0.0", "source": "git+https://example.org/built"}),
        );
        let err = built_graph(metadata, &parse_tree(TREE).unwrap()).unwrap_err();
        assert!(err.contains("two packages built 1.0.0"), "{err}");
    }

    #[test]
    fn a_tree_package_the_metadata_lacks_is_refused() {
        let tree = parse_tree("0app v1.0.0 (/w/app)|\n1built v1.0.1|\n").unwrap();
        let err = built_graph(workspace(), &tree).unwrap_err();
        assert!(err.contains("built 1.0.1"), "{err}");
    }

    #[test]
    fn a_tree_edge_the_metadata_lacks_is_refused() {
        let tree = parse_tree("0app v1.0.0 (/w/app)|\n1native v1.0.0|\n").unwrap();
        let err = built_graph(workspace(), &tree).unwrap_err();
        assert!(err.contains("app 1.0.0 -> native 1.0.0"), "{err}");
    }

    const WORKSPACE_LOCK: &str = r#"
version = 4

[[package]]
name = "app"
version = "1.0.0"

[[package]]
name = "built"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"

[[package]]
name = "native"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bb"
"#;

    #[test]
    fn the_lock_holds_the_graph_packages_alone_with_their_checksums() {
        let graph = built_graph(workspace(), &parse_tree(TREE).unwrap()).unwrap();
        let out = client_lock(&graph, WORKSPACE_LOCK).unwrap();
        let lock: toml::Value = toml::from_str(&out).unwrap();
        assert_eq!(lock["version"].as_integer(), Some(4));
        let packages = lock["package"].as_array().unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[1]["checksum"].as_str(), Some("aa"));
        assert!(!out.contains("native"));
    }

    #[test]
    fn a_graph_package_the_lock_lacks_is_refused() {
        let graph = json!({"packages": [
            {"name": "built", "version": "1.0.1", "source": CRATES_IO},
        ]});
        let err = client_lock(&graph, WORKSPACE_LOCK).unwrap_err();
        assert!(err.contains("built 1.0.1"), "{err}");
    }
}
