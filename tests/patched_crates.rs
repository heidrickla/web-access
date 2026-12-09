//! The graphs the advisory check reads (tools/deny-patched) are the ones the crates in patches/ are
//! built into: the proxy's, which cargo resolves on every run, and the browser client's, which
//! scripts/build-client.sh resolves and keeps as deny-client-graph.json. The client's graph is a
//! file, so a patch, a patched crate or the IronRDP commit changed without rebuilding the client
//! would leave CI checking the old graph: these tests fail then.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// (name, version) of each crate in patches/, from its own manifest.
fn patches(root: &Path) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(root.join("patches")).unwrap() {
        let manifest = entry.unwrap().path().join("Cargo.toml");
        if !manifest.exists() {
            continue;
        }
        let toml: toml::Value = toml::from_str(&read(&manifest)).unwrap();
        let package = &toml["package"];
        out.insert((
            package["name"].as_str().unwrap().to_owned(),
            package["version"].as_str().unwrap().to_owned(),
        ));
    }
    out
}

/// (name, version) of each package outside the workspace whose manifest is under `patches`.
fn from_patches(graph: &serde_json::Value, patches: &Path) -> BTreeSet<(String, String)> {
    let members: BTreeSet<&str> = graph["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    graph["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| !members.contains(p["id"].as_str().unwrap()))
        .filter(|p| p["source"].as_str() != Some(CRATES_IO))
        .filter(|p| Path::new(p["manifest_path"].as_str().unwrap()).starts_with(patches))
        .map(|p| {
            (
                p["name"].as_str().unwrap().to_owned(),
                p["version"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// The proxy's graph, as cargo resolves it from Cargo.lock.
fn proxy_graph(root: &Path) -> serde_json::Value {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--offline", "--locked"])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn client_graph(root: &Path) -> serde_json::Value {
    serde_json::from_str(&read(&root.join("deny-client-graph.json"))).unwrap()
}

/// The value of a `NAME=value` line of scripts/build-client.sh, without quotes.
fn build_setting(root: &Path, name: &str) -> String {
    let script = read(&root.join("scripts/build-client.sh"));
    let prefix = format!("{name}=");
    let value = script
        .lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("scripts/build-client.sh sets no {name}"));
    value.trim_matches('"').to_owned()
}

fn sha256(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Every regular file under `dir`, relative to `root`, with `/` separators.
fn files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files(root, &entry.path(), out);
        } else if kind.is_file() {
            let path = entry.path();
            let parts: Vec<&str> = path
                .strip_prefix(root)
                .unwrap()
                .components()
                .map(|c| c.as_os_str().to_str().unwrap())
                .collect();
            out.push(parts.join("/"));
        }
    }
}

/// The digest scripts/build-client.sh writes into deny-client-graph.json: sha256 of the IronRDP
/// commit line followed by the `sha256sum` lines of patches/ironrdp.patch and of every file of the
/// client's patched crates, in byte order of their paths.
fn client_inputs_digest(root: &Path) -> String {
    let mut paths = vec!["patches/ironrdp.patch".to_owned()];
    for krate in build_setting(root, "CLIENT_PATCHES").split_whitespace() {
        files(root, &root.join("patches").join(krate), &mut paths);
    }
    paths.sort();
    let mut listing = format!("IRONRDP_COMMIT={}\n", build_setting(root, "IRONRDP_COMMIT"));
    for path in &paths {
        assert!(
            !path.contains(['\\', '\n']),
            "sha256sum escapes {path:?}, which this digest does not"
        );
        let digest = sha256(&std::fs::read(root.join(path)).unwrap());
        listing.push_str(&format!("{digest}  {path}\n"));
    }
    sha256(listing.as_bytes())
}

#[test]
fn every_patched_crate_is_in_a_checked_graph_at_its_committed_version() {
    let root = root();
    let patches = patches(root);
    let proxy = from_patches(&proxy_graph(root), &root.join("patches"));
    let client = from_patches(&client_graph(root), Path::new("/ironrdp/patches"));
    assert!(
        !client.is_empty(),
        "deny-client-graph.json names no crate from patches/"
    );
    for krate in proxy.iter().chain(&client) {
        assert!(
            patches.contains(krate),
            "{} {} is patched in a graph but patches/ has no such crate at that version; \
             a client patch needs scripts/build-client.sh run again",
            krate.0,
            krate.1
        );
    }
    for krate in &patches {
        assert!(
            proxy.contains(krate) || client.contains(krate),
            "patches/ holds {} {}, which neither the proxy's graph nor deny-client-graph.json \
             uses; a client patch needs scripts/build-client.sh run again",
            krate.0,
            krate.1
        );
    }
}

#[test]
fn the_client_graph_was_resolved_from_the_committed_inputs() {
    let root = root();
    let graph = client_graph(root);
    let recorded = graph["deny_patched_inputs"].as_str();
    let now = client_inputs_digest(root);
    assert_eq!(
        recorded,
        Some(now.as_str()),
        "deny-client-graph.json was resolved from another IronRDP commit, patches/ironrdp.patch \
         or client patch tree than the committed ones; run scripts/build-client.sh again"
    );
}

/// .cargo/config.toml makes vendor/ the only crates.io source for every directory of the checkout,
/// and vendor/ holds the proxy's graph alone, so a lock beside a client patch cannot resolve here
/// (the security watch audits each Cargo.lock in its own directory with --locked). The client's
/// patched crates are resolved by IronRDP's lock in patches/ironrdp.patch, and CI checks that graph.
#[test]
fn a_client_patch_carries_no_lock_of_its_own() {
    let root = root();
    for krate in build_setting(root, "CLIENT_PATCHES").split_whitespace() {
        let lock = root.join("patches").join(krate).join("Cargo.lock");
        assert!(
            !lock.exists(),
            "{} cannot resolve against vendor/; the client graph is IronRDP's lock in \
             patches/ironrdp.patch",
            lock.display()
        );
    }
}

/// (name, version, source) of each package; a path package has no source.
type LockedPackage = (String, String, Option<String>);

fn package_key(name: &str, version: &str, source: Option<&str>) -> LockedPackage {
    (
        name.to_owned(),
        version.to_owned(),
        source.map(str::to_owned),
    )
}

fn locked_packages(path: &Path) -> BTreeSet<LockedPackage> {
    let lock: toml::Value = toml::from_str(&read(path)).unwrap();
    lock["package"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            package_key(
                p["name"].as_str().unwrap(),
                p["version"].as_str().unwrap(),
                p.get("source").and_then(toml::Value::as_str),
            )
        })
        .collect()
}

/// client-graph/Cargo.lock is the client's built graph written as a Cargo.lock (tools/client-graph),
/// which the security watch reads as data. It must hold exactly the packages of the graph
/// deny-client-graph.json keeps: fewer and the watch audits less than the client is built from, more
/// and it reports advisories in crates of IronRDP's workspace the client never builds.
#[test]
fn the_client_lock_holds_exactly_the_packages_of_the_client_graph() {
    let root = root();
    let locked = locked_packages(&root.join("client-graph/Cargo.lock"));
    let graph = client_graph(root);
    let built: BTreeSet<LockedPackage> = graph["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            package_key(
                p["name"].as_str().unwrap(),
                p["version"].as_str().unwrap(),
                p["source"].as_str(),
            )
        })
        .collect();
    let missing: Vec<_> = built.difference(&locked).collect();
    let extra: Vec<_> = locked.difference(&built).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "client-graph/Cargo.lock differs from deny-client-graph.json; rerun scripts/build-client.sh \
         (--graph-only writes the graph and the lock without a build). Missing {}: {missing:?}; not in the \
         graph {}: {extra:?}",
        missing.len(),
        extra.len()
    );
}

/// The patched differential fixture shares the shipped client's dependency pins. Its upstream
/// baseline and the rest of the IronRDP workspace are checked by tests/client-rsa/run.sh.
#[test]
fn the_patched_rsa_fixture_uses_the_shipped_client_pins() {
    let root = root();
    let client = locked_packages(&root.join("client-graph/Cargo.lock"));
    let fixture = locked_packages(&root.join("tests/client-rsa/after.lock"));
    let client_names: BTreeSet<_> = client.iter().map(|(name, ..)| name).collect();
    let mismatched: Vec<_> = fixture
        .iter()
        .filter(|package| client_names.contains(&package.0) && !client.contains(*package))
        .collect();
    assert!(
        mismatched.is_empty(),
        "tests/client-rsa/after.lock has different pins for shipped packages: {mismatched:?}. \
         Refresh both fixture locks with tests/client-rsa/run.sh --update-locks."
    );
}

/// deny-client-graph.json is the graph the client is built from, rooted at ironrdp-web: every package
/// in it is reached from the root over normal and build edges. IronRDP's whole workspace (its other
/// members, their dev-dependencies) is not the client, and an advisory there is not one in it.
#[test]
fn the_client_graph_is_what_ironrdp_web_builds() {
    let graph = client_graph(root());
    let root_id = graph["resolve"]["root"]
        .as_str()
        .expect("deny-client-graph.json has no resolve root");
    let nodes: std::collections::HashMap<&str, &serde_json::Value> = graph["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["id"].as_str().unwrap(), n))
        .collect();
    assert!(
        root_id.contains("/crates/ironrdp-web#"),
        "the graph's root is {root_id}, not ironrdp-web"
    );
    let mut reached = BTreeSet::from([root_id]);
    let mut queue = vec![root_id];
    while let Some(id) = queue.pop() {
        for dep in nodes[id]["deps"].as_array().unwrap() {
            let kinds = dep["dep_kinds"].as_array().unwrap();
            assert!(
                kinds
                    .iter()
                    .all(|k| k["kind"].is_null() || k["kind"].as_str() == Some("build")),
                "{id} has a dev edge to {}",
                dep["pkg"]
            );
            let to = dep["pkg"].as_str().unwrap();
            if reached.insert(to) {
                queue.push(to);
            }
        }
    }
    let unreached: Vec<&str> = graph["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .filter(|id| !reached.contains(id))
        .collect();
    assert!(
        unreached.is_empty(),
        "deny-client-graph.json holds {} packages ironrdp-web does not build, among them {:?}; \
         rerun scripts/build-client.sh --graph-only",
        unreached.len(),
        &unreached[..unreached.len().min(5)]
    );
}
