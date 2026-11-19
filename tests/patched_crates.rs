//! Every crate under patches/ is in a graph the advisory check reads as its crates.io release
//! (tools/deny-patched): the proxy's, from Cargo.lock, or the browser client's, from
//! deny-client-graph.json, which scripts/build-client.sh writes. The client's graph is a file, so
//! a patch changed without rebuilding the client would leave CI checking the old one: this fails.

use std::collections::BTreeSet;
use std::path::Path;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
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

/// (name, version) of each package the proxy's lock takes from a path outside the workspace.
fn proxy_patched(root: &Path) -> BTreeSet<(String, String)> {
    let lock: toml::Value = toml::from_str(&read(&root.join("Cargo.lock"))).unwrap();
    let members = ["web-access-proxy", "deny-patched"];
    lock["package"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p.get("source").is_none())
        .map(|p| {
            (
                p["name"].as_str().unwrap().to_owned(),
                p["version"].as_str().unwrap().to_owned(),
            )
        })
        .filter(|(name, _)| !members.contains(&name.as_str()))
        .collect()
}

/// (name, version) of each package of the client's graph copied in from this repository's patches/.
fn client_patched(root: &Path) -> BTreeSet<(String, String)> {
    let graph: serde_json::Value =
        serde_json::from_str(&read(&root.join("deny-client-graph.json"))).unwrap();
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
        .filter(|p| {
            p["manifest_path"]
                .as_str()
                .unwrap()
                .starts_with("/ironrdp/patches/")
        })
        .map(|p| {
            (
                p["name"].as_str().unwrap().to_owned(),
                p["version"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn every_patched_crate_is_in_a_checked_graph_at_its_committed_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let patches = patches(root);
    let proxy = proxy_patched(root);
    let client = client_patched(root);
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
            "patches/ holds {} {}, which neither Cargo.lock nor deny-client-graph.json uses; \
             a client patch needs scripts/build-client.sh run again",
            krate.0,
            krate.1
        );
    }
}
