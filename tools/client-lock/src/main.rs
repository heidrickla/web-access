//! Writes the browser client's built graph as a Cargo.lock. The graph is the one
//! scripts/build-client.sh resolves and keeps as deny-client-graph.json (its `packages`); the lock it
//! was resolved from, the patched IronRDP workspace's, gives each package's checksum. The output
//! holds exactly the graph's packages, with name, version, source and checksum, under the
//! workspace lock's version header: the security watch reads it as data, so it audits the crates
//! the client is built from and none of IronRDP's other crates.
//!
//! Usage: client-lock <deny-client-graph.json> <workspace Cargo.lock>   (the lock goes to stdout)

use std::collections::BTreeSet;
use std::process::ExitCode;

/// (name, version, source) of a package; a path package has no source.
type Key = (String, String, Option<String>);

fn quoted(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

fn built_graph(metadata: &serde_json::Value) -> Result<BTreeSet<Key>, String> {
    let packages = metadata["packages"]
        .as_array()
        .ok_or("the graph has no packages array")?;
    packages
        .iter()
        .map(|p| {
            let field = |k: &str| {
                p[k].as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("a graph package has no {k}"))
            };
            Ok((
                field("name")?,
                field("version")?,
                p["source"].as_str().map(str::to_owned),
            ))
        })
        .collect()
}

/// The workspace lock reduced to the graph's packages, in the lock's order.
fn client_lock(metadata: &serde_json::Value, workspace_lock: &str) -> Result<String, String> {
    let mut wanted = built_graph(metadata)?;
    let lock: toml::Value =
        toml::from_str(workspace_lock).map_err(|e| format!("workspace lock: {e}"))?;
    let version = lock
        .get("version")
        .and_then(toml::Value::as_integer)
        .ok_or("the workspace lock has no version header")?;
    let mut out = format!(
        "# The browser client's built graph (deny-client-graph.json) as a Cargo.lock, written by\n\
         # tools/client-lock for the security watch. Data only: nothing builds from it.\n\
         version = {version}\n"
    );
    for p in lock
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let text = |k: &str| p.get(k).and_then(toml::Value::as_str);
        let (Some(name), Some(ver)) = (text("name"), text("version")) else {
            return Err("a workspace lock package has no name or version".into());
        };
        let source = text("source");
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
        if let Some(checksum) = text("checksum") {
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [graph, lock] = args.as_slice() else {
        eprintln!("usage: client-lock <deny-client-graph.json> <workspace Cargo.lock>");
        return ExitCode::from(2);
    };
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let result = read(graph).and_then(|g| {
        let metadata = serde_json::from_str(&g).map_err(|e| format!("{graph}: {e}"))?;
        client_lock(&metadata, &read(lock)?)
    });
    match result {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("client-lock: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    const WORKSPACE_LOCK: &str = r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["built", "native"]

[[package]]
name = "built"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"

[[package]]
name = "native"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bb"
"#;

    #[test]
    fn the_lock_holds_the_graph_packages_alone_with_their_checksums() {
        let graph = json!({"packages": [
            {"name": "app", "version": "0.1.0", "source": null},
            {"name": "built", "version": "1.0.0", "source": CRATES_IO},
        ]});
        let out = client_lock(&graph, WORKSPACE_LOCK).unwrap();
        let lock: toml::Value = toml::from_str(&out).unwrap();
        assert_eq!(lock["version"].as_integer(), Some(4));
        let packages = lock["package"].as_array().unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0]["name"].as_str(), Some("app"));
        assert!(packages[0].get("source").is_none());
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
