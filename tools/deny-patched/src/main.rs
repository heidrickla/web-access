//! Runs `cargo deny check advisories` on a crate graph in which every crate cargo took from a path or
//! git source (a `[patch]` fork, a git dependency) stands as the crates.io package of the same name
//! and version. cargo-deny matches advisories and yanks against crates.io packages only, so without
//! this a forked crate drops out of the check. Nothing lists the patched crates: they are read from
//! `cargo metadata` on every run, so adding or bumping a patch needs no change here.
//!
//! Usage: deny-patched [--manifest-path <Cargo.toml> | --metadata <file.json>] [--config <deny.toml>]
//!                     [--cargo-deny <program>] [--deny-arg <cargo-deny option>]...
//!                     [-- <cargo metadata arguments>]

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use serde_json::Value;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE: &str = "sparse+https://index.crates.io/";

#[derive(Debug, Default)]
struct Options {
    manifest_path: Option<PathBuf>,
    metadata: Option<PathBuf>,
    config: Option<PathBuf>,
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

/// Gives the crates.io source to every package outside the workspace that came from git, or from a
/// path in place of a crate some dependency asks for from a registry or git (a `[patch]`). A path
/// crate that is only ever asked for by path is local code, not a release: it is listed, unchanged.
/// A crate asked for from crates.io that resolved to a workspace member is an error: members keep
/// their source, so it would go unchecked.
fn present_as_published(metadata: &mut Value) -> Result<Outcome, String> {
    let members: Vec<String> = metadata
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

    let is_member = |p: &Value| members.iter().any(|m| m == str_field(p, "id"));
    let member_names: Vec<&str> = packages
        .iter()
        .filter(|p| is_member(p))
        .map(|p| str_field(p, "name"))
        .collect();
    let outside_names: Vec<&str> = packages
        .iter()
        .filter(|p| !is_member(p))
        .map(|p| str_field(p, "name"))
        .collect();
    let mut asked_from_source: Vec<&str> = Vec::new();
    for package in packages.iter() {
        let deps = package.get("dependencies").and_then(Value::as_array);
        for dep in deps.into_iter().flatten() {
            let name = str_field(dep, "name");
            if dep.get("source").is_some_and(|s| !s.is_null()) {
                asked_from_source.push(name);
            }
            if dep.get("source").is_some_and(is_crates_io)
                && member_names.contains(&name)
                && !outside_names.contains(&name)
            {
                return Err(format!(
                    "{} asks for {name} from crates.io and gets the workspace member of that name; \
                     exclude the patched copy from the workspace so it is checked as published",
                    str_field(package, "name")
                ));
            }
        }
    }

    let asked_from_source: Vec<String> = asked_from_source.into_iter().map(str::to_owned).collect();
    let mut outcome = Outcome::default();
    for package in packages.iter_mut() {
        let id = str_field(package, "id");
        if members.iter().any(|m| m == id) {
            continue;
        }
        let Some(source) = package.get("source") else {
            return Err(format!("package {id} has no source field"));
        };
        if is_crates_io(source) {
            continue;
        }
        let name = str_field(package, "name");
        let line = |from: &str| format!("{name} {} from {from}", str_field(package, "version"));
        if let Some(source) = source.as_str() {
            outcome.changed.push(line(source));
        } else {
            let from = format!("path {}", str_field(package, "manifest_path"));
            if asked_from_source.iter().any(|n| n == name) {
                outcome.changed.push(line(&from));
            } else {
                outcome.local.push(line(&from));
                continue;
            }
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

/// cargo-deny logs an error for each workspace member whose manifest it cannot read. A graph read
/// with --metadata was resolved on another machine, where those manifests are, so there the
/// messages say nothing about the check; they are left out and counted. Everything else passes.
fn is_member_manifest_message(line: &str) -> bool {
    line.contains("[ERROR] unable to parse manifest for ")
}

fn run_cargo_deny(cmd: &mut Command, elsewhere: bool) -> std::io::Result<std::process::ExitStatus> {
    if !elsewhere {
        return cmd.status();
    }
    let mut child = cmd.stderr(Stdio::piped()).spawn()?;
    let mut hidden = 0usize;
    if let Some(stderr) = child.stderr.take() {
        let mut reader = BufReader::new(stderr);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? > 0 {
            let text = String::from_utf8_lossy(&line);
            if is_member_manifest_message(&text) {
                hidden += 1;
            } else {
                eprint!("{text}");
            }
            line.clear();
        }
    }
    let status = child.wait()?;
    if hidden > 0 {
        println!(
            "deny-patched: left out {hidden} cargo-deny errors about workspace members' manifests, \
             which are on the machine the graph was resolved on"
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
    let outcome = present_as_published(&mut metadata)?;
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
    let elsewhere = args.metadata.is_some();
    let status = run_cargo_deny(&mut cmd, elsewhere);
    let _ = std::fs::remove_file(&rewritten);
    let status = status.map_err(|e| format!("running {}: {e}", cargo_deny.to_string_lossy()))?;
    Ok(if status.success() {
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

    fn graph() -> Value {
        json!({
            "workspace_members": ["path+file:///w#app@0.1.0"],
            "packages": [
                {"id": "path+file:///w#app@0.1.0", "name": "app", "version": "0.1.0", "source": null,
                 "manifest_path": "/w/Cargo.toml",
                 "dependencies": [
                    {"name": "rmcp", "source": CRATES_IO},
                    {"name": "ironrdp-pdu", "source": "git+https://example.org/ironrdp?rev=abc"},
                    {"name": "helper", "source": null}]},
                {"id": "path+file:///w/helper#0.1.0", "name": "helper", "version": "0.1.0",
                 "source": null, "manifest_path": "/w/helper/Cargo.toml", "dependencies": []},
                {"id": "path+file:///w/patches/rmcp#3.11.0", "name": "rmcp", "version": "3.11.0",
                 "source": null, "manifest_path": "/w/patches/rmcp/Cargo.toml", "dependencies": []},
                {"id": "git+https://example.org/ironrdp?rev=abc#abc", "name": "ironrdp-pdu",
                 "version": "0.9.0", "source": "git+https://example.org/ironrdp?rev=abc#abc",
                 "manifest_path": "/g/Cargo.toml", "dependencies": []},
                {"id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0",
                 "name": "serde", "version": "1.0.0", "source": CRATES_IO,
                 "manifest_path": "/r/Cargo.toml", "dependencies": []}
            ]
        })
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
        let mut metadata = graph();
        let outcome = present_as_published(&mut metadata).unwrap();
        assert_eq!(
            outcome.changed,
            [
                "rmcp 3.11.0 from path /w/patches/rmcp/Cargo.toml",
                "ironrdp-pdu 0.9.0 from git+https://example.org/ironrdp?rev=abc#abc"
            ]
        );
        assert_eq!(
            outcome.local,
            ["helper 0.1.0 from path /w/helper/Cargo.toml"]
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
        let mut metadata = graph();
        metadata["packages"][0]["dependencies"][2]["source"] =
            json!("git+https://example.org/helper");
        let outcome = present_as_published(&mut metadata).unwrap();
        assert!(outcome.local.is_empty());
        assert!(outcome
            .changed
            .contains(&"helper 0.1.0 from path /w/helper/Cargo.toml".to_owned()));
    }

    #[test]
    fn a_graph_with_nothing_patched_is_left_as_it_is() {
        let mut metadata = graph();
        metadata["packages"].as_array_mut().unwrap().drain(1..4);
        metadata["packages"][0]["dependencies"] = json!([]);
        let before = metadata.clone();
        assert_eq!(
            present_as_published(&mut metadata).unwrap(),
            Outcome::default()
        );
        assert_eq!(metadata, before);
    }

    #[test]
    fn a_patched_crate_inside_the_workspace_is_refused() {
        let mut metadata = graph();
        metadata["workspace_members"]
            .as_array_mut()
            .unwrap()
            .push(json!("path+file:///w/patches/rmcp#3.11.0"));
        let err = present_as_published(&mut metadata).unwrap_err();
        assert!(err.contains("asks for rmcp from crates.io"), "{err}");
    }

    #[test]
    fn only_the_member_manifest_message_is_left_out() {
        assert!(is_member_manifest_message(
            "2026-11-19 00:40:55 [ERROR] unable to parse manifest for ironrdp = 0.17.0: failed to read"
        ));
        assert!(!is_member_manifest_message(
            "error[vulnerability]: Synthetic advisory"
        ));
        assert!(!is_member_manifest_message(
            "2026-11-19 [ERROR] failed to fetch advisory database"
        ));
    }

    #[test]
    fn metadata_from_a_file_takes_no_cargo_arguments() {
        let args = |v: &[&str]| parse_args(v.iter().map(OsString::from));
        assert!(args(&["--metadata", "g.json", "--", "--locked"]).is_err());
        assert!(args(&["--metadata", "g.json", "--manifest-path", "Cargo.toml"]).is_err());
        let ok = args(&[
            "--manifest-path",
            "a/Cargo.toml",
            "--deny-arg",
            "--offline",
            "--",
            "--locked",
        ])
        .unwrap();
        assert_eq!(ok.cargo_args, [OsString::from("--locked")]);
        assert_eq!(ok.deny_args, [OsString::from("--offline")]);
        assert!(args(&["--bogus"]).is_err());
    }
}
