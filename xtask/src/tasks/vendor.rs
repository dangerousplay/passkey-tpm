//! `cargo xtask vendor`: every crate the workspace build needs, for offline distribution
//! builds.
//!
//! Writes `target/dist/passkey-tpm-<version>-vendor.tar.xz`, which unpacks into the source
//! tree as:
//!
//! - `vendor/`: `cargo vendor --locked` output for the workspace (the packaged binaries and
//!   xtask, which installs them). The separate `fuzz/` workspace is not packaged.
//! - `.cargo/config.toml`: the repository's own config plus the source replacement that
//!   points crates.io at `vendor/`, so `cargo build --offline --locked` works after
//!   `tar -xf` in the source root (the layout obs-service-cargo produces). Fedora's
//!   `%cargo_prep -v vendor` replaces this file with its own and only uses `vendor/`.
//!
//! The release workflow (GoReleaser hook) uploads the tarball as a release asset and lists it
//! in `checksums.txt`, which is Sigstore-signed; the Fedora spec names it as `Source1`.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::runner::{cargo, exec, workspace_root, Error, Result};

/// Source replacement appended to `.cargo/config.toml` inside the tarball.
const VENDORED_SOURCES: &str =
    "\n# Added by `cargo xtask vendor`: build from the vendored crates.\n\
[source.crates-io]\n\
replace-with = \"vendored-sources\"\n\
\n\
[source.vendored-sources]\n\
directory = \"vendor\"\n";

/// The release asset name for `version` (as written in Cargo.toml).
pub fn archive_name(version: &str) -> String {
    format!("passkey-tpm-{version}-vendor.tar.xz")
}

/// `.cargo/config.toml` for the tarball: the repository's config (aliases) plus the
/// vendored source replacement.
fn vendored_config(repo_config: Option<&str>) -> String {
    let mut text = repo_config.unwrap_or_default().to_owned();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(VENDORED_SOURCES);
    text
}

/// Archive timestamps: `SOURCE_DATE_EPOCH` if set, else the HEAD commit time, else 0, so the
/// same commit gives the same tarball.
fn source_date_epoch(ws: &Path) -> String {
    if let Some(epoch) = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .filter(|e| !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()))
    {
        return epoch;
    }
    Command::new("git")
        .current_dir(ws)
        .args(["log", "-1", "--format=%ct"])
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| "0".to_owned())
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |e| Error::Msg(format!("{}: {e}", path.display()))
}

pub fn run(args: &[String]) -> Result {
    if let Some(arg) = args.first() {
        return Err(Error::Msg(format!("unexpected argument `{arg}`")));
    }
    let ws = workspace_root();
    let version = super::dist::version()?;
    let dist = ws.join("target").join("dist");
    let stage = dist.join(format!("passkey-tpm-{version}-vendor"));
    if stage.exists() {
        fs::remove_dir_all(&stage).map_err(io(&stage))?;
    }
    let cargo_dir = stage.join(".cargo");
    fs::create_dir_all(&cargo_dir).map_err(io(&cargo_dir))?;

    // `cargo vendor` prints the config snippet on stdout; the tarball carries its own.
    exec(
        cargo()
            .args(["vendor", "--locked", "--quiet"])
            .arg(stage.join("vendor"))
            .stdout(Stdio::null()),
    )?;

    let repo_config = fs::read_to_string(ws.join(".cargo").join("config.toml")).ok();
    let config = cargo_dir.join("config.toml");
    fs::write(&config, vendored_config(repo_config.as_deref())).map_err(io(&config))?;

    let archive = dist.join(archive_name(&version));
    exec(
        Command::new("tar")
            .current_dir(&stage)
            .args([
                "--sort=name",
                "--owner=0",
                "--group=0",
                "--numeric-owner",
                "--format=gnu",
            ])
            .arg(format!("--mtime=@{}", source_date_epoch(&ws)))
            .arg("-cJf")
            .arg(&archive)
            .args([".cargo", "vendor"]),
    )?;
    fs::remove_dir_all(&stage).map_err(io(&stage))?;
    println!("wrote {}", archive.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_name_matches_the_spec_source() {
        assert_eq!(
            archive_name("0.1.0-beta.6"),
            "passkey-tpm-0.1.0-beta.6-vendor.tar.xz"
        );
        let spec =
            fs::read_to_string(workspace_root().join("packaging/fedora/passkey-tpm.spec")).unwrap();
        assert!(
            spec.contains("%{name}-%{upstream_version}-vendor.tar.xz"),
            "Source1 must name the tarball `cargo xtask vendor` writes"
        );
    }

    #[test]
    fn config_keeps_the_repository_aliases_and_replaces_crates_io() {
        let config = vendored_config(Some("[alias]\nxtask = \"run -p xtask --\""));
        assert!(config.starts_with("[alias]\nxtask = \"run -p xtask --\"\n"));
        let table: toml::Table = config.parse().unwrap();
        assert_eq!(
            table["source"]["crates-io"]["replace-with"].as_str(),
            Some("vendored-sources")
        );
        assert_eq!(
            table["source"]["vendored-sources"]["directory"].as_str(),
            Some("vendor")
        );
        assert!(table.contains_key("alias"));
    }

    #[test]
    fn config_without_a_repository_config_is_valid() {
        let table: toml::Table = vendored_config(None).parse().unwrap();
        assert!(table.contains_key("source"));
    }

    #[test]
    fn checked_in_repository_config_has_no_source_replacement() {
        // Appending [source.crates-io] would duplicate a table the repo config already has.
        let text = fs::read_to_string(workspace_root().join(".cargo/config.toml")).unwrap();
        let table: toml::Table = vendored_config(Some(&text)).parse().unwrap();
        assert!(table.contains_key("source"));
    }
}
