//! `cargo xtask aur --source-sha256 HEX --bin-sha256 HEX --out DIR`: the AUR recipes of a
//! published release, with pinned checksums.
//!
//! The checked-in `packaging/arch*/` files are rendered before the tag exists, so they say
//! `sha256sums=('SKIP')`. The AUR workflow (`.github/workflows/aur.yml`) hashes the tag
//! archive and the release's `.pkg.tar.zst`, then renders the same templates with those
//! hashes into `DIR/passkey-tpm/` and `DIR/passkey-tpm-bin/` (PKGBUILD and .SRCINFO).

use std::fs;
use std::path::PathBuf;

use super::version::{arch_recipes, ArchSums};
use crate::runner::{workspace_root, Error, Result};

/// `packaging/<dir>` → AUR package name.
const PACKAGES: &[(&str, &str)] = &[("arch", "passkey-tpm"), ("arch-bin", "passkey-tpm-bin")];

#[derive(Debug, PartialEq, Eq)]
struct Options {
    sums: ArchSums,
    out: PathBuf,
}

fn sha256(flag: &str, value: &str) -> Result<String> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value)
    } else {
        Err(Error::Msg(format!(
            "{flag} needs a SHA-256 in hex, got `{value}`"
        )))
    }
}

fn parse(args: &[String]) -> Result<Options> {
    let (mut source, mut bin, mut out) = (None, None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| Error::Msg(format!("{flag} needs a value")))
        };
        match arg.as_str() {
            "--source-sha256" => source = Some(sha256(arg, &value(arg)?)?),
            "--bin-sha256" => bin = Some(sha256(arg, &value(arg)?)?),
            "--out" => out = Some(PathBuf::from(value(arg)?)),
            other => return Err(Error::Msg(format!("unexpected argument `{other}`"))),
        }
    }
    match (source, bin, out) {
        (Some(source), Some(bin), Some(out)) => Ok(Options {
            sums: ArchSums { source, bin },
            out,
        }),
        _ => Err(Error::Msg(
            "usage: cargo xtask aur --source-sha256 HEX --bin-sha256 HEX --out DIR".into(),
        )),
    }
}

/// (AUR package, file name, contents) for every AUR file.
fn recipes(sums: &ArchSums) -> Result<Vec<(&'static str, String, String)>> {
    let dirs: Vec<&str> = PACKAGES.iter().map(|(dir, _)| *dir).collect();
    let files = arch_recipes(&workspace_root(), &dirs, sums)?;
    let out: Vec<_> = files
        .into_iter()
        .filter_map(|(dir, file, text)| {
            PACKAGES
                .iter()
                .find(|(d, _)| *d == dir)
                .map(|(_, pkg)| (*pkg, file, text))
        })
        .collect();
    for (_, pkg) in PACKAGES {
        for file in ["PKGBUILD", ".SRCINFO"] {
            if !out.iter().any(|(p, f, _)| p == pkg && f == file) {
                return Err(Error::Msg(format!("no template renders {pkg}/{file}")));
            }
        }
    }
    Ok(out)
}

pub fn run(args: &[String]) -> Result {
    let opts = parse(args)?;
    for (pkg, file, text) in recipes(&opts.sums)? {
        let dir = opts.out.join(pkg);
        fs::create_dir_all(&dir).map_err(|e| Error::Msg(format!("{}: {e}", dir.display())))?;
        let path = dir.join(&file);
        fs::write(&path, text).map_err(|e| Error::Msg(format!("{}: {e}", path.display())))?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "a3de9763baaccc6f68864b1d61158f71051b2c0a62a7ab233d94eadf19fcd1ab";
    const B: &str = "806c35e85bf6886a6be9783cd0836e242a7de3870ce884eeb49273acae193d30";

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn arguments() {
        let opts = parse(&s(&[
            "--source-sha256",
            &A.to_uppercase(),
            "--bin-sha256",
            B,
            "--out",
            "/tmp/aur",
        ]))
        .unwrap();
        assert_eq!(opts.sums.source, A, "hashes are lowercased");
        assert_eq!(opts.sums.bin, B);
        assert_eq!(opts.out, PathBuf::from("/tmp/aur"));
        assert!(parse(&s(&["--source-sha256", A, "--out", "x"])).is_err());
        assert!(parse(&s(&[
            "--source-sha256",
            "SKIP",
            "--bin-sha256",
            B,
            "--out",
            "x"
        ]))
        .is_err());
        assert!(parse(&s(&[
            "--source-sha256",
            &A[1..],
            "--bin-sha256",
            B,
            "--out",
            "x"
        ]))
        .is_err());
        assert!(parse(&s(&["--bin-sha256"])).is_err());
    }

    #[test]
    fn published_recipes_pin_both_hashes() {
        let sums = ArchSums {
            source: A.into(),
            bin: B.into(),
        };
        let files = recipes(&sums).unwrap();
        assert_eq!(files.len(), 4);
        for (pkg, file, text) in &files {
            assert!(
                !text.contains("SKIP"),
                "{pkg}/{file} still skips the checksum"
            );
            let expected = if *pkg == "passkey-tpm" { A } else { B };
            assert!(text.contains(expected), "{pkg}/{file} lacks its hash");
            assert!(
                !text.contains("Checked-in copy"),
                "{pkg}/{file} keeps the repository-only note"
            );
        }
        let pkgbuild = |pkg: &str| {
            files
                .iter()
                .find(|(p, f, _)| *p == pkg && f == "PKGBUILD")
                .map(|(_, _, t)| t.as_str())
                .unwrap()
        };
        assert!(pkgbuild("passkey-tpm").contains(&format!("sha256sums=('{A}')")));
        assert!(pkgbuild("passkey-tpm-bin").contains(&format!("sha256sums=('{B}')")));
        assert!(pkgbuild("passkey-tpm-bin").contains("conflicts=('passkey-tpm')"));
    }
}
