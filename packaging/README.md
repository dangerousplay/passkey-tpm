# Packaging files

Distribution-neutral integration files for passkey-tpm. Install paths:

| File | Destination |
|---|---|
| `systemd/passkey-tpm-uvd.service` | `/usr/lib/systemd/system/` |
| `systemd/passkey-tpm-agent.service` | `/usr/lib/systemd/user/` |
| `dbus/io.github.dangerousplay.PasskeyTpm1.conf` | `/usr/share/dbus-1/system.d/` |
| `dbus/io.github.dangerousplay.PasskeyTpm1.service` | `/usr/share/dbus-1/system-services/` |
| `polkit/50-passkey-tpm-fprintd.rules` | `/usr/share/polkit-1/rules.d/` |
| `udev/70-passkey-tpm-uhid.rules` | `/usr/lib/udev/rules.d/` |
| `sysusers/passkey-tpm.conf` | `/usr/lib/sysusers.d/` |
| `modules-load/passkey-tpm.conf` | `/usr/lib/modules-load.d/` (loads `uhid`) |

Binaries go to `/usr/libexec/passkey-tpm/` (Debian: `/usr/libexec` is fine since bookworm).
Users need no group membership: the broker is the only TPM client and the agent gets
`/dev/uhid` through `uaccess`.

The D-Bus name prefix `io.github.dangerousplay` is provisional.

## Building packages

All recipes install through `cargo xtask dist --destdir <root>`, so every distribution
ships the same files:

| Distribution | Recipe | Notes |
|---|---|---|
| Arch / AUR | `packaging/arch/PKGBUILD` | `--libexecdir /usr/lib` (Arch policy) |
| Arch / AUR (prebuilt) | `packaging/arch-bin/PKGBUILD` | `passkey-tpm-bin`: repackages the release's `.pkg.tar.zst` |
| Fedora / COPR, openSUSE / OBS | `packaging/fedora/passkey-tpm.spec` | one spec, `%if 0%{?suse_version}` branches; vendored crates (Source1) |
| Debian / Ubuntu PPA | `packaging/debian/` (copy to `debian/`) | cargo build; an archive upload would use debcargo-packaged crates |

The version-bearing files (`arch/PKGBUILD`, `arch/.SRCINFO`, `arch-bin/PKGBUILD`,
`arch-bin/.SRCINFO`, `fedora/passkey-tpm.spec`, `debian/changelog`) are generated: edit [`templates/`](templates/) and
[`releases.toml`](releases.toml), then `cargo xtask version --render`. CI fails on drift
(`cargo xtask version --check`); `cargo xtask version <new> --summary "..."` bumps the version.

`cargo xtask dist` (no `--destdir`) writes `target/dist/passkey-tpm-<version>.tar.gz`.
`cargo xtask vendor` writes `target/dist/passkey-tpm-<version>-vendor.tar.xz`: `vendor/`
(`cargo vendor --locked` of the workspace) and a `.cargo/config.toml` that builds from it,
for offline builds (`tar -xf` it in the source root, then `cargo build --offline --locked`).
Every release carries it; the Fedora spec's Source1 points at it.

### Spec notes

- Fedora: `%cargo_prep -v vendor` uses the vendored crates; rpm creates the `passkey-tpm`
  user from `%{_sysusersdir}/passkey-tpm.conf` itself (Fedora 42+), so the spec has no
  `%pre`.
- openSUSE: OBS writes Source0/Source1 (`packaging/obs/_service`); the user comes from
  `%sysusers_generate_pre` + `%pre -f passkey-tpm.pre`, and the systemd scriptlets are the
  SUSE ones (`%service_add_pre`/`%service_add_post`/`%service_del_preun`/
  `%service_del_postun_with_restart`): `%service_add_post` only applies presets that
  `%service_add_pre` marked, so the upstream `%systemd_post` alone would not enable anything.
- Package builds run unit tests only (`--lib --bins`): the integration tests need swtpm and
  a D-Bus daemon, which build roots don't have.

## Upstream binary packages

[`.goreleaser.yaml`](../.goreleaser.yaml) packages the same `cargo xtask dist` tree as `.deb`,
`.rpm` and Arch packages with nfpm (install scripts in [`nfpm/`](nfpm/)), plus checksums, the
dist tarball and the vendored crates. `cargo xtask release` builds a snapshot into
`target/goreleaser/`; a `v*` tag publishes a draft GitHub release with notes from
`cargo xtask changelog --latest` (git-cliff, [`cliff.toml`](../cliff.toml)). The `.deb`
depends on Ubuntu 24.04 / Debian 13 library names; the `.rpm` on Fedora's (`tpm2-tss`) and
glibc 2.39 or newer: openSUSE users install from the OBS repository instead.

### Verifying release packages

Release packages are signed keylessly with [Sigstore](https://www.sigstore.dev/): every
`.deb`, `.rpm`, `.pkg.tar.zst` and `checksums.txt` has a `.sigstore.json` bundle tying it to
the release workflow of a `v*` tag, and GitHub keeps SLSA build provenance for every file in
`checksums.txt`. Either check works:

```sh
cosign verify-blob --bundle passkey-tpm_<version>_amd64.deb.sigstore.json \
  --certificate-identity-regexp '^https://github.com/dangerousplay/passkey-tpm/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  passkey-tpm_<version>_amd64.deb

gh attestation verify passkey-tpm_<version>_amd64.deb --repo dangerousplay/passkey-tpm
```

Pre-release tags (`v0.1.0-beta.1`) produce versions that sort before the final release in
every package manager: `0.1.0~beta.1` (dpkg, rpm) and `0.1.0beta.1` (pacman).

## Repositories

Each release reaches four package repositories, so users get updates from their package
manager. None of them is live until the maintainer does the one-time setup below; until
then every publishing workflow logs a notice and skips its job, and CI stays green.

| Channel | Packages | Built and published by | Needs |
|---|---|---|---|
| AUR | `passkey-tpm` (source), `passkey-tpm-bin` (prebuilt) | [`aur.yml`](../.github/workflows/aur.yml): `cargo xtask aur` renders `arch*/` with the release's sha256sums and pushes both | secret `AUR_SSH_PRIVATE_KEY` |
| Fedora COPR `dangerousplay/passkey-tpm` | `passkey-tpm` | [Packit](https://packit.dev) ([`.packit.yaml`](../.packit.yaml)): SRPM from the tag + the vendor tarball, built in COPR for every supported Fedora | Packit GitHub App, COPR project |
| openSUSE OBS `home:dangerousplay` | `passkey-tpm` | OBS source services ([`obs/_service`](obs/_service)), rerun by [`obs.yml`](../.github/workflows/obs.yml) | OBS package, secret `OBS_TOKEN` |
| apt (Debian 13+, Ubuntu 24.04+) | `passkey-tpm` | [`apt-repo.yml`](../.github/workflows/apt-repo.yml): reprepro repository signed with the repository key, deployed by [`docs.yml`](../.github/workflows/docs.yml) under `https://dangerousplay.github.io/passkey-tpm/apt/` | secrets `APT_GPG_PRIVATE_KEY`, `APT_GPG_PASSPHRASE` |

### How a release flows

1. `git push` of a `v*` tag: [`release.yml`](../.github/workflows/release.yml) builds and signs
   the packages and the vendor tarball into a draft release.
2. The maintainer publishes the draft. The `release: published` event starts the rest. The
   AUR, OBS and apt workflows skip pre-releases; Packit builds them into COPR too, where the
   `~` version sorts before the final release.
3. In parallel:
   - **AUR**: verifies the `.pkg.tar.zst` Sigstore bundle, hashes it and the tag archive, and
     pushes `passkey-tpm` and `passkey-tpm-bin` (no `SKIP` checksums in the AUR copies).
   - **COPR**: Packit archives the tag, keeps the spec's own Version (`fix-spec-file` only
     swaps Source0) and builds; the vendor tarball comes from the release.
   - **OBS**: the runservice trigger checks out the newest `v*` tag, extracts the spec,
     vendors the crates (`cargo_vendor`, lockfile unchanged) and rebuilds for Tumbleweed.
   - **apt**: verifies the `.deb` Sigstore bundle, rebuilds the repository, force-pushes it
     to the `apt-repo` branch and runs `docs.yml`, which deploys the docs site with the
     repository under `/apt/`.

The release must be published by a person (or a token other than `GITHUB_TOKEN`): GitHub
doesn't start workflows for events created with `GITHUB_TOKEN`. A release published before
a channel was enabled can be sent by hand: `gh workflow run aur.yml -f tag=vX.Y.Z` and
`gh workflow run apt-repo.yml -f tag=vX.Y.Z` (from a branch still at that version),
`gh workflow run obs.yml`, and for COPR a rebuild from the Packit dashboard or
`copr-cli buildscm`.

### One-time setup

**AUR** (packages are created by the first push):

```sh
ssh-keygen -t ed25519 -N '' -C 'passkey-tpm AUR deploy' -f aur_deploy
# https://aur.archlinux.org/register, then My Account -> SSH Public Key: paste aur_deploy.pub
gh secret set AUR_SSH_PRIVATE_KEY < aur_deploy && shred -u aur_deploy
gh workflow run aur.yml -f tag=v0.1.0   # first publish, while main is at 0.1.0
```

**Fedora COPR + Packit**:

1. Create a Fedora account (<https://accounts.fedoraproject.org>) and set your GitHub
   username in it (Packit uses it to approve the repository).
2. Log in to <https://copr.fedorainfracloud.org> and create the project `passkey-tpm`
   (chroots: the current `fedora-*-x86_64`). If the COPR owner isn't `dangerousplay`,
   change `owner` in `.packit.yaml` and the README's `dnf copr enable` line.
3. Let Packit build there: `copr-cli edit-permissions --builder packit dangerousplay/passkey-tpm`
   (add `--admin packit` to let it add new Fedora chroots), and add
   `github.com/dangerousplay/passkey-tpm` to the project's *Packit allowed forge projects*
   (Settings -> Integrations).
4. Install the Packit GitHub App on the repository
   (<https://github.com/marketplace/packit-as-a-service>).

**openSUSE OBS** (`osc` from the `osc` package):

```sh
# Account: https://build.opensuse.org (home project home:dangerousplay)
osc meta prj -e home:dangerousplay      # add: <repository name="openSUSE_Tumbleweed">
                                        #   <path project="openSUSE:Factory" repository="snapshot"/>
                                        #   <arch>x86_64</arch></repository>
osc meta pkg -e home:dangerousplay passkey-tpm
osc checkout home:dangerousplay passkey-tpm && cd home:dangerousplay/passkey-tpm
cp <repo>/packaging/obs/_service . && osc service manualrun && osc build openSUSE_Tumbleweed x86_64
osc add _service && osc commit -m 'passkey-tpm source services'   # builds the newest tag
osc token --create --operation runservice home:dangerousplay passkey-tpm
gh secret set OBS_TOKEN                  # paste the token string
```

openSUSE's rpmlint reports the D-Bus policy and polkit rule as `dbus-file-unauthorized` and
`polkit-file-unauthorized` (badness 10 each). These can't be filtered, but stay far below the
build-failing threshold (999), so a home project builds; an `openSUSE:Factory` submission
needs openSUSE's security review of both files.

**apt repository key** (an offline primary key that only certifies, and a signing subkey
that CI holds; run on an offline machine or at least a throwaway `GNUPGHOME`):

```sh
export GNUPGHOME="$(mktemp -d)"
gpg --quick-gen-key 'passkey-tpm apt repository <dangerousplay715@gmail.com>' ed25519 cert 5y
FPR="$(gpg --with-colons --list-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
gpg --quick-add-key "$FPR" ed25519 sign 2y
gpg --armor --export-secret-keys "$FPR" > apt-primary-secret.asc   # offline backup only
gpg --armor --gen-revoke "$FPR" > apt-revocation.asc                # offline backup only
gpg --armor --export-secret-subkeys "$FPR" > apt-signing-subkey.asc # primary stays a stub
gh secret set APT_GPG_PRIVATE_KEY < apt-signing-subkey.asc
gh secret set APT_GPG_PASSPHRASE    # the passphrase gpg asked for
shred -u apt-signing-subkey.asc
gh workflow run apt-repo.yml -f tag=v0.1.0
```

The workflow publishes the public key (primary and subkey) as `/apt/passkey-tpm.gpg`
(binary, for `signed-by=`) and `/apt/passkey-tpm.asc`. Before the subkey expires, extend it
with the primary key (`gpg --quick-set-expire "$FPR" 2y '*'`), update the secret and rerun
the workflow so the published key carries the new date. GitHub Pages already deploys from
Actions (`docs.yml`); leave the `apt-repo` branch unprotected, since the workflow
force-pushes it.
