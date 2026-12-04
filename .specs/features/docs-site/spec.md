# Documentation site on Fumadocs — Specification

**Status:** Planned (2026-12-04)
**Replaces:** the MkDocs Material site at https://dangerousplay.github.io/passkey-tpm/ (`mkdocs.yml`, `docs/*.md`, `.github/workflows/docs.yml`).
**Reference implementation:** the spinagram site (`~/projetos/spinagram/docs`): Fumadocs 16 + Next.js 16 static export, Bun, GitHub Pages under a base path, `llms.txt`.

## Problem

The README carries most user documentation (install, setup, use, troubleshooting, uninstall).
The MkDocs site has five pages and sends readers back to the README. For the public launch
the project needs a documentation site that:

- gets a new user from "what is this?" to a working passkey;
- answers the sceptical questions (security model, verification, comparisons) with depth;
- is searchable and works on phones;
- shows the diagrams well;
- is easy to keep in sync with releases.

## Goals

1. One place for user, administrator and contributor documentation; the README shrinks to a
   pitch, a quick install and links.
2. Rich pages: tabs per distribution, copyable commands, callouts, diagrams with zoom, and
   steps components.
3. Built-in full-text search with no external service (static export, Orama index).
4. Versioned with the code: docs change in the same PR as behaviour, and CI fails on broken
   links or a failed build.
5. Keep serving the signed apt repository under `/passkey-tpm/apt/` from the same Pages site
   (see the packaging PR), and keep existing URLs working (redirects for the old MkDocs pages).
6. `llms.txt` / `llms-full.txt` for AI assistants, as on the spinagram site.

## Non-goals

- No server-side features; the site is a static export on GitHub Pages.
- No translations in the first version, though the layout should not block i18n later.
- No versioned docs per release yet: one site that tracks `main`, with per-release notes pages.

## Requirements

| ID | Requirement | Done when |
|---|---|---|
| DOCS-01 | Fumadocs app in `site/` (Next.js static export, `basePath=/passkey-tpm`, `trailingSlash`) | `bun run build` writes `site/out/` and every page renders locally with `serve` |
| DOCS-02 | Content in MDX under `site/content/docs/`, sidebar from `meta.json` | The sections in the information architecture exist and appear in the sidebar |
| DOCS-03 | Install page with tabs per distribution (Debian/Ubuntu, Fedora, openSUSE, Arch, manual download), repository one-liners once enabled, and package verification with cosign / `gh attestation` | A user on each distro can copy one block and end with a running broker and agent |
| DOCS-04 | Guided setup with the Steps component: enroll a fingerprint or set a PIN, enable the agent, register a first passkey on webauthn.io, check `passkey-tpm info` | The flow matches the VM e2e scenario `register_and_assert_with_uv` |
| DOCS-05 | Guides: browsers, `pam_u2f` (login/sudo), `systemd-cryptenroll`, SSH `sk-` keys, Bitwarden / PRF, managing passkeys, reset, multiple users | Each guide's commands were run on a test VM |
| DOCS-06 | Security section: threat model, what is verified (Verus and Kani, with links to the proofs), known issues, reporting | Every claim links to code, a test or an ADR |
| DOCS-07 | FAQ (migrated from `docs/faq.md`) and comparisons (hardware keys, tpm-fido, the credentials portal) | Matches the README FAQ link target |
| DOCS-08 | Architecture and design: D01–D04 diagrams (SVG, click to zoom), ADRs rendered from `docs/adr/` | ADR pages are generated from the existing markdown, not copied by hand |
| DOCS-09 | Release notes page per version, generated from `.github/release-notes/*.md` + CHANGELOG at build time | A new release needs no manual docs edit |
| DOCS-10 | Troubleshooting with the README table plus journal/`info` recipes | All README troubleshooting rows present |
| DOCS-11 | Contributor docs: `cargo xtask` tasks, testing tiers, proofs, fuzzing, packaging, the release process | CONTRIBUTING.md links here |
| DOCS-12 | Search (Fumadocs Orama static index), dark mode, `llms.txt` / `llms-full.txt`, Open Graph images | Search finds "PIN" on the setup and FAQ pages; `/llms.txt` lists every page |
| DOCS-13 | CI: build and link check on PRs that touch `site/`, `docs/` or `.github/release-notes/`; deploy on `main`; pinned actions by SHA; Bun version pinned | The workflow is green on a PR and deploys from `main` |
| DOCS-14 | Pages coexistence: the deploy merges `site/out/` with the apt repository tree (`/apt/`) | `https://dangerousplay.github.io/passkey-tpm/apt/dists/stable/InRelease` still resolves after a docs deploy |
| DOCS-15 | Redirects from the MkDocs URLs (`/architecture/`, `/threat-model/`, `/faq/`, `/adr/...`) | The old URLs return a page that redirects to the new location |
| DOCS-16 | The README shrinks to a pitch, screenshot, quick install, a links table and the status note; the rest moves to the site | README under ~80 lines; no content lost (checked against a section list) |

## Information architecture

```text
/                         landing: pitch, screenshot/GIF, 3 feature cards, quick install, status
/docs/                    Overview: what it is, how it works (D01), what you need
  getting-started/        install (tabs per distro) · first setup (Steps) · first passkey
  guides/                 browsers · pam_u2f · systemd-cryptenroll · SSH · Bitwarden/PRF ·
                          managing passkeys · PIN-only machines · multiple users · reset
  security/               threat model · what is verified · known issues · reporting
  architecture/           components (D01) · flows (D02/D03) · TPM policy (D04) · ADRs
  faq/                    FAQ · comparisons
  troubleshooting/        symptoms table · diagnostics · logs · reporting bugs
  contributing/           dev setup · xtask · tests and proofs · packaging · releasing
  releases/               one page per release (generated)
/apt/                     signed apt repository (not part of the app; merged at deploy)
```

## Risks

- **Pages coexistence:** two producers (the docs app and the apt repository) deploy to one
  Pages site. Mitigation: a single deploy workflow assembles both, so neither overwrites the
  other.
- **Toolchain drift:** Fumadocs and Next.js move fast. Mitigation: exact versions in
  `package.json` and `bun.lock`, Dependabot for `site/`, and the reference app as a known-good
  combination.
- **Content duplication with the README:** mitigated by DOCS-16 and one owner per topic.
