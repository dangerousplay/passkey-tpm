# Documentation site on Fumadocs — Tasks

Gate per task: `cd site && bun install --frozen-lockfile && bun run build && bun run types:check`, plus a link
check of `site/out/`. Final gate: the docs workflow is green on the PR, a preview build serves locally with
`bunx serve out`, and DOCS-14 is verified after the first deploy.

| ID | What | Where | Depends | Reqs | Done when | Status |
|---|---|---|---|---|---|---|
| S1 | Scaffold Fumadocs 16 + Next 16 static export (copy the spinagram `docs/` app shape: `source.config.ts`, `lib/source.ts`, `lib/layout.shared.tsx`, `app/(home)`, `app/docs`, search API, `llms*.txt` routes), `basePath=/passkey-tpm`, Bun pinned | `site/` | — | DOCS-01, DOCS-12 | builds with a placeholder page; search and dark mode work | Planned |
| S2 | Landing page: pitch, screenshot/GIF slot, feature cards (TPM, fingerprint/PIN, verified core), quick install, status callout | `site/app/(home)/page.tsx` | S1 | DOCS-01 | renders on mobile and desktop | Planned |
| S3 | Port existing pages to MDX: index, how it works, threat model, FAQ; ADRs generated from `docs/adr/*.md` at build time | `site/content/docs/`, `site/lib/` | S1 | DOCS-07, DOCS-08 | content identical to the MkDocs pages; ADRs not duplicated | Planned |
| S4 | Getting started: install tabs per distro (repository one-liners behind "once enabled" until the packaging repos are live), package verification, Steps-based first setup, first passkey | `site/content/docs/getting-started/` | S1, packaging PR | DOCS-03, DOCS-04 | commands checked on a VM per distro | Planned |
| S5 | Guides: browsers, pam_u2f, systemd-cryptenroll, SSH, Bitwarden/PRF, managing passkeys, PIN-only, multiple users, reset | `site/content/docs/guides/` | S4 | DOCS-05 | each guide run on the VM | Planned |
| S6 | Security: what is verified (link every Verus/Kani module), known issues (single source shared with the release-notes template), reporting | `site/content/docs/security/` | S3 | DOCS-06 | every claim links to code/test/ADR | Planned |
| S7 | Diagrams: D01–D04 SVGs with click-to-zoom; `docs/diagrams/render.sh` writes into the site's public dir | `site/public/diagrams/`, `docs/diagrams/render.sh` | S1 | DOCS-08 | figures crisp in light and dark mode | Planned |
| S8 | Release notes pages generated from `.github/release-notes/v*.md` + CHANGELOG sections | `site/lib/releases.ts`, `site/app/docs/releases/` | S1 | DOCS-09 | 0.1.0 and the betas appear without manual edits | Planned |
| S9 | Troubleshooting and contributing sections (from README + CONTRIBUTING + `.specs/codebase/TESTING.md`) | `site/content/docs/troubleshooting/`, `contributing/` | S3 | DOCS-10, DOCS-11 | no README troubleshooting row missing | Planned |
| S10 | Deploy workflow: build `site/`, fetch the apt tree (branch or artifact from the apt workflow), merge into `out/apt/`, upload one Pages artifact, deploy; PR builds without deploy; actions pinned by SHA; Dependabot for `site/` | `.github/workflows/docs.yml`, `.github/dependabot.yml` | S1, packaging PR | DOCS-13, DOCS-14 | green on a PR; `/apt/` still served after a deploy | Planned |
| S11 | Redirect pages for the old MkDocs URLs; remove `mkdocs.yml`, `docs/requirements.txt` and the MkDocs build | `site/app/`, repo root | S3, S10 | DOCS-15 | old URLs redirect | Planned |
| S12 | README slim-down; CONTRIBUTING and SECURITY link into the site; repository homepage URL set to the site | `README.md`, `CONTRIBUTING.md`, GitHub settings | S4–S9 | DOCS-16 | README under ~80 lines; nothing lost | Planned |
| S13 | Launch polish: Open Graph image, screenshot/GIF of tray and prompt, `llms.txt` check, Lighthouse pass | `site/` | S2–S12 | DOCS-12 | Lighthouse ≥ 90 on landing and a docs page | Planned |

Suggested PR split: (1) S1 + S3 + S7 + S10 + S11, which swap the engine with no content loss;
(2) S2, S4, S6 and S8; (3) S5 and S9; (4) S12 and S13.
