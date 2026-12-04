# Changelog

All notable changes to passkey-tpm are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0) - 2026-12-04

### Bug fixes

- **wire:** compare array and map keys by canonical encoding ([5421035](https://github.com/dangerousplay/passkey-tpm/commit/5421035f0031926fe29a75333d4fff9d3367425c))
- **core:** count PIN retries with the verified PinRetries type ([fcb517a](https://github.com/dangerousplay/passkey-tpm/commit/fcb517af4898c6d4a4760adf1ae8a290f53504d6))

### Documentation

- architecture diagram first, redrawn with spinagram 0.7 ([274c030](https://github.com/dangerousplay/passkey-tpm/commit/274c030e034915ed18f4758627b27636b6380f3c))
- **uhid:** document the shared test product ID instead of a TODO ([747862b](https://github.com/dangerousplay/passkey-tpm/commit/747862b9ff9d638c98d7d8e29389032ea9218efb))
- stable-release status, supported versions and release hygiene ([f7bd814](https://github.com/dangerousplay/passkey-tpm/commit/f7bd814f7405de4e06bbfbcbcce17dba015cc781))
- the USB ID 1209:F1D0 belongs to another project ([e73bc17](https://github.com/dangerousplay/passkey-tpm/commit/e73bc17a661fa81bdc3d162f6feb57ee782ee485))

### Build and CI

- **deps:** Bump toml ([ffd4353](https://github.com/dangerousplay/passkey-tpm/commit/ffd43539c106c0fb384dff0644fe1128246d83ae))
- **deps:** update compatible dependencies ([de36f9b](https://github.com/dangerousplay/passkey-tpm/commit/de36f9b4a2680772868cddaf6bec053a25cd98d3))
- **deps:** Bump sigstore/cosign-installer from 4.1.3 to 4.1.4 ([c48a220](https://github.com/dangerousplay/passkey-tpm/commit/c48a2201492c4ebd434a13535f79a52561ceb3ec))
- **deps:** Bump astral-sh/setup-uv from 10.3.3 to 10.4.0 ([5d0906c](https://github.com/dangerousplay/passkey-tpm/commit/5d0906ce6d77b7020e5dc1e080322f367d3ba65f))
- allow unprivileged user namespaces for the vm-e2e job ([8897f24](https://github.com/dangerousplay/passkey-tpm/commit/8897f24ac7ee249c935a9e47b50ac622b719b9be))
- install the Debian archive keyring for the mkosi tools tree ([64260c3](https://github.com/dangerousplay/passkey-tpm/commit/64260c3024f7eed9eb298beb1719bf29e8bc711e))
- hash the vm-e2e cache key before the mkosi build ([8af118e](https://github.com/dangerousplay/passkey-tpm/commit/8af118e28717f36e49325469cfc465e5a95785b6))
- fit the nightly fuzz budget in the job timeout ([a5d89a1](https://github.com/dangerousplay/passkey-tpm/commit/a5d89a1421b3f1ac2d4dbe4ff1c40ed38ad71748))
- run the fuzz targets only on request; Kani every night ([b7bfccc](https://github.com/dangerousplay/passkey-tpm/commit/b7bfcccb128689684fa4bbbc72c353ae3fbf9d29))
## [0.1.0-beta.6](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0-beta.6) - 2026-12-04

### Features

- **core:** verify handle-ID selection and lookup with Verus ([7ac216e](https://github.com/dangerousplay/passkey-tpm/commit/7ac216e97633796205d4e5f625fc695272dbd8d8))

### Bug fixes

- **core:** short handle IDs for discoverable credentials ([cb1c67b](https://github.com/dangerousplay/passkey-tpm/commit/cb1c67bccfa931ed46e90b1f6cf5093d85d6a552))
## [0.1.0-beta.5](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0-beta.5) - 2026-12-03

### Features

- **log:** add passkey-tpm-log for tracing and color-eyre setup ([e3581b9](https://github.com/dangerousplay/passkey-tpm/commit/e3581b968715501b8c9a0ba99b0697c1e0e86cfe))

### Bug fixes

- **tpm:** recover state from a cleared or replaced TPM ([9a555d5](https://github.com/dangerousplay/passkey-tpm/commit/9a555d516e8ddf26f608959014a7d3a8125294df))

### Refactoring

- **tpm:** snafu errors with path context, log causes at the CTAP boundary ([873072c](https://github.com/dangerousplay/passkey-tpm/commit/873072cb372fd07442d80438d3946cab54b7da27))
- **uv:** typed FprintdError, logind failures through tracing ([774c836](https://github.com/dangerousplay/passkey-tpm/commit/774c83650ad4f053c011d673bd79c5061210337b))
- **uvd:** log through tracing, report startup failures with color-eyre ([408b1a2](https://github.com/dangerousplay/passkey-tpm/commit/408b1a2dbf3326cc11e9a20d1ab024419c219bd1))
- **agent:** log through tracing, report fatal errors with color-eyre ([8000876](https://github.com/dangerousplay/passkey-tpm/commit/800087634de7918a037aecc9974f684340e9fc13))
- **cli:** CliError with snafu, color-eyre reports ([d145f09](https://github.com/dangerousplay/passkey-tpm/commit/d145f09ec32dcbb97344a7dd813607d7154eacec))
- **tray:** snafu errors, tracing and color-eyre ([5cb5f9d](https://github.com/dangerousplay/passkey-tpm/commit/5cb5f9dee90f31a5f5862ea649cf3e2a04665135))
- **transport-uhid:** typed UhidError instead of string io::Errors ([0411477](https://github.com/dangerousplay/passkey-tpm/commit/0411477bab147e0b57a591af021d480cdbebe0d2))

### Documentation

- **specs:** plan observability-errors (tracing, snafu, color-eyre) ([b160e2d](https://github.com/dangerousplay/passkey-tpm/commit/b160e2d9edc5ce7bfa44aedc49912d2749f20c1e))
- **specs:** observability-errors tasks in tlc format ([0e783b8](https://github.com/dangerousplay/passkey-tpm/commit/0e783b8a18970e087863c9f0806aa9b392a7de9d))
- logging and error conventions; deny print_stderr workspace-wide ([f887b5b](https://github.com/dangerousplay/passkey-tpm/commit/f887b5bc359c061d30728d6293b8e218e6f61dcd))

### Build and CI

- **deps:** move off the yanked pin-project-lite 0.2.18 ([b05e5bd](https://github.com/dangerousplay/passkey-tpm/commit/b05e5bd93b763563b3f6c49e351f0c7bce1c6826))
## [0.1.0-beta.4](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0-beta.4) - 2026-11-21

### Bug fixes

- **agent:** make presence prompts clickable and close them when stale ([312cdca](https://github.com/dangerousplay/passkey-tpm/commit/312cdcaccb0249c0f097dd4837d2f497bfb33859))
- **tray:** run a single instance per session ([d1e766e](https://github.com/dangerousplay/passkey-tpm/commit/d1e766e440269bdd7bfe12be0a3a4f4140997e31))

### Build and CI

- **deps:** Bump sigstore/cosign-installer from 4.1.2 to 4.1.3 ([e93a217](https://github.com/dangerousplay/passkey-tpm/commit/e93a217016f8ac26d1656b2a3111ced4b1b5a813))
- **deps:** Bump the cargo group with 2 updates ([ea4c59d](https://github.com/dangerousplay/passkey-tpm/commit/ea4c59d951a242ce1b48315c7b42a0a596c6c917))
- **deps:** update the lockfile and move to nix 0.32 ([3d2e762](https://github.com/dangerousplay/passkey-tpm/commit/3d2e7629e56c3a376944fe867a0a77dc46590c1d))
## [0.1.0-beta.3](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0-beta.3) - 2026-11-04

### Bug fixes

- Firefox sign-in with allowList and stale prompts without a fingerprint ([d748694](https://github.com/dangerousplay/passkey-tpm/commit/d748694498d8e2ee6ac547635b682da80f354e31))

### Documentation

- architecture, flow and TPM policy diagrams ([03d90f2](https://github.com/dangerousplay/passkey-tpm/commit/03d90f22e00cd8303d069da285c9dd2bcfb38418))
- publish the documentation to GitHub Pages ([2ba3465](https://github.com/dangerousplay/passkey-tpm/commit/2ba346549af3447c967b5b65ebcb3ceb5c057d55))
- record AD-023 (zbus 6, in-house desktop UI code) ([7b4b4ff](https://github.com/dangerousplay/passkey-tpm/commit/7b4b4ffbd7f25e45075f0f2c40b2be5c07a5727f))
- **release:** note the zbus 6 and tray changes in the 0.1.0-beta.3 notes ([83e689c](https://github.com/dangerousplay/passkey-tpm/commit/83e689cedf8847b7e39b48c84075edb1d0a5d23f))

### Testing

- **vm:** build the tray and probe silently like Firefox ([f5c4dd1](https://github.com/dangerousplay/passkey-tpm/commit/f5c4dd15c390f756b2454f8f3fdeee873f4021c3))
- **vm:** tolerate a hidraw node removed while listing ([34a5c86](https://github.com/dangerousplay/passkey-tpm/commit/34a5c8661f1ec9190d1d347980ed650e23a70fd9))

### Build and CI

- **deps:** update dependencies and GitHub Actions ([d81db81](https://github.com/dangerousplay/passkey-tpm/commit/d81db813818f5585f7925835278f1a3f2e986b67))
- **xtask:** one-command version bump from packaging templates ([879257a](https://github.com/dangerousplay/passkey-tpm/commit/879257ad35c0c8596a4b730777fc75574a5f3c36))
- declare every dependency once in [workspace.dependencies] ([40fbc0b](https://github.com/dangerousplay/passkey-tpm/commit/40fbc0b49b9863d889ba102628a3930039adfecf))
- **deps:** move to zbus 6 and drop ksni and notify-rust ([2a30c5b](https://github.com/dangerousplay/passkey-tpm/commit/2a30c5b85c605e738c93c23999c0d55126ed1f5b))
## [0.1.0-beta.2](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0-beta.2) - 2026-10-14

### Features

- **uv:** enroll fingerprints through fprintd ([1eec08b](https://github.com/dangerousplay/passkey-tpm/commit/1eec08bac8917e9b2af68c8a1d50c570eb87cec5))
- **tray:** add passkey-tpm-tray status icon with fingerprint enrollment ([aa677f5](https://github.com/dangerousplay/passkey-tpm/commit/aa677f57b2d187e7bec56bc8d706d39219a7db2b))
- **core:** let users without a fingerprint confirm presence ([059e951](https://github.com/dangerousplay/passkey-tpm/commit/059e95156794a297fdb41fd4807a9fb44f203032))
- **uvd:** ask the Ctap caller to confirm presence over D-Bus ([c5e793e](https://github.com/dangerousplay/passkey-tpm/commit/c5e793e4325354e1214a98464615dd83158857ae))
- **agent:** Allow/Deny notification for presence requests ([59a321e](https://github.com/dangerousplay/passkey-tpm/commit/59a321e7917fb8a0326ce38a027dc78997021f52))
- **tray:** set or change the security-key PIN ([3654882](https://github.com/dangerousplay/passkey-tpm/commit/365488225f86e35cd67ece8dd5af5d12e97daa51))

### Bug fixes

- **uv:** don't activate a running fprintd when describing the device ([66195b4](https://github.com/dangerousplay/passkey-tpm/commit/66195b416049adb56c48afcc4b0f49e5c4fd1765))

### Documentation

- **specs:** record the signed v0.1.0-beta.1 build and its verification ([5193f90](https://github.com/dangerousplay/passkey-tpm/commit/5193f905ea70d939ed61f5d52443467f2ace3440))
- **specs:** record the published v0.1.0-beta.1 pre-release ([632adc3](https://github.com/dangerousplay/passkey-tpm/commit/632adc38a1fce8720af1ae720e03d01db7a4bdde))
- document the tray icon and record its spec and decision ([5caac4e](https://github.com/dangerousplay/passkey-tpm/commit/5caac4e14137965e24627fc93b06961fec766fff))
- record PIN + presence for users without a fingerprint ([2120cd7](https://github.com/dangerousplay/passkey-tpm/commit/2120cd7ccde2c25a247cf6fa847b63aca91b9830))

### Build and CI

- **release:** publish git-cliff release notes after GoReleaser ([5fbc108](https://github.com/dangerousplay/passkey-tpm/commit/5fbc108f2d5c03dd587f958e92cfe7014f3861f6))
- **packaging:** install passkey-tpm-tray with XDG autostart ([e61fb6a](https://github.com/dangerousplay/passkey-tpm/commit/e61fb6aee1a04503ab3ba80a49ede89ec3439072))
## [0.1.0-beta.1](https://github.com/dangerousplay/passkey-tpm/releases/tag/v0.1.0-beta.1) - 2026-10-04

### Features

- **wire:** panic-free wire formats for untrusted input ([9931967](https://github.com/dangerousplay/passkey-tpm/commit/99319675e74c9aba719ca3595f854987a7a15019))
- **core:** verified CTAP 2.1 authenticator core ([14e9b58](https://github.com/dangerousplay/passkey-tpm/commit/14e9b58963617c967fd9dc1e25bee58cedb20145))
- **tpm:** policy-bound credentials behind per-user TPM gates ([7185664](https://github.com/dangerousplay/passkey-tpm/commit/71856640bad77fd3eeb97d2f545b5483770fd3ff))
- **uv:** fprintd verification client and mock ([953b3d3](https://github.com/dangerousplay/passkey-tpm/commit/953b3d3a2d085c7d521ac2874f6c5df590e42a1c))
- **uhid:** virtual FIDO HID device without unsafe code ([dc824d8](https://github.com/dangerousplay/passkey-tpm/commit/dc824d8e09ea56a61c85d8c42b80bba290009c6d))
- broker, session agent and admin CLI ([beccadd](https://github.com/dangerousplay/passkey-tpm/commit/beccaddbd411d62cc1750a3515853a0d1741c269))
- **uvd:** log the calling uid and CTAP command of each request ([7cbdb4f](https://github.com/dangerousplay/passkey-tpm/commit/7cbdb4feac0aa09995fe7405b249b7de73eea3c8))
- **cli:** add `version` and `info` diagnostics commands ([ccc0972](https://github.com/dangerousplay/passkey-tpm/commit/ccc0972aff8baa298544b1bf707fc0db0926cb57))
- **cli:** [**breaking**] install the command line tool as `passkey-tpm` ([6e8c077](https://github.com/dangerousplay/passkey-tpm/commit/6e8c077f2c3f5fc936e8b2df521d69a57ea6ec74))

### Bug fixes

- **packaging:** load uhid at boot and install the binaries cargo built ([951cfd3](https://github.com/dangerousplay/passkey-tpm/commit/951cfd314b039543ae9d1b6aaf959ce2ffb73191))
- **uvd:** serve only users with an active seat session ([1821259](https://github.com/dangerousplay/passkey-tpm/commit/18212594626344ec3d781937c0c427f5c19ca968))
- **agent:** remove the virtual key while the session is in the background ([8f47348](https://github.com/dangerousplay/passkey-tpm/commit/8f473485c853ba570e9e6d31dca9eeacd4c025a0))
- **core:** restore PIN retries when the TPM never checked the PIN ([8ad6255](https://github.com/dangerousplay/passkey-tpm/commit/8ad625568d227fcb8bb06733a4e8dcd920ba523a))
- **core:** enforce UV and PIN blocks in the fingerprint gesture path ([fa0495d](https://github.com/dangerousplay/passkey-tpm/commit/fa0495d177cd9fee86b892d86e963feef5d99ebb))
- **uv:** activate fprintd before resolving its owner ([ecc2496](https://github.com/dangerousplay/passkey-tpm/commit/ecc24962c2b6e04969840ad96bad3ed150aa0766))
- **uvd:** keep advertising no built-in UV when fprintd is unreachable ([61dcb13](https://github.com/dangerousplay/passkey-tpm/commit/61dcb138de29621c5760a149435e8c8a1c6ed90e))
- **core:** authenticate credMgmt delete/update before the lookup ([315bccc](https://github.com/dangerousplay/passkey-tpm/commit/315bccc4247130f9c7e79d22b0a4501048150d20))
- **core:** zeroize hmac-secret outputs and PIN hashes ([cb1e553](https://github.com/dangerousplay/passkey-tpm/commit/cb1e55347c7d80d37cb84a626b18df52b9bf6b3d))
- **core:** MAC credMgmt subCommandParams over the received bytes ([4f7fcf6](https://github.com/dangerousplay/passkey-tpm/commit/4f7fcf6e7a639aecf10d6037f8f862f22fce6512))
- **agent:** CTAPHID INIT aborts the channel's request, rejects unknown CIDs ([a0c3576](https://github.com/dangerousplay/passkey-tpm/commit/a0c357665eed2fb4ff55a499b1ce286a6831b938))
- **uvd:** register the cancel token before the request's first await ([883df37](https://github.com/dangerousplay/passkey-tpm/commit/883df37c2f15740f213028205f99b2a2a7baa50f))
- **uvd:** exit non-zero when the TPM worker thread dies ([16318cf](https://github.com/dangerousplay/passkey-tpm/commit/16318cf7e9890daceed1a7804e03c4461a17b9d8))
- **cli:** refuse `user remove` while passkey-tpm-uvd is running ([9728472](https://github.com/dangerousplay/passkey-tpm/commit/9728472c732a8842992dac5c3843c4444c270ded))
- **core:** omit hmac-secret output for credentials created without it ([3412e96](https://github.com/dangerousplay/passkey-tpm/commit/3412e96f3bcd9bfd94d2f2f80bdf232637278f9b))
- **tpm:** provision gates only on makeCredential and setPIN ([afa2a49](https://github.com/dangerousplay/passkey-tpm/commit/afa2a493a7531817d09b858cddce82a3ac805d43))
- **tpm:** make PIN rotation crash-safe with a pending-change marker ([d7c68b1](https://github.com/dangerousplay/passkey-tpm/commit/d7c68b1e1b4210fda3c940616d3d75f6414673a9))
- **tpm:** cap each uid's wrong PINs on the shared DA counter ([8899b1f](https://github.com/dangerousplay/passkey-tpm/commit/8899b1fd6d01ca933efd87f2af1b97bcc63d422c))
- **tpm:** don't delete a temp file write_atomic didn't create ([f151e62](https://github.com/dangerousplay/passkey-tpm/commit/f151e625b0c91311969b1b2a6bc809481ff00bc5))

### Refactoring

- drop the passkey-tpm- prefix from crate directories ([a81da2f](https://github.com/dangerousplay/passkey-tpm/commit/a81da2faa93abce82cb3b6faf1cedae4bd7a28e7))

### Documentation

- specs, threat model and ADRs 0001-0003 ([ac2508d](https://github.com/dangerousplay/passkey-tpm/commit/ac2508dd02de12875ad59848025ba7ff948416db))
- record the VM test bed, BSD portability policy and lessons ([818526a](https://github.com/dangerousplay/passkey-tpm/commit/818526a76a0703b65d4d92050ff10f20743cd23c))
- write an end-user README and move developer docs to CONTRIBUTING ([895794d](https://github.com/dangerousplay/passkey-tpm/commit/895794d6768ba3341ea4dc398d3ceec602ab4d07))
- add issue forms for problem reports and missing support ([6a9ce6a](https://github.com/dangerousplay/passkey-tpm/commit/6a9ce6aee22b5a529429b340edab9edb612dbdff))
- **specs:** drop a local path from the legacy codebase map ([8932cc0](https://github.com/dangerousplay/passkey-tpm/commit/8932cc08453c29c4e54f6ee2f0f31d43a40e538e))
- **specs:** plan the beta release, review hardening and CTAP crates ([ff0d6ca](https://github.com/dangerousplay/passkey-tpm/commit/ff0d6cabeffd70bd8cecad5cefef2200354470d7))
- **specs:** record hardening P1 results and the seat-binding decision ([992c015](https://github.com/dangerousplay/passkey-tpm/commit/992c015a4d48f4e7f307af6eb25c568ebd958987))
- **specs:** record hardening phase 3 results ([a1c489b](https://github.com/dangerousplay/passkey-tpm/commit/a1c489bfe121545ffd880c730315bc4a0f4f4062))
- **specs:** record hardening TPM batch results and the H8 budget design ([b7086da](https://github.com/dangerousplay/passkey-tpm/commit/b7086da0b0bdf08a0bbe5ce5a944dcd0841f15b5))

### Testing

- **e2e:** make the libfido2 checks portable across versions ([f02f3bd](https://github.com/dangerousplay/passkey-tpm/commit/f02f3bd5c45cf9ecd3c21e00bf36f9532e276553))
- **vm:** mkosi VM test bed with swtpm and a virtual fingerprint sensor ([3e17d63](https://github.com/dangerousplay/passkey-tpm/commit/3e17d6378e7c2cdf0e3e3ad4a04be3019bb989f7))
- **vm:** log users in on seat0 and switch between them ([63a2cf8](https://github.com/dangerousplay/passkey-tpm/commit/63a2cf879265c755c586dbd5689a6c9592393112))
- **vm:** expect gates only after a user's first credential ([1b5b4bf](https://github.com/dangerousplay/passkey-tpm/commit/1b5b4bf3b7cefa7d5168b6321e3968d9108311f0))

### Build and CI

- distro packaging and end-to-end scripts ([152f6f0](https://github.com/dangerousplay/passkey-tpm/commit/152f6f00384467d1890831c633c7a0e591ec460c))
- **release:** package with GoReleaser and generate notes with git-cliff ([d293c57](https://github.com/dangerousplay/passkey-tpm/commit/d293c5732b12aff7ffcf0c8e18c232f3b1fc17e5))
- **deps:** move to the RustCrypto 0.11/0.13 stack and getrandom 0.4 ([6f255a4](https://github.com/dangerousplay/passkey-tpm/commit/6f255a469e57cbb3a302492903d2ba57851dfdb4))
- **release:** sign packages with Sigstore and attest provenance ([803f7a8](https://github.com/dangerousplay/passkey-tpm/commit/803f7a820d230c31cdc39ac68886ff9936a284f8))

### Miscellaneous

- bootstrap passkey-tpm workspace, xtask and CI ([abe8f21](https://github.com/dangerousplay/passkey-tpm/commit/abe8f21f03efd8a55355f075f5b6b8c83932d108))
- stop tracking Python bytecode ([1192a89](https://github.com/dangerousplay/passkey-tpm/commit/1192a89a7cb0e4774f5e1d5d507f988bb75947c0))

