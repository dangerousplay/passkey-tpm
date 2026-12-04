# FAQ

## Basics

### What is passkey-tpm?

A FIDO2/WebAuthn security key built into your Linux computer. Passkeys are created inside the
TPM 2.0 chip and unlocked with your fingerprint (through `fprintd`) or a PIN. To browsers and
other apps it looks like a USB security key that is always plugged in.

### Which apps work with it?

Anything that talks to USB security keys: Firefox, Chrome/Chromium and other browsers, and
everything built on libfido2, such as `pam_u2f` (log in and `sudo`), `systemd-cryptenroll`
(disk unlocking), SSH `sk-` keys and `fido2-token`. Sites that use the PRF extension, such as
Bitwarden's "Log in with passkey" with vault encryption, are served through `hmac-secret`.

### Does it work without a fingerprint reader?

Yes. Set a security-key PIN; each request then asks for the PIN in the browser and an
*Allow* confirmation on the desktop. See the [threat model](threat-model.md#known-limitations)
for what that confirmation can and can't protect against.

### Which distributions are supported?

Linux with a TPM 2.0 (`/dev/tpmrm0`) and systemd. Packages are published for Debian 13+ /
Ubuntu 24.04+, Fedora and Arch Linux on every [release](https://github.com/dangerousplay/passkey-tpm/releases).
macOS, Windows and the BSDs are not supported.

### Does it talk to the network?

No. passkey-tpm has no network code: requests come from apps on your machine, and keys and
state stay in the TPM and in `/var/lib/passkey-tpm/`.

## Security

### Is it as secure as a hardware security key like a YubiKey?

No, and it doesn't try to be. A hardware key is a separate secure element you carry. It
resists root or kernel compromise on the computer and physical attacks on the chip. passkey-tpm
is a platform authenticator: the keys can't leave this machine's TPM, and other users and
same-user malware can't use them without your fingerprint or PIN, but `root`, a compromised
kernel and physical attacks on the TPM are [out of scope](threat-model.md#out-of-scope). It
replaces passwords and phone codes with phishing-resistant passkeys on the computer you use
anyway. For your most important accounts, also register a hardware key.

### Can malware on my computer use my passkeys?

Not silently. Every signature needs a secret that only the system broker holds, and the broker
releases it only after a fresh fingerprint match, or the PIN plus a presence confirmation. The
TPM checks that secret itself. What malware running as you *can* do is show a fake prompt and
trick you into approving a request for a different site, the same as with a USB key. The
details are in the [threat model](threat-model.md).

### Has it had a security review?

Not an external one yet. It has had an internal review, and the code is checked by formal
proofs, fuzzing, TPM tests and end-to-end VM tests on every change. Please report problems
privately through [GitHub Security Advisories](https://github.com/dangerousplay/passkey-tpm/security/advisories/new).

### What exactly is formally verified?

- **Verus** proves the CTAP core: the CTAPHID packet state machine, PIN/UV auth tokens and
  their permissions, the PIN protocol checks, the PIN retry counter, the user-presence and
  user-verification flags in each signature, which gate a request may use, and how
  discoverable credentials find their stored keys.
- **Kani** proves that the parsers for untrusted input (CBOR, credential IDs, stored state)
  never panic; they are also fuzzed.
- **Not formally verified:** the TPM adapter, D-Bus, the uhid device, `fprintd`, the session
  agent and the tray. These are covered by unit, software-TPM and VM tests instead.

### Other users share my computer. Can they use my passkeys?

No. Each user's keys sit behind their own TPM policy secrets, which the TPM enforces, and the
broker only serves the user at the active seat. `/dev/uhid` access is limited to the user in
front of the screen.

## Keeping and moving passkeys

### Can I back up my passkeys or move them to a new computer?

No. The keys are bound to this computer's TPM and can't be exported. That is the point, but it
means every account needs a second way in: another security key, a passkey on your phone, or
recovery codes.

### What happens if the TPM is cleared or I replace the motherboard?

The passkeys are gone. On AMD machines the firmware TPM also changes with the CPU. After such a
change, `sudo passkey-tpm tpm status` names the users whose state belongs to the old TPM, and
`passkey-tpm user remove` (or resetting the security key from the browser) clears it so you
can set a new PIN and register again.

### Do upgrades keep my passkeys?

Yes. Upgrading the package keeps your passkeys, PIN and enrolled fingerprints. Uninstalling
also keeps them unless you remove them explicitly ([Uninstall](https://github.com/dangerousplay/passkey-tpm#uninstall)).

## Compared with other projects

### How is it related to tpm-fido?

passkey-tpm is the successor of [tpm-fido](https://github.com/psanford/tpm-fido), rewritten in
Rust (see [NOTICE](https://github.com/dangerousplay/passkey-tpm/blob/main/NOTICE)). It adds:

- user verification with your fingerprint or a PIN, enforced by TPM policies per user;
- discoverable passkeys, passkey management from the browser and `hmac-secret`;
- a formally verified CTAP 2.1 core;
- distribution packages.

### Why a virtual USB key instead of the desktop passkey portal?

Browsers and libfido2 support USB security keys today, so a virtual USB key works everywhere
now. The Linux credentials portal ([credentialsd](https://github.com/linux-credentials/credentialsd))
is the long-term path for sandboxed apps. passkey-tpm plans to become a provider for it once
its provider API exists ([ADR 0002](adr/0002-provider-and-uhid.md)).

### Why does `lsusb`-style tooling show the ID `1209:F1D0`?

That USB ID was inherited from tpm-fido and is registered on pid.codes to another project.
passkey-tpm has requested its own ID and will switch to it in a 0.1.x update. Browsers and
libfido2 find the key by its FIDO usage page, not by this ID, so nothing needs reconfiguring.

## Help

### Something doesn't work. What should I send?

Open a [bug report](https://github.com/dangerousplay/passkey-tpm/issues/new/choose) with the
output of `passkey-tpm info`. It lists the TPM, fingerprint reader, services and security keys
and includes no secrets or serial numbers. Logs are in `journalctl -u passkey-tpm-uvd` and
`journalctl --user -u passkey-tpm-agent`.
