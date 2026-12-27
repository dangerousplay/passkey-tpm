# ADR 0003: Privileged broker and per-user PolicyOR of PolicySecret gates

- Status: Accepted
- Date: 2026-10-03
- Details: `.specs/features/tpm-policy-model/design.md`

## Context

TPM policies can require that a secret was presented, but they cannot attest that a fingerprint
matched. The process holding gate secrets is therefore the UV enforcement point and must run
under a different uid from the user.

## Decision

- A privileged broker (`passkey-tpm-uvd`) is the only holder of gate secrets. An unprivileged
  per-user agent handles transport and UI.
- Each credential key has `userWithAuth` clear and the authPolicy
  `PolicyOR(P_pin, P_uv, P_up)`, where
  `P_x = PolicyCommandCode(cc) ; PolicySecret(gate_x[uid], policyRef = SHA-256(tag_x ‖ rpIdHash))`.
  credProtect level 3 omits `P_up`.
- Gates are per user and resolved from the D-Bus caller uid. The PIN gate is an NV index
  (DA-protected, authValue = Argon2id(pinHash16, salt), changed with `NV_ChangeAuth`). The UV
  and UP gates are keyedHash objects with `noDA` and 32-byte random authValues.
- hmac-secret uses two TPM keyedHash HMAC keys per credential (WithUV, WithoutUV).
- Persistent TCG SRK at 0x81000001 with its Name pinned; salted, parameter-encrypted sessions.
- The signature counter is always 0.

## Alternatives rejected

- authValue = KDF(PIN) per key: credentials already held by RPs keep the old PIN after a change,
  and there is no fingerprint path.
- Gate held by the user's own daemon: same uid as same-user malware.
- PolicySigned: no extra security once the broker is the sole gate holder, and costs an
  in-TPM signature verification per assertion.
- File permissions only: breaks as soon as any other process has TPM access.

## Consequences

- A system service, a dedicated system user and a polkit rule for fprintd are required. Users
  no longer need the `tss` or `plugdev` groups.
- tss-esapi 7.7 lacks `NV_ChangeAuth` and the DA commands, so a small audited FFI module is needed.
- DA lockout is machine-wide and shared with other TPM users (LUKS, Windows on dual-boot).

## Amendment 1 (2026-10-03): measured on an AMD fTPM

The model above took 2.5 s per assertion on real hardware, so it was revised (STATE AD-013):

- **Gates:** all gates are NV indexes. UV/UP are `noDA` with random 32-byte secrets; the PIN gate is DA-protected. Using a gate needs no `TPM2_Load`.
- **Key policy:** each branch is `PolicySecret(gate, SHA-256(tag ‖ rpIdHash))`, with no `PolicyCommandCode`. credProtect=3 keys have the single UV branch; level 1 keys have `PolicyOR(UV, UP)`.
- **PIN:** the broker verifies it against the PIN gate, where the TPM does the comparison and counts DA failures, then uses the UV gate. Compared with a PIN branch this loses nothing: whoever holds the UV gate secret (only the broker) can already sign.
- **Sessions:** salted, parameter-encrypted sessions are used only for discrete TPMs. Firmware TPMs have no external bus to protect.
- **SRK:** any TCG SRK template at 0x81000001 is reused (RSA-2048 is common).

Result: 577 ms p50 per assertion on the AMD fTPM (from 2521 ms), 221 ms per registration.

## Amendment 2 (2026-12-27): write-once UV and UP gates

Amendment 1 opened a hole ([#39](https://github.com/dangerousplay/passkey-tpm/issues/39), reported by @dzmitry-lahoda in [#36](https://github.com/dangerousplay/passkey-tpm/pull/36)). An NV index's Name doesn't cover its authValue, and the Owner hierarchy usually has an empty password. Anyone with TPM access (T1) could delete a gate and define it again with their own secret; the Name stayed the same, so existing credentials accepted it.

- **Gates:** UV and UP gates can be written only through their authPolicy, `PolicySecret(write key)`. The write key is a TPM key created for one provisioning and never stored. The broker writes each gate once, which sets `TPMA_NV_WRITTEN`, and drops the key. Credential policies name the gate in its written state. The TPM only defines indexes with `WRITTEN` clear, so a redefined gate has another Name, and nobody can write it to get the old one back.
- **Provisioning race:** the index could be swapped before the write. The broker reads the public area after the write and then checks its own secret; only then is the gate used.
- **PIN gate:** unchanged. No key policy names it, so replacing it blocks the PIN but unlocks nothing.
- **Upgrade:** credentials are bound to their gates for life. Users from 0.1.0 and earlier get write-once gates with their next registration (`gates.v1` version 3) and keep the old gates for old passkeys. **Old passkeys stay exposed until they are registered again**; `passkey-tpm tpm status` lists the users concerned.
- **Bus protection:** the TPM type is remembered in `bus.v1` when first seen, and encryption is never dropped later on the TPM's word alone.

The gate argument and the bus rule are proven with Verus on a model of the TPM (`passkey_tpm_core::gate_index`, `passkey_tpm_core::bus`), and the same attacks run against swtpm (`crates/tpm/tests/gate_hijack.rs`, `bus_downgrade.rs`).

Alternatives rejected:

- `TPMA_NV_POLICY_DELETE`: the TPM only accepts it for indexes defined with platform authorisation, which the OS doesn't have.
- UV/UP gates as keyedHash objects (the original decision): also safe, but adds a `TPM2_Load` to every use. Write-once gates add commands only to provisioning.
- Setting an Owner password: affects every other TPM user on the machine.

Consequence: a T1 attacker can still *delete* a gate, and since the write key is gone it can't be recreated. The user then has to reset and register again. T1 could already destroy all credentials with `TPM2_Clear` unless a lockout password is set.
