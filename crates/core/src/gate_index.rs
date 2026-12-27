//! Why nobody but the broker can satisfy a UV or UP gate, not even someone who controls the
//! TPM's Owner hierarchy (threat model T1, ADR 0003 amendment 2, passkey-tpm#39).
//!
//! A gate is an NV index that credential keys reference by Name. The Name covers the index's
//! attributes and authPolicy but **not** its authValue, and the Owner hierarchy usually has an
//! empty password. So anyone with TPM access can delete a gate and define it again with a
//! secret they chose. With the attributes used before ([`LEGACY_GATE`]) the new index has the
//! same Name, and existing credentials accept it: [`legacy_gate_can_be_hijacked`].
//!
//! Gates are now write-once. They can only be written through their authPolicy, which names a
//! one-time write key. The broker writes the gate once, which sets `TPMA_NV_WRITTEN`, and
//! throws the write key away. The TPM only defines indexes with `WRITTEN` clear, so a
//! redefined gate has another Name, and nobody can write it to get the old one back:
//! [`hardened_gate_cannot_be_hijacked`].
//!
//! The attribute words below are the ones `passkey-tpm-tpm` passes to the TPM, so the proofs
//! are about the real gates. The rest is a model of the TPM and rests on these assumptions:
//!
//! - the TPM implements `NV_DefineSpace`, `NV_Write` and `NV_UndefineSpace` as specified
//!   (TPM 2.0 Part 3, §31), which `crates/tpm/tests/gate_hijack.rs` checks against swtpm;
//! - SHA-256 is collision resistant, so a Name stands for the public area it hashes;
//! - the adversary can't guess the 32 random bytes of the gate secret, and can't use the
//!   write key: its secret and private area exist only in the broker while provisioning.

use vstd::prelude::*;

use crate::token::eq32;

verus! {

/// TPMA_NV bits (TPM 2.0 Part 2, §13.4).
pub const NV_PPWRITE: u32 = 0x0000_0001;
pub const NV_OWNERWRITE: u32 = 0x0000_0002;
pub const NV_AUTHWRITE: u32 = 0x0000_0004;
pub const NV_POLICYWRITE: u32 = 0x0000_0008;
pub const NV_AUTHREAD: u32 = 0x0004_0000;
pub const NV_NO_DA: u32 = 0x0200_0000;
pub const NV_ORDERLY: u32 = 0x0400_0000;
pub const NV_CLEAR_STCLEAR: u32 = 0x0800_0000;
pub const NV_WRITTEN: u32 = 0x2000_0000;

/// A UV/UP gate as the broker defines it: `POLICYWRITE | AUTHREAD | NO_DA`.
pub const GATE_DEFINED: u32 = 0x0204_0008;
/// The same gate after its only write. Credential policies name the gate in this state.
pub const GATE_WRITTEN: u32 = 0x2204_0008;
/// UV/UP gates before passkey-tpm#39: `AUTHWRITE | AUTHREAD | NO_DA`, never written.
pub const LEGACY_GATE: u32 = 0x0204_0004;

/// The constants say what their comments claim. In particular no authorisation except the
/// policy can write a gate, and no restart clears `WRITTEN`.
pub proof fn gate_attributes()
    ensures
        GATE_DEFINED == NV_POLICYWRITE | NV_AUTHREAD | NV_NO_DA,
        GATE_WRITTEN == GATE_DEFINED | NV_WRITTEN,
        LEGACY_GATE == NV_AUTHWRITE | NV_AUTHREAD | NV_NO_DA,
        GATE_WRITTEN & (NV_PPWRITE | NV_OWNERWRITE | NV_AUTHWRITE) == 0,
        GATE_WRITTEN & (NV_ORDERLY | NV_CLEAR_STCLEAR) == 0,
{
    assert(0x0204_0008u32 == 0x8u32 | 0x0004_0000u32 | 0x0200_0000u32) by (bit_vector);
    assert(0x2204_0008u32 == 0x0204_0008u32 | 0x2000_0000u32) by (bit_vector);
    assert(0x0204_0004u32 == 0x4u32 | 0x0004_0000u32 | 0x0200_0000u32) by (bit_vector);
    assert(0x2204_0008u32 & (0x1u32 | 0x2u32 | 0x4u32) == 0) by (bit_vector);
    assert(0x2204_0008u32 & (0x0400_0000u32 | 0x0800_0000u32) == 0) by (bit_vector);
}

/// The public area of the index at the gate's handle: everything the Name covers.
#[allow(missing_debug_implementations)]
pub ghost struct NvPublicArea {
    pub attributes: u32,
    pub auth_policy: Seq<u8>,
}

/// An index: its public area, and the secret the Name doesn't cover.
#[allow(missing_debug_implementations)]
pub ghost struct NvIndex {
    pub public: NvPublicArea,
    pub auth: Seq<u8>,
}

/// What another TPM user can do to the index at a gate's handle, in any order.
#[allow(missing_debug_implementations)]
pub ghost enum Step {
    /// `TPM2_NV_UndefineSpace` with the empty Owner password.
    Undefine,
    /// `TPM2_NV_DefineSpace` with the empty Owner password.
    Define { public: NvPublicArea, auth: Seq<u8> },
    /// `TPM2_NV_Write` and the other commands that set `WRITTEN`.
    Write,
    /// TPM restart, orderly or not.
    Restart,
}

/// Whether someone who can't satisfy `write_policy` may write the index. Generous to the
/// adversary: every authorisation other than the policy counts as available to them, and so
/// does every policy other than `write_policy`.
pub open spec fn can_write(index: NvIndex, write_policy: Seq<u8>) -> bool {
    ||| index.public.attributes & NV_PPWRITE != 0
    ||| index.public.attributes & NV_OWNERWRITE != 0
    ||| index.public.attributes & NV_AUTHWRITE != 0
    ||| index.public.attributes & NV_POLICYWRITE != 0 && index.public.auth_policy != write_policy
}

pub open spec fn with_attributes(index: NvIndex, attributes: u32) -> NvIndex {
    NvIndex { public: NvPublicArea { attributes, ..index.public }, ..index }
}

/// The index after one step; a command the TPM refuses changes nothing.
pub open spec fn step(state: Option<NvIndex>, s: Step, write_policy: Seq<u8>) -> Option<NvIndex> {
    match (s, state) {
        (Step::Undefine, _) => None,
        // The handle must be free, and the TPM refuses to define an index already WRITTEN.
        (Step::Define { public, auth }, None) if public.attributes & NV_WRITTEN == 0 => Some(
            NvIndex { public, auth },
        ),
        (Step::Write, Some(i)) if can_write(i, write_policy) => Some(
            with_attributes(i, i.public.attributes | NV_WRITTEN),
        ),
        (Step::Restart, Some(i)) if i.public.attributes & (NV_ORDERLY | NV_CLEAR_STCLEAR) != 0 => Some(
            with_attributes(i, i.public.attributes & !NV_WRITTEN),
        ),
        _ => state,
    }
}

pub open spec fn run(state: Option<NvIndex>, steps: Seq<Step>, write_policy: Seq<u8>) -> Option<NvIndex>
    decreases steps.len(),
{
    if steps.len() == 0 {
        state
    } else {
        step(run(state, steps.drop_last(), write_policy), steps.last(), write_policy)
    }
}

/// The adversary never defines an index with the gate secret: they don't know it.
pub open spec fn without_secret(steps: Seq<Step>, secret: Seq<u8>) -> bool {
    forall|i: int|
        0 <= i < steps.len() ==> ((#[trigger] steps[i]) matches Step::Define { auth, .. } ==> auth
            != secret)
}

/// Whether `TPM2_PolicySecret` with `auth` on the index satisfies policies naming `gate`.
pub open spec fn satisfies(state: Option<NvIndex>, gate: NvPublicArea, auth: Seq<u8>) -> bool {
    state matches Some(i) && i.public == gate && i.auth == auth
}

/// A write-once gate as credential policies name it.
pub open spec fn hardened(write_policy: Seq<u8>) -> NvPublicArea {
    NvPublicArea { attributes: GATE_WRITTEN, auth_policy: write_policy }
}

/// If the handle carries the gate's Name, the index holds the broker's secret.
pub open spec fn intact(state: Option<NvIndex>, write_policy: Seq<u8>, secret: Seq<u8>) -> bool {
    state matches Some(i) ==> i.public == hardened(write_policy) ==> i.auth == secret
}

proof fn step_keeps_intact(state: Option<NvIndex>, s: Step, write_policy: Seq<u8>, secret: Seq<u8>)
    requires
        intact(state, write_policy, secret),
    ensures
        intact(step(state, s, write_policy), write_policy, secret),
{
    assert(0x2204_0008u32 & 0x2000_0000u32 != 0) by (bit_vector);
    if let Some(i) = state {
        let a = i.public.attributes;
        // An index that a write or a restart could turn into the gate is one they can't touch.
        assert(a | 0x2000_0000u32 == 0x2204_0008u32 ==> a & 0x1u32 == 0 && a & 0x2u32 == 0 && a
            & 0x4u32 == 0) by (bit_vector);
        assert(a & !0x2000_0000u32 != 0x2204_0008u32) by (bit_vector);
    }
}

/// **The fix.** Once a gate is intact, no sequence of TPM commands by someone without the gate
/// secret lets them satisfy it with any secret of their own.
pub proof fn hardened_gate_cannot_be_hijacked(
    state: Option<NvIndex>,
    steps: Seq<Step>,
    write_policy: Seq<u8>,
    secret: Seq<u8>,
)
    requires
        intact(state, write_policy, secret),
    ensures
        intact(run(state, steps, write_policy), write_policy, secret),
        forall|auth: Seq<u8>|
            auth != secret ==> !#[trigger] satisfies(
                run(state, steps, write_policy),
                hardened(write_policy),
                auth,
            ),
    decreases steps.len(),
{
    if steps.len() > 0 {
        hardened_gate_cannot_be_hijacked(state, steps.drop_last(), write_policy, secret);
        step_keeps_intact(
            run(state, steps.drop_last(), write_policy),
            steps.last(),
            write_policy,
            secret,
        );
    }
}

/// An index holding the secret was there all along: the adversary can't define one.
proof fn secret_was_there(
    state: Option<NvIndex>,
    steps: Seq<Step>,
    write_policy: Seq<u8>,
    secret: Seq<u8>,
)
    requires
        without_secret(steps, secret),
        run(state, steps, write_policy) matches Some(i) && i.auth == secret,
    ensures
        state matches Some(i) && i.auth == secret,
    decreases steps.len(),
{
    if steps.len() > 0 {
        let before = steps.drop_last();
        assert forall|i: int| 0 <= i < before.len() implies ((#[trigger] before[i]) matches Step::Define {
            auth,
            ..
        } ==> auth != secret) by {
            assert(before[i] == steps[i]);
        }
        assert(steps[steps.len() - 1] == steps.last());
        secret_was_there(state, before, write_policy, secret);
    }
}

/// **Provisioning can't be raced.** The adversary may swap the index before the broker's only
/// write, so the write may land on *their* index and give it the gate's Name. The broker
/// therefore reads the public area after the write and then checks its own secret. If both
/// succeed, the gate is intact from the first read on, whatever happened in between
/// (`steps`) and whatever comes later (`later`).
pub proof fn confirmed_gate_is_intact(
    at_read: Option<NvIndex>,
    steps: Seq<Step>,
    later: Seq<Step>,
    write_policy: Seq<u8>,
    secret: Seq<u8>,
)
    requires
        without_secret(steps, secret),
        at_read matches Some(i) && i.public == hardened(write_policy),
        run(at_read, steps, write_policy) matches Some(i) && i.auth == secret,
    ensures
        intact(at_read, write_policy, secret),
        intact(
            run(run(at_read, steps, write_policy), later, write_policy),
            write_policy,
            secret,
        ),
{
    secret_was_there(at_read, steps, write_policy, secret);
    hardened_gate_cannot_be_hijacked(at_read, steps, write_policy, secret);
    hardened_gate_cannot_be_hijacked(
        run(at_read, steps, write_policy),
        later,
        write_policy,
        secret,
    );
}

/// A gate the adversary leaves alone survives restarts: nothing but them clears `WRITTEN`.
pub proof fn hardened_gate_survives_restart(index: NvIndex, write_policy: Seq<u8>)
    requires
        index.public == hardened(write_policy),
    ensures
        step(Some(index), Step::Restart, write_policy) == Some(index),
{
    gate_attributes();
}

/// **The hole this closes.** With the old attributes, deleting the gate and defining it again
/// is enough to satisfy it with a secret of the adversary's choice. This also shows that the
/// model is strong enough to express the attack.
pub proof fn legacy_gate_can_be_hijacked(victim: NvIndex, chosen: Seq<u8>, write_policy: Seq<u8>)
    requires
        victim.public.attributes == LEGACY_GATE,
        victim.auth != chosen,
    ensures
        !satisfies(Some(victim), victim.public, chosen),
        satisfies(
            run(
                Some(victim),
                seq![Step::Undefine, Step::Define { public: victim.public, auth: chosen }],
                write_policy,
            ),
            victim.public,
            chosen,
        ),
{
    assert(0x0204_0004u32 & 0x2000_0000u32 == 0) by (bit_vector);
    let steps = seq![Step::Undefine, Step::Define { public: victim.public, auth: chosen }];
    assert(steps.drop_last() =~= seq![Step::Undefine]);
    assert(steps.drop_last().drop_last() =~= Seq::<Step>::empty());
    reveal_with_fuel(run, 3);
}

/// Which of a user's gates a credential was bound to when it was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateGeneration {
    /// Write-once gates.
    Hardened,
    /// Gates from before passkey-tpm#39, kept so that existing credentials still work.
    Legacy,
}

/// Finds the gates a credential is bound to by comparing its authPolicy with the policy each
/// generation gives. A credential bound to neither isn't this user's.
pub fn gate_generation(
    credential: &[u8; 32],
    hardened: Option<&[u8; 32]>,
    legacy: Option<&[u8; 32]>,
) -> (g: Option<GateGeneration>)
    ensures
        g == Some(GateGeneration::Hardened) <==> (hardened matches Some(h) && *h == *credential),
        g == Some(GateGeneration::Legacy) ==> (legacy matches Some(l) && *l == *credential),
        g is None ==> !(hardened matches Some(h) && *h == *credential) && !(legacy matches Some(l)
            && *l == *credential),
{
    if let Some(h) = hardened {
        if eq32(credential, h) {
            return Some(GateGeneration::Hardened);
        }
    }
    if let Some(l) = legacy {
        if eq32(credential, l) {
            return Some(GateGeneration::Legacy);
        }
    }
    None
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_follows_the_credential_policy() {
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        let pick = |cred| gate_generation(cred, Some(&a), Some(&b));
        assert_eq!(pick(&a), Some(GateGeneration::Hardened));
        assert_eq!(pick(&b), Some(GateGeneration::Legacy));
        assert_eq!(pick(&c), None);
        assert_eq!(gate_generation(&a, None, None), None);
        assert_eq!(
            gate_generation(&a, Some(&a), Some(&a)),
            Some(GateGeneration::Hardened),
            "never the weaker gate when both match"
        );
    }
}
