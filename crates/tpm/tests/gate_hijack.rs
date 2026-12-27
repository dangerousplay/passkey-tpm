//! passkey-tpm#39: another local user with TPM access (threat model T1) tries to take over a
//! user's gates. They have their own connection to the TPM, the empty Owner password and the
//! victim's credential, but not the broker's state. The model of the same attacks is proven
//! in `passkey_tpm_core::gate_index`.

mod support;

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use passkey_tpm_core::gate_index::{
    GATE_DEFINED, GATE_WRITTEN, NV_AUTHREAD, NV_AUTHWRITE, NV_NO_DA, NV_OWNERWRITE, NV_POLICYWRITE,
    NV_PPWRITE, NV_WRITTEN,
};
use passkey_tpm_core::tpm_iface::{CredBlobs, CredProtect, GateKind, RpIdHash, TpmOps, Uid};
use passkey_tpm_tpm::adapter::{TpmBackend, GATES_FILE};
use passkey_tpm_tpm::gates::{self, random32, GateIndexes};
use passkey_tpm_tpm::nvgate::{self, Lockout, WriteKey, NV_BASE};
use passkey_tpm_tpm::policy::GateNames;
use passkey_tpm_tpm::sign::{self, UserGates};
use passkey_tpm_tpm::srk::{self, Srk};
use passkey_tpm_tpm::{credential, health, session, Error};
use passkey_tpm_wire::gatestore::{AuthValue, Gate, GateStore, Hardened};
use support::swtpm::Swtpm;
use tss_esapi::attributes::NvIndexAttributes;
use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
use tss_esapi::handles::{AuthHandle, NvIndexHandle, NvIndexTpmHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::resource_handles::{NvAuth, Provision};
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{Auth, Digest, MaxNvBuffer, NvPublicBuilder};
use tss_esapi::Context;

const RP: RpIdHash = RpIdHash([0x11; 32]);
const DIGEST: [u8; 32] = [0x42; 32];
const ALICE: Uid = Uid(1000);
/// The secret the attacker defines gates with.
const CHOSEN: [u8; 32] = [0xEE; 32];

const INDEXES: GateIndexes = GateIndexes {
    pin: NV_BASE + 1,
    uv: NV_BASE + 2,
    up: NV_BASE + 3,
};

fn verify(blobs: &CredBlobs, der: &[u8]) {
    let (x, y) = credential::public_point(blobs).expect("point");
    let mut sec1 = vec![4u8];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    VerifyingKey::from_sec1_bytes(&sec1)
        .expect("public key")
        .verify_prehash(&DIGEST, &Signature::from_der(der).expect("DER"))
        .expect("the victim's key signed");
}

/// The TPM command that stops an attempt.
#[derive(Debug, Clone, Copy)]
enum RefusedBy {
    /// The key's policy check: the session satisfied another policy.
    Key,
    /// `TPM2_PolicyOR`: the session's digest is none of the key's branches.
    PolicyOr,
}

/// Refused by the TPM for the expected reason, not by some unrelated error.
fn assert_refused<T: std::fmt::Debug>(
    result: passkey_tpm_tpm::Result<T>,
    by: RefusedBy,
    what: &str,
) {
    let kind = match &result {
        Err(Error::Tss {
            source: tss_esapi::Error::Tss2Error(rc),
        }) => rc.kind(),
        _ => None,
    };
    let expected = match by {
        RefusedBy::Key => Tss2ResponseCodeKind::PolicyFail,
        RefusedBy::PolicyOr => Tss2ResponseCodeKind::Value,
    };
    assert_eq!(kind, Some(expected), "{what}: {by:?}: {result:?}");
}

fn nv(ctx: &mut Context, index: u32) -> NvIndexHandle {
    let handle = TpmHandle::NvIndex(NvIndexTpmHandle::new(index).expect("index"));
    ctx.tr_from_tpm_public(handle).expect("index exists").into()
}

/// `TPM2_NV_DefineSpace` with any public area, using the empty Owner password.
fn define(ctx: &mut Context, index: u32, attributes: u32, policy: &[u8; 32]) -> Result<(), String> {
    let public = NvPublicBuilder::new()
        .with_nv_index(NvIndexTpmHandle::new(index).expect("index"))
        .with_index_name_algorithm(HashingAlgorithm::Sha256)
        .with_index_attributes(NvIndexAttributes::try_from(attributes).expect("attributes"))
        .with_index_auth_policy(Digest::try_from(policy.to_vec()).expect("policy"))
        .with_data_area_size(1)
        .build()
        .expect("public area");
    let auth = Auth::try_from(CHOSEN.to_vec()).expect("auth");
    ctx.execute_with_session(Some(AuthSession::Password), |ctx| {
        ctx.nv_define_space(Provision::Owner, Some(auth), public)
    })
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// Tries to write the index with the Owner password, its own secret and an empty policy.
/// Returns whether any of them worked.
fn write_any_way(ctx: &mut Context, srk: &Srk, index: u32) -> bool {
    let data = || MaxNvBuffer::try_from(vec![0]).expect("data");
    let mut written = false;
    let handle = nv(ctx, index);
    ctx.tr_set_auth(
        handle.into(),
        Auth::try_from(CHOSEN.to_vec()).expect("auth"),
    )
    .expect("set auth");
    for by in [NvAuth::Owner, NvAuth::NvIndex(handle)] {
        written |= ctx
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.nv_write(by, handle, data(), 0)
            })
            .is_ok();
    }
    written |= session::with_policy(ctx, srk, false, |ctx, session, _| {
        let handle = nv(ctx, index);
        Ok(ctx.execute_with_session(Some(session), |ctx| {
            ctx.nv_write(NvAuth::NvIndex(handle), handle, data(), 0)
        })?)
    })
    .is_ok();
    written
}

/// What the TPM says the index's Name is.
fn name(ctx: &mut Context, index: u32) -> Vec<u8> {
    let handle = nv(ctx, index);
    let (_, name) = ctx.nv_read_public(handle).expect("read public");
    name.value().to_vec()
}

fn write_policy(store: &GateStore) -> [u8; 32] {
    store.hardened.as_ref().expect("write-once").write_policy
}

struct Victim {
    tpm: Swtpm,
    store: GateStore,
    names: GateNames,
    uv_only: CredBlobs,
    up_or_uv: CredBlobs,
}

fn victim() -> Victim {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let store = gates::provision(&mut ctx, &srk, INDEXES).expect("provision");
    victim_with(tpm, ctx, store)
}

/// A user as versions before passkey-tpm#39 provisioned them.
fn legacy_store(ctx: &mut Context, srk: &Srk) -> GateStore {
    let mut gate = |index, lockout| {
        let auth = random32().expect("random");
        nvgate::define(ctx, srk, index, lockout, &auth).expect("define");
        Gate {
            nv_index: index,
            auth: AuthValue(auth),
        }
    };
    let pin = gate(INDEXES.pin, Lockout::Protected);
    GateStore {
        pin_nv_index: pin.nv_index,
        pin_salt: [9; 32],
        pin_bootstrap: Some(pin.auth),
        uv: gate(INDEXES.uv, Lockout::Exempt),
        up: gate(INDEXES.up, Lockout::Exempt),
        hardened: None,
        cred_mac_key: AuthValue(random32().expect("random")),
        srk_name: srk.name.clone(),
        pending_pin: None,
    }
}

fn victim_with(tpm: Swtpm, mut ctx: Context, store: GateStore) -> Victim {
    let srk = srk::open(&mut ctx).expect("SRK");
    let names = gates::names(&mut ctx, &store).expect("names");
    let mut create =
        |protect| credential::create(&mut ctx, &srk, &names, &RP, protect, true).expect("create");
    let uv_only = create(CredProtect::UvRequired);
    let up_or_uv = create(CredProtect::UvOptional);
    Victim {
        tpm,
        store,
        names,
        uv_only,
        up_or_uv,
    }
}

impl Victim {
    /// The victim's gates as the attacker uses them: right indexes, their own secrets.
    fn forged(&self) -> GateStore {
        let mut forged = self.store.clone();
        for gate in [&mut forged.uv, &mut forged.up] {
            gate.auth.0 = zeroize::Zeroizing::new(CHOSEN);
        }
        forged
    }

    /// Everything the gates protect, tried with the attacker's secrets.
    fn assert_out_of_reach(&self, ctx: &mut Context, srk: &Srk, what: &str) {
        let store = self.forged();
        let own_names = GateNames {
            uv: name(ctx, INDEXES.uv),
            up: name(ctx, INDEXES.up),
        };
        // Claiming the victim's branches, a two-branch policy already fails at PolicyOR;
        // claiming branches the session does satisfy, it fails at the key.
        for (names, two_branches) in [
            (&self.names, RefusedBy::PolicyOr),
            (&own_names, RefusedBy::Key),
        ] {
            let user = UserGates {
                store: &store,
                names,
            };
            for (blobs, gate, by) in [
                (&self.uv_only, GateKind::Uv, RefusedBy::Key),
                (&self.up_or_uv, GateKind::Uv, two_branches),
                (&self.up_or_uv, GateKind::Up, two_branches),
            ] {
                assert_refused(
                    sign::sign(ctx, srk, &user, blobs, &RP, gate, &DIGEST),
                    by,
                    &format!("{what}: {gate:?} signature"),
                );
                // hmac-secret keys have one branch each.
                assert_refused(
                    sign::hmac(ctx, srk, &user, blobs, &RP, gate, &[1; 32]),
                    RefusedBy::Key,
                    &format!("{what}: {gate:?} hmac-secret"),
                );
            }
        }
    }
}

/// The attack itself, against gates as they were before the fix. If this stops working, the
/// other tests here prove nothing.
#[test]
fn legacy_gates_can_be_taken_over() {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let store = legacy_store(&mut ctx, &srk);
    let v = victim_with(tpm, ctx, store);

    let mut ctx = v.tpm.context();
    let srk = srk::open(&mut ctx).expect("SRK");
    let store = v.forged();
    let user = UserGates {
        store: &store,
        names: &v.names,
    };
    let uv =
        |ctx: &mut Context| sign::sign(ctx, &srk, &user, &v.uv_only, &RP, GateKind::Uv, &DIGEST);
    assert!(uv(&mut ctx).is_err(), "wrong secret, gate untouched");
    nvgate::redefine(&mut ctx, &srk, INDEXES.uv, Lockout::Exempt, &CHOSEN).expect("take over");
    verify(&v.uv_only, &uv(&mut ctx).expect("signs as the victim"));
}

#[test]
fn redefined_gates_do_not_unlock_credentials() {
    let v = victim();
    let policy = write_policy(&v.store);
    let mut ctx = v.tpm.context();
    let srk = srk::open(&mut ctx).expect("SRK");

    for index in [INDEXES.uv, INDEXES.up] {
        let genuine = name(&mut ctx, index);
        nvgate::undefine(&mut ctx, index).expect("Owner has no password");

        // The TPM doesn't let anyone define an index that is already written …
        let e = define(&mut ctx, index, GATE_WRITTEN, &policy).expect_err("WRITTEN preset");
        assert!(e.contains("inconsistent attributes"), "{e}");
        // … and the same index can't be written without the discarded write key.
        define(&mut ctx, index, GATE_DEFINED, &policy).expect("redefine");
        assert!(!write_any_way(&mut ctx, &srk, index), "written");
        let own_key = WriteKey::create(&mut ctx, &srk).expect("attacker's write key");
        assert!(
            nvgate::write_and_confirm(&mut ctx, &srk, index, &own_key, &CHOSEN).is_err(),
            "written with another key"
        );
        assert_ne!(name(&mut ctx, index), genuine);
    }
    // The attacker does own these indexes, so only the Names stand in the way.
    nvgate::check(&mut ctx, &srk, INDEXES.uv, &CHOSEN).expect("their secret is accepted");
    v.assert_out_of_reach(&mut ctx, &srk, "redefined");
}

/// Indexes the attacker *can* write never carry the gate's Name.
#[test]
fn writable_lookalikes_have_another_name() {
    let v = victim();
    let policy = write_policy(&v.store);
    let mut ctx = v.tpm.context();
    let srk = srk::open(&mut ctx).expect("SRK");
    let genuine = name(&mut ctx, INDEXES.uv);
    assert_eq!(GATE_DEFINED, NV_POLICYWRITE | NV_AUTHREAD | NV_NO_DA);

    let writable = [
        (GATE_DEFINED | NV_OWNERWRITE, policy),
        (GATE_DEFINED | NV_AUTHWRITE, policy),
        (GATE_DEFINED | NV_PPWRITE | NV_AUTHWRITE, policy),
        (NV_AUTHWRITE | NV_AUTHREAD | NV_NO_DA, policy),
        // An empty policy digest is satisfied by a fresh policy session.
        (GATE_DEFINED, [0; 32]),
    ];
    for (attributes, policy) in writable {
        for index in [INDEXES.uv, INDEXES.up] {
            nvgate::undefine(&mut ctx, index).expect("undefine");
            define(&mut ctx, index, attributes, &policy).expect("define");
            assert!(
                write_any_way(&mut ctx, &srk, index),
                "{attributes:#x} is meant to be writable"
            );
        }
        let handle = nv(&mut ctx, INDEXES.uv);
        let (public, _) = ctx.nv_read_public(handle).expect("public");
        assert!(public.attributes().written());
        assert_ne!(name(&mut ctx, INDEXES.uv), genuine);
        v.assert_out_of_reach(&mut ctx, &srk, &format!("{attributes:#x}"));
    }
}

/// The attacker swaps the index between the broker's define and its only write. The write
/// then gives *their* index the gate's Name; the broker must notice.
#[test]
fn a_gate_swapped_during_provisioning_is_not_accepted() {
    let tpm = Swtpm::start();
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let key = WriteKey::create(&mut ctx, &srk).expect("write key");
    let policy = key.write_policy();

    define(&mut ctx, INDEXES.uv, GATE_DEFINED, &policy).expect("the attacker's index");
    assert!(
        nvgate::write_and_confirm(&mut ctx, &srk, INDEXES.uv, &key, &[7; 32]).is_err(),
        "the broker's secret doesn't open this gate"
    );
    nvgate::write_once_name(&mut ctx, INDEXES.uv, &policy)
        .expect("the Name alone would have been accepted");
    nvgate::check(&mut ctx, &srk, INDEXES.uv, &CHOSEN).expect("it is the attacker's gate");

    // Without interference the same steps succeed.
    let name = nvgate::define_write_once(&mut ctx, &srk, INDEXES.up, &key, &[7; 32]).expect("gate");
    assert_eq!(
        nvgate::write_once_name(&mut ctx, INDEXES.up, &policy).expect("name"),
        name
    );
}

/// The attributes the proofs are about are the ones on the TPM, also after a power loss.
#[test]
fn gates_have_the_proven_attributes_and_survive_power_loss() {
    let v = victim();
    let mut ctx = v.tpm.context();
    for index in [INDEXES.uv, INDEXES.up] {
        let handle = nv(&mut ctx, index);
        let (public, _) = ctx.nv_read_public(handle).expect("public");
        let attributes = u32::try_from(public.attributes()).expect("attributes");
        assert_eq!(attributes, GATE_WRITTEN);
        assert_eq!(attributes, GATE_DEFINED | NV_WRITTEN);
        nvgate::write_once_name(&mut ctx, index, &write_policy(&v.store)).expect("authPolicy");
    }
    drop(ctx);

    let tpm = v.tpm.restart();
    let mut ctx = tpm.context();
    let srk = srk::open(&mut ctx).expect("SRK");
    let names = gates::names(&mut ctx, &v.store).expect("names");
    assert_eq!(names, v.names);
    let user = UserGates {
        store: &v.store,
        names: &names,
    };
    let der = sign::sign(
        &mut ctx,
        &srk,
        &user,
        &v.uv_only,
        &RP,
        GateKind::Uv,
        &DIGEST,
    )
    .expect("sign");
    verify(&v.uv_only, &der);
}

/// The PIN gate can still be replaced (AD-011 relies on it). That blocks the PIN but doesn't
/// make the broker accept one the attacker chose.
#[test]
fn a_replaced_pin_gate_accepts_no_pin() {
    const PIN: [u8; 16] = [7; 16];
    let tpm = Swtpm::start();
    let dir = state_dir("pin");
    TpmBackend::new(tpm.context(), dir.clone())
        .change_pin(ALICE, None, &PIN)
        .expect("setPIN");
    let store = stored(&dir);
    {
        let mut ctx = tpm.context();
        let srk = srk::open(&mut ctx).expect("SRK");
        let index = store.pin_nv_index;
        nvgate::redefine(&mut ctx, &srk, index, Lockout::Protected, &CHOSEN).expect("replace");
    }
    let mut backend = TpmBackend::new(tpm.context(), dir.clone());
    for pin in [PIN, [0xEE; 16], [0; 16]] {
        assert!(backend.verify_pin(ALICE, &pin).is_err());
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

fn state_dir(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("passkey-tpm-hijack-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn stored(dir: &std::path::Path) -> GateStore {
    let bytes = std::fs::read(dir.join("1000").join(GATES_FILE)).expect("gates.v1");
    GateStore::decode(&bytes).expect("decode")
}

/// Through the broker's backend: a replaced gate fails closed, and the user recovers with
/// authenticatorReset, which leaves the index that isn't theirs alone.
#[test]
fn the_broker_refuses_replaced_gates_and_can_reset_them() {
    let tpm = Swtpm::start();
    let dir = state_dir("broker");
    let blobs = TpmBackend::new(tpm.context(), dir.clone())
        .create_credential(ALICE, &RP, CredProtect::UvRequired, false)
        .expect("create");
    let store = stored(&dir);
    {
        let mut ctx = tpm.context();
        nvgate::undefine(&mut ctx, store.uv.nv_index).expect("undefine");
        define(
            &mut ctx,
            store.uv.nv_index,
            GATE_DEFINED,
            &write_policy(&store),
        )
        .expect("replace");
        nvgate::undefine(&mut ctx, store.up.nv_index).expect("undefine");
    }
    let mut backend = TpmBackend::new(tpm.context(), dir.clone());
    assert!(backend
        .sign(ALICE, &blobs, &RP, GateKind::Uv, &DIGEST)
        .is_err());
    assert!(
        backend
            .create_credential(ALICE, &RP, CredProtect::UvRequired, false)
            .is_err(),
        "no credential is bound to a gate that isn't the broker's"
    );
    backend.reset_user(ALICE).expect("reset");
    let blobs = backend
        .create_credential(ALICE, &RP, CredProtect::UvRequired, false)
        .expect("fresh start");
    verify(
        &blobs,
        &backend
            .sign(ALICE, &blobs, &RP, GateKind::Uv, &DIGEST)
            .expect("sign"),
    );
    drop(backend);
    let mut ctx = tpm.context();
    assert!(nvgate::exists(&mut ctx, store.uv.nv_index).expect("exists"));
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// Writes a pre-#39 user to `dir` and returns their passkey.
fn legacy_user(tpm: &Swtpm, dir: &std::path::Path) -> CredBlobs {
    let mut ctx = tpm.context();
    let srk = srk::ensure(&mut ctx).expect("SRK");
    let store = legacy_store(&mut ctx, &srk);
    let names = gates::names(&mut ctx, &store).expect("names");
    std::fs::create_dir_all(dir.join("1000")).expect("user dir");
    let bytes = store.encode().expect("encode");
    assert_eq!(bytes[4], 1, "the format older versions wrote");
    std::fs::write(dir.join("1000").join(GATES_FILE), &*bytes).expect("write");
    credential::create(&mut ctx, &srk, &names, &RP, CredProtect::UvOptional, true).expect("create")
}

fn assert_works(backend: &mut TpmBackend, blobs: &CredBlobs) {
    for gate in [GateKind::Uv, GateKind::Up] {
        let der = backend
            .sign(ALICE, blobs, &RP, gate, &DIGEST)
            .expect("sign");
        verify(blobs, &der);
        backend
            .hmac(ALICE, blobs, &RP, gate, &[1; 32])
            .expect("hmac-secret");
    }
}

/// Upgrading: existing passkeys keep working, new ones get write-once gates.
#[test]
fn users_move_to_hardened_gates_with_their_next_passkey() {
    let tpm = Swtpm::start();
    let dir = state_dir("upgrade");
    let old = legacy_user(&tpm, &dir);
    let legacy = |dir| health::users_with_legacy_gates(dir).expect("status");
    let new = {
        let mut backend = TpmBackend::new(tpm.context(), dir.clone());
        assert_works(&mut backend, &old);
        assert_eq!(
            stored(&dir).hardened,
            None,
            "using a passkey changes nothing"
        );
        let new = backend
            .create_credential(ALICE, &RP, CredProtect::UvOptional, true)
            .expect("create");
        assert_works(&mut backend, &old);
        assert_works(&mut backend, &new);
        new
    };
    let store = stored(&dir);
    assert!(matches!(
        store.hardened,
        Some(Hardened {
            legacy: Some(_),
            ..
        })
    ));
    assert_eq!(legacy(&dir), vec![1000], "still reported: the old passkeys");
    let mut backend = TpmBackend::new(tpm.context(), dir.clone());
    assert_works(&mut backend, &old);
    assert_works(&mut backend, &new);
    backend
        .change_pin(ALICE, None, &[7; 16])
        .expect("a PIN change keeps both generations");
    assert_works(&mut backend, &old);
    assert_works(&mut backend, &new);
    assert_eq!(stored(&dir).uv, store.uv, "hardened once");
    drop(backend);

    // Someone deletes the old gates: only the passkeys bound to them are affected.
    let old_gates = gates::legacy_view(&store).expect("legacy gates");
    nvgate::undefine(&mut tpm.context(), old_gates.uv.nv_index).expect("undefine");
    let mut backend = TpmBackend::new(tpm.context(), dir.clone());
    assert_works(&mut backend, &new);
    assert!(backend
        .sign(ALICE, &old, &RP, GateKind::Uv, &DIGEST)
        .is_err());

    backend.reset_user(ALICE).expect("reset");
    drop(backend);
    let mut ctx = tpm.context();
    for index in gates::indexes(&store) {
        assert!(
            !nvgate::exists(&mut ctx, index).expect("exists"),
            "{index:#x}"
        );
    }
    assert_eq!(legacy(&dir), Vec::<u32>::new());
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// If the new gates can't be created, no passkey is bound to the old ones.
#[test]
fn a_failed_upgrade_creates_no_weak_passkey() {
    let tpm = Swtpm::start();
    let dir = state_dir("failed-upgrade");
    let old = legacy_user(&tpm, &dir);
    let before = stored(&dir);
    tpm.context()
        .execute_with_nullauth_session(|ctx| {
            let auth = Auth::try_from(vec![1; 8]).expect("auth");
            ctx.hierarchy_change_auth(AuthHandle::Owner, auth)
        })
        .expect("an Owner password stops NV_DefineSpace");
    let mut backend = TpmBackend::new(tpm.context(), dir.clone());
    assert!(backend
        .create_credential(ALICE, &RP, CredProtect::UvOptional, false)
        .is_err());
    assert_eq!(stored(&dir), before);
    assert_works(&mut backend, &old);
    std::fs::remove_dir_all(dir).expect("cleanup");
}
