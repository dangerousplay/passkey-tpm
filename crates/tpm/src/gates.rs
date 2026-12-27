//! Per-user gate provisioning (ADR 0003, AD-013, TPM-04/05/08).
//!
//! Each user gets three NV-index gates whose secrets only the broker holds:
//! - PIN: dictionary-attack protected, secret derived from the PIN ([`crate::pin`]);
//! - UV and UP: random 32-byte secrets, `noDA`. Credential keys name these in their policy,
//!   so they are write-once: nobody can replace them (passkey-tpm#39).
//!
//! Users from before passkey-tpm#39 have UV and UP gates that can be replaced. [`harden`]
//! gives them new ones and keeps the old ones for the passkeys bound to them.

use passkey_tpm_wire::gatestore::{AuthValue, Gate, GateStore, Hardened, LegacyGates};
use tss_esapi::Context;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::nvgate::{self, Lockout, WriteKey};
use crate::policy::{GateNames, KeyGate};
use crate::srk::Srk;

/// Fresh 32 random bytes from the OS.
///
/// # Errors
/// [`Error::Corrupt`] if the OS RNG fails.
pub fn random32() -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    getrandom::fill(out.as_mut_slice()).map_err(|_| Error::Corrupt {
        what: "OS random number generator",
    })?;
    Ok(out)
}

/// NV indexes for one user's gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateIndexes {
    pub pin: u32,
    pub uv: u32,
    pub up: u32,
}

/// Creates write-once UV and UP gates, adding each index to `created` once it is defined.
fn define_hardened(
    ctx: &mut Context,
    srk: &Srk,
    [uv, up]: [u32; 2],
    created: &mut Vec<u32>,
) -> Result<(Gate, Gate, [u8; 32])> {
    let key = WriteKey::create(ctx, srk)?;
    let mut define = |index| -> Result<Gate> {
        let auth = random32()?;
        // Someone else's index is not ours to clean up; one we defined is, even half done.
        let taken = nvgate::exists(ctx, index)?;
        let result = nvgate::define_write_once(ctx, srk, index, &key, &auth);
        if !taken {
            created.push(index);
        }
        result?;
        Ok(Gate {
            nv_index: index,
            auth: AuthValue(auth),
        })
    };
    Ok((define(uv)?, define(up)?, key.write_policy()))
}

/// Creates a user's gates. The PIN gate gets a random bootstrap secret (no PIN set yet).
/// If a step fails, the gates this call defined are undefined again (HARD-09).
///
/// # Errors
/// TPM errors, e.g. if an index is taken or the Owner hierarchy needs a password.
pub fn provision(ctx: &mut Context, srk: &Srk, indexes: GateIndexes) -> Result<GateStore> {
    let mut created = Vec::new();
    let result = define_all(ctx, srk, indexes, &mut created);
    if result.is_err() {
        undefine_all(ctx, &created);
    }
    result
}

fn define_all(
    ctx: &mut Context,
    srk: &Srk,
    indexes: GateIndexes,
    created: &mut Vec<u32>,
) -> Result<GateStore> {
    let bootstrap = random32()?;
    nvgate::define(ctx, srk, indexes.pin, Lockout::Protected, &bootstrap)?;
    created.push(indexes.pin);
    let (uv, up, write_policy) = define_hardened(ctx, srk, [indexes.uv, indexes.up], created)?;
    Ok(GateStore {
        pin_nv_index: indexes.pin,
        pin_salt: *random32()?,
        pin_bootstrap: Some(AuthValue(bootstrap)),
        uv,
        up,
        hardened: Some(Hardened {
            write_policy,
            legacy: None,
        }),
        cred_mac_key: AuthValue(random32()?),
        srk_name: srk.name.clone(),
        pending_pin: None,
    })
}

/// Gives a user from before passkey-tpm#39 write-once UV and UP gates at the free indexes
/// `uv` and `up`, for the passkeys they create from now on. Their old gates become
/// [`Hardened::legacy`]. The caller persists the result, or removes the new gates with
/// [`undefine_all`]. If a step fails, the gates this call defined are removed. A store that is
/// already hardened is returned unchanged.
///
/// # Errors
/// TPM errors, as for [`provision`].
pub fn harden(ctx: &mut Context, srk: &Srk, store: &GateStore, new: [u32; 2]) -> Result<GateStore> {
    if store.hardened.is_some() {
        return Ok(store.clone());
    }
    let mut created = Vec::new();
    match define_hardened(ctx, srk, new, &mut created) {
        Ok((uv, up, write_policy)) => Ok(GateStore {
            uv,
            up,
            hardened: Some(Hardened {
                write_policy,
                legacy: Some(LegacyGates {
                    uv: store.uv.clone(),
                    up: store.up.clone(),
                }),
            }),
            ..store.clone()
        }),
        Err(e) => {
            undefine_all(ctx, &created);
            Err(e)
        }
    }
}

/// `store` as it was before [`harden`], for passkeys bound to the old gates.
#[must_use]
pub fn legacy_view(store: &GateStore) -> Option<GateStore> {
    let legacy = store.hardened.as_ref()?.legacy.as_ref()?;
    Some(GateStore {
        uv: legacy.uv.clone(),
        up: legacy.up.clone(),
        hardened: None,
        ..store.clone()
    })
}

/// The Names of a user's key gates, as referenced by credential policies.
///
/// # Errors
/// TPM errors reading the NV indexes, or [`Error::Corrupt`] if one was replaced.
pub fn names(ctx: &mut Context, store: &GateStore) -> Result<GateNames> {
    let mut name = |index| match &store.hardened {
        Some(h) => nvgate::write_once_name(ctx, index, &h.write_policy),
        None => nvgate::name(ctx, index, Lockout::Exempt),
    };
    Ok(GateNames {
        uv: name(store.uv.nv_index)?,
        up: name(store.up.nv_index)?,
    })
}

/// The stored gate for a key gate.
#[must_use]
pub fn gate(store: &GateStore, gate: KeyGate) -> &Gate {
    match gate {
        KeyGate::Uv => &store.uv,
        KeyGate::Up => &store.up,
    }
}

/// Every NV index `store` lists.
#[must_use]
pub fn indexes(store: &GateStore) -> Vec<u32> {
    let mut all = vec![store.pin_nv_index, store.uv.nv_index, store.up.nv_index];
    if let Some(legacy) = store.hardened.as_ref().and_then(|h| h.legacy.as_ref()) {
        all.extend([legacy.uv.nv_index, legacy.up.nv_index]);
    }
    all
}

/// Removes all of a user's gates (account removal, tests). Gates that are already gone are
/// skipped, so a user whose gates another TPM user deleted can still be reset. A write-once
/// gate's index that now holds something else is left alone: it may be another user's gate.
///
/// # Errors
/// TPM errors.
pub fn remove(ctx: &mut Context, store: &GateStore) -> Result<()> {
    for index in indexes(store) {
        if !nvgate::exists(ctx, index)? {
            continue;
        }
        let write_once = index == store.uv.nv_index || index == store.up.nv_index;
        if let (true, Some(h)) = (write_once, &store.hardened) {
            match nvgate::write_once_name(ctx, index, &h.write_policy) {
                Ok(_) => {}
                Err(Error::Corrupt { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        nvgate::undefine(ctx, index)?;
    }
    Ok(())
}

/// Best-effort removal of gates that were just provisioned but could not be persisted.
pub fn discard(ctx: &mut Context, store: &GateStore) {
    undefine_all(ctx, &indexes(store));
}

/// Undefines `indexes`, ignoring errors: cleanup after an earlier failure.
pub fn undefine_all(ctx: &mut Context, indexes: &[u32]) {
    for &index in indexes {
        let _ = nvgate::undefine(ctx, index);
    }
}
