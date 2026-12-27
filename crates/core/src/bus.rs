//! Whether secrets sent to the TPM need session encryption, and why a changed answer from the
//! TPM can't switch it off (passkey-tpm#39).
//!
//! The TPM type is read from an unauthenticated property. Someone on a discrete TPM's bus
//! could answer "firmware TPM" and have gate secrets sent in the clear, so the broker
//! remembers the first answer and [`decide`] never goes below it.

use vstd::prelude::*;

verus! {

/// Whether commands carrying secrets must use salted, parameter-encrypted sessions.
///
/// A discrete TPM sits on an LPC/SPI/I2C bus that can be sniffed or interposed, so gate
/// authValues and hmac-secret outputs must be encrypted. A firmware TPM (AMD fTPM, Intel PTT,
/// Microsoft Pluton) runs inside the SoC: there is no external bus, and salted sessions only
/// add latency (each costs a context swap through the kernel resource manager).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusProtection {
    /// No exposed bus: plain password authorisation, no parameter encryption.
    Firmware,
    /// Salted HMAC sessions with parameter encryption for every secret.
    Encrypted,
}

/// What to use now, and what to remember if that differs from what is remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusDecision {
    pub mode: BusProtection,
    pub remember: Option<BusProtection>,
}

/// Decides from the admin's override, the remembered mode and what the TPM reports now
/// (`None` if it couldn't be read).
pub fn decide(
    admin: Option<BusProtection>,
    remembered: Option<BusProtection>,
    reported: Option<BusProtection>,
) -> (d: BusDecision)
    ensures
        // Only the admin can turn encryption off once it was on.
        admin is None && remembered == Some(BusProtection::Encrypted) ==> d.mode
            == BusProtection::Encrypted,
        // Without the admin, no encryption needs the TPM to say so now, every time.
        admin is None && reported != Some(BusProtection::Firmware) ==> d.mode
            == BusProtection::Encrypted,
        admin matches Some(m) ==> d.mode == m,
        // An override or a failed read is not remembered, and a remembered `Encrypted` stays.
        admin is Some || reported is None ==> d.remember is None,
        remembered == Some(BusProtection::Encrypted) ==> d.remember is None,
        d.remember matches Some(m) ==> m == d.mode,
{
    if let Some(mode) = admin {
        return BusDecision { mode, remember: None };
    }
    match (remembered, reported) {
        (Some(BusProtection::Encrypted), _) | (_, None) => BusDecision {
            mode: BusProtection::Encrypted,
            remember: None,
        },
        (_, Some(BusProtection::Encrypted)) => BusDecision {
            mode: BusProtection::Encrypted,
            remember: Some(BusProtection::Encrypted),
        },
        (Some(BusProtection::Firmware), Some(BusProtection::Firmware)) => BusDecision {
            mode: BusProtection::Firmware,
            remember: None,
        },
        (None, Some(BusProtection::Firmware)) => BusDecision {
            mode: BusProtection::Firmware,
            remember: Some(BusProtection::Firmware),
        },
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use BusProtection::{Encrypted, Firmware};

    #[test]
    fn encryption_is_never_dropped_on_the_tpms_word() {
        assert_eq!(
            decide(None, Some(Encrypted), Some(Firmware)).mode,
            Encrypted
        );
        assert_eq!(decide(None, None, None).mode, Encrypted);
        assert_eq!(decide(None, Some(Firmware), None).mode, Encrypted);
        assert_eq!(decide(Some(Firmware), Some(Encrypted), None).mode, Firmware);
    }

    #[test]
    fn the_first_answer_is_remembered_and_can_only_get_stricter() {
        let remember = |r, now| decide(None, r, now).remember;
        assert_eq!(remember(None, Some(Firmware)), Some(Firmware));
        assert_eq!(remember(None, Some(Encrypted)), Some(Encrypted));
        assert_eq!(remember(Some(Firmware), Some(Encrypted)), Some(Encrypted));
        assert_eq!(remember(Some(Encrypted), Some(Firmware)), None);
        assert_eq!(remember(None, None), None, "a failed read isn't an answer");
    }
}
