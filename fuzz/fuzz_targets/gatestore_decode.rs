#![no_main]

use libfuzzer_sys::fuzz_target;
use passkey_tpm_wire::gatestore::{GateStore, VERSION_HARDENED, VERSION_PENDING_PIN};

fuzz_target!(|data: &[u8]| {
    if let Ok(store) = GateStore::decode(data) {
        // Version 3 exactly for write-once gates; before that, version 2 exactly when a PIN
        // change is pending. Every version round-trips.
        assert_eq!(store.hardened.is_some(), data[4] == VERSION_HARDENED);
        if store.hardened.is_none() {
            assert_eq!(store.pending_pin.is_some(), data[4] == VERSION_PENDING_PIN);
        }
        assert_eq!(store.encode().as_deref().map(Vec::as_slice), Ok(data));
    }
});
