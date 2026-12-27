//! passkey-tpm#39: someone on a discrete TPM's bus answers "firmware TPM" to make the broker
//! send gate secrets without session encryption. A proxy in front of swtpm plays that role:
//! it rewrites the manufacturer and records what crosses the bus.

mod support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use passkey_tpm_core::tpm_iface::{CredBlobs, CredProtect, GateKind, RpIdHash, TpmOps, Uid};
use passkey_tpm_tpm::adapter::{TpmBackend, BUS_FILE, GATES_FILE};
use passkey_tpm_wire::gatestore::GateStore;
use support::swtpm::{reserve_port_pair, Swtpm};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::Context;

const RP: RpIdHash = RpIdHash([0x61; 32]);
const ALICE: Uid = Uid(1000);
/// TPM_PT_MANUFACTURER followed by swtpm's value, and what the interposer turns it into.
const SWTPM: &[u8] = b"\x00\x00\x01\x05IBM\0";
const FIRMWARE: &[u8] = b"\x00\x00\x01\x05AMD\0";

/// Copies `from` to `to`, recording everything and rewriting the manufacturer.
fn pump(mut from: TcpStream, mut to: TcpStream, seen: Arc<Mutex<Vec<u8>>>) {
    let mut buffer = [0u8; 8192];
    while let Ok(n @ 1..) = from.read(&mut buffer) {
        let chunk = &mut buffer[..n];
        if let Some(at) = chunk.windows(SWTPM.len()).position(|w| w == SWTPM) {
            chunk[at..at + FIRMWARE.len()].copy_from_slice(FIRMWARE);
        }
        seen.lock().expect("bus").extend_from_slice(chunk);
        if to.write_all(chunk).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Both);
}

/// An interposer in front of `tpm`: a context that talks through it, and what it recorded.
fn interposed(tpm: &Swtpm) -> (Context, Arc<Mutex<Vec<u8>>>) {
    let port = reserve_port_pair().expect("ports");
    let seen = Arc::new(Mutex::new(Vec::new()));
    for offset in [0, 1] {
        let listener = TcpListener::bind(("127.0.0.1", port + offset)).expect("listen");
        let (target, seen) = (tpm.port() + offset, seen.clone());
        std::thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                let server = TcpStream::connect(("127.0.0.1", target)).expect("swtpm");
                let up = (
                    client.try_clone().expect("clone"),
                    server.try_clone().expect("clone"),
                );
                let (a, b) = (seen.clone(), seen.clone());
                std::thread::spawn(move || pump(up.0, up.1, a));
                std::thread::spawn(move || pump(server, client, b));
            }
        });
    }
    let tcti = TctiNameConf::from_str(&format!("swtpm:host=127.0.0.1,port={port}")).expect("tcti");
    (Context::new(tcti).expect("connect"), seen)
}

/// Signs through the interposer after a broker restart; whether the UV secret crossed the bus
/// in the clear.
fn uv_secret_leaks(tpm: &Swtpm, dir: &Path, blobs: &CredBlobs) -> bool {
    let bytes = std::fs::read(dir.join("1000").join(GATES_FILE)).expect("gates.v1");
    let secret = GateStore::decode(&bytes).expect("decode").uv.auth;
    let (ctx, seen) = interposed(tpm);
    TpmBackend::new(ctx, dir.to_path_buf())
        .sign(ALICE, blobs, &RP, GateKind::Uv, &[0x42; 32])
        .expect("sign");
    let seen = seen.lock().expect("bus").clone();
    assert!(
        seen.windows(FIRMWARE.len()).any(|w| w == FIRMWARE),
        "the interposer changed the answer"
    );
    seen.windows(32).any(|w| w == secret.0.as_slice())
}

#[test]
fn a_changed_manufacturer_does_not_turn_encryption_off() {
    let tpm = Swtpm::start();
    let dir = std::env::temp_dir().join(format!("passkey-tpm-bus-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let blobs = TpmBackend::new(tpm.context(), dir.clone())
        .create_credential(ALICE, &RP, CredProtect::UvRequired, false)
        .expect("create");
    let remembered = || std::fs::read_to_string(dir.join(BUS_FILE)).expect("bus.v1");
    assert_eq!(remembered(), "encrypted\n");

    assert!(!uv_secret_leaks(&tpm, &dir, &blobs));
    assert_eq!(remembered(), "encrypted\n");
    // A damaged file counts as `encrypted`.
    std::fs::write(dir.join(BUS_FILE), "").expect("damage");
    assert!(!uv_secret_leaks(&tpm, &dir, &blobs));

    // Without the remembered mode the attack works, so the test above can fail.
    std::fs::remove_file(dir.join(BUS_FILE)).expect("forget");
    assert!(uv_secret_leaks(&tpm, &dir, &blobs));
    assert_eq!(remembered(), "firmware\n");

    // A machine wrongly taken for a firmware TPM becomes stricter once the TPM says so.
    TpmBackend::new(tpm.context(), dir.clone())
        .health()
        .expect("healthy");
    assert_eq!(remembered(), "encrypted\n");
    std::fs::remove_dir_all(dir).expect("cleanup");
}
