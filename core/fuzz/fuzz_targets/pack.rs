//! A hostile evidence pack (§7): the whole verifier runs on it, offline, with the spec vectors'
//! service keys. Any outcome but a panic is fine: a parse error, or a report that FAILs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use signafaide_core::keyset;
use signafaide_core::verify::{verify_pack, Options};
use std::sync::LazyLock;

static KEYS: LazyLock<(Vec<signafaide_core::KeyEntry>, Vec<String>)> = LazyLock::new(|| {
    let v: serde_json::Value = serde_json::from_str(include_str!("../../../spec/vectors.json")).unwrap();
    keyset::load(&v["keys_document"].to_string()).unwrap()
});

fuzz_target!(|data: &[u8]| {
    let Ok(pack) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    // The keys from an independent source, as `--keys` gives them.
    let opts = Options {
        service_keys: Some(KEYS.0.clone()),
        revoked_service_keys: KEYS.1.clone(),
        trust_embedded_agent_keys: true,
        ..Default::default()
    };
    let _ = verify_pack(&pack, &opts);
    // And trusting the keys inside the pack, as a verifier without `--keys` does.
    let opts = Options {
        trust_embedded_keys: true,
        trust_embedded_agent_keys: true,
        ..Default::default()
    };
    let _ = verify_pack(&pack, &opts);
});
