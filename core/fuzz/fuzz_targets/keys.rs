//! A hostile keys document: the published service key list (§5), the pinned list it is checked
//! against, the customer's agent keys (§2.5), head.json (§8) and local contents (§2.1).
#![no_main]

use libfuzzer_sys::fuzz_target;
use signafaide_core::{keyset, verify};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let _ = keyset::load(text);
    let _ = keyset::cross_check(text, text);
    let _ = keyset::cross_check_json(text, text);
    let _ = verify::agent_keys_from_text(text);
    let _ = verify::heads_from_text(text);
    let _ = verify::contents_from_text(text);
});
