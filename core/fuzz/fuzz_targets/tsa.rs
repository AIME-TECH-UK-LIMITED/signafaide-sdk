//! A hostile RFC 3161 time-stamp token (spec 1.4 §4.1): as a verifier reads an anchor's `tsa`,
//! with and without trust anchors, and as the witness reads a TSA's answer. Seeded from the
//! tokens of spec/tsa. Any input gives a verdict or an error, never a panic: a panic here once
//! stopped the witness's anchoring.
#![no_main]

use base64::{engine::general_purpose::STANDARD, Engine};
use libfuzzer_sys::fuzz_target;
use signafaide_core::tsa::{accept_response, read_certificates, verify_token};
use std::sync::LazyLock;

/// anchor_hash of the vectors' anchor 1: the tokens of spec/tsa are over it.
const ANCHOR: [u8; 32] = [
    0x4d, 0x13, 0x69, 0x11, 0x74, 0x24, 0x5d, 0x94, 0xaf, 0x56, 0x43, 0xe0, 0xa5, 0xe2, 0x25, 0xa8, 0xee, 0x65, 0x59,
    0x02, 0x41, 0xf8, 0xce, 0xf8, 0x4e, 0x67, 0x6a, 0x2f, 0xc0, 0x08, 0x84, 0x6b,
];
const CREATED_MS: i64 = 1_794_567_600_000; // 2026-11-13T11:00:00.000Z

static ROOTS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let mut r = Vec::new();
    for pem in [
        &include_bytes!("../../../spec/tsa/root-rsa.pem")[..],
        include_bytes!("../../../spec/tsa/root-ec.pem"),
        include_bytes!("../../../spec/tsa/inter-rsa.pem"),
        include_bytes!("../../../spec/tsa/edge-root.pem"),
        include_bytes!("../../../spec/tsa/edge-nokcs-root.pem"),
    ] {
        r.extend(read_certificates(pem).unwrap());
    }
    r
});

/// A DER SEQUENCE around `body`.
fn sequence(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let n: Vec<u8> = body.len().to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | n.len() as u8);
        out.extend(n);
    }
    out.extend_from_slice(body);
    out
}

fuzz_target!(|data: &[u8]| {
    let b64 = STANDARD.encode(data);
    let _ = verify_token(&b64, &ANCHOR, CREATED_MS, None);
    let _ = verify_token(&b64, &ANCHOR, CREATED_MS, Some(&ROOTS));
    // The witness: the nonce it sent is the input's first 8 bytes (so the fuzzer can match a
    // token's nonce and reach the checks after it), the rest the TSA's answer, as a whole
    // TimeStampResp and wrapped as a granted one.
    let (nonce, answer) = match data.split_first_chunk::<8>() {
        Some((n, rest)) => (u64::from_be_bytes(*n), rest),
        None => (data.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)), data),
    };
    let mut resp = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    resp.extend_from_slice(answer);
    let wrapped = sequence(&resp);
    for r in [answer, wrapped.as_slice()] {
        let _ = accept_response(r, &ANCHOR, CREATED_MS, nonce, CREATED_MS, None);
        let _ = accept_response(r, &ANCHOR, CREATED_MS, nonce, CREATED_MS, Some(&ROOTS));
    }
    let _ = read_certificates(data);
});
