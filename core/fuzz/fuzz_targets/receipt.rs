//! A hostile receipt or signed statement (spec 1.3, §12): a check receipt as the tool side checks
//! it before running, and the approval, stop and identity forms a pack carries.
#![no_main]

use libfuzzer_sys::fuzz_target;
use signafaide_core::checks::receipts::{
    validate_approval, validate_check_receipt, validate_identity, validate_stop, verify_receipt, ToolSide,
};
use signafaide_core::keyset;
use std::sync::LazyLock;

struct Fixture {
    project: String,
    env: String,
    keys: Vec<signafaide_core::KeyEntry>,
    revoked: Vec<String>,
    tool: String,
    arguments: serde_json::Value,
    now_ms: i64,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let v: serde_json::Value = serde_json::from_str(include_str!("../../../spec/vectors.json")).unwrap();
    let c = &v["spec_1_3"]["check_receipts"];
    let (keys, revoked) = keyset::load(&c["keys"].to_string()).unwrap();
    let case = &c["cases"][0];
    Fixture {
        project: case["project"]
            .as_str()
            .unwrap_or("prj_01JCZQ8Z5X3V7N2M4K6H8G0F1D")
            .to_string(),
        env: case["env"].as_str().unwrap_or("live").to_string(),
        keys,
        revoked,
        tool: case["tool"].as_str().unwrap_or("approve_payout").to_string(),
        arguments: case["arguments"].clone(),
        now_ms: signafaide_core::time::parse(case["now"].as_str().unwrap_or("2026-12-01T00:00:00.000Z")).unwrap_or(0),
    }
});

fuzz_target!(|data: &[u8]| {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let _ = validate_check_receipt(&v);
    let _ = validate_approval(&v);
    let _ = validate_stop(&v);
    let _ = validate_identity(&v);
    for inner in ["receipt", "approval", "stop", "identity"] {
        if let Some(x) = v.get(inner) {
            let _ = validate_check_receipt(x);
            let _ = validate_approval(x);
            let _ = validate_stop(x);
            let _ = validate_identity(x);
        }
    }
    let f = &*FIXTURE;
    let side = ToolSide {
        project: &f.project,
        env: &f.env,
        tool: &f.tool,
        arguments: &f.arguments,
        agents: None,
        now_ms: f.now_ms,
        keys: &f.keys,
        revoked: &f.revoked,
    };
    let _ = verify_receipt(Some(&v), &side, &|_| false);
    let _ = verify_receipt(Some(&v), &side, &|_| true);
});
