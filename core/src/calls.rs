//! Calls with uncertain outcomes and idempotency keys (spec 1.2 §2.9): the key of a call, the
//! same in every SDK. Content only: records, packs and verification do not change.

use crate::checks::rules::resolve;
use crate::{jcs, sha256};
use serde_json::{json, Value};

/// Spec §9 `MAX_RECORD_AGE` (1.2): the witness refuses a record whose time is more than this
/// before the batch's `server_time` (`too_old`, §3.1).
pub const MAX_RECORD_AGE_MS: i64 = 7 * 86_400_000;

/// The call's idempotency key and where it came from (`argument` or `generated`): the value at
/// `field` in the arguments when it is a non-empty string or an integer (an integer written in
/// decimal), else `g:` and the first 32 hex characters of `sha256(JCS({"tool", "input"}))`.
pub fn call_key(tool: &str, input: &Value, field: Option<&str>) -> crate::Result<(String, &'static str)> {
    if let Some(v) = field.and_then(|f| resolve(input, f)) {
        match v {
            Value::String(s) if !s.is_empty() => return Ok((s.clone(), "argument")),
            Value::Number(n) if n.is_i64() || n.is_u64() => return Ok((n.to_string(), "argument")),
            _ => {}
        }
    }
    let text = jcs::canonicalize(&json!({"tool": tool, "input": input}))?;
    Ok((format!("g:{}", &sha256(text.as_bytes()).hex()[..32]), "generated"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let input = json!({"payment_id": "pay-1", "amount": 10});
        assert_eq!(
            call_key("send_payment", &input, Some("/payment_id")).unwrap(),
            ("pay-1".into(), "argument")
        );
        assert_eq!(
            call_key("t", &json!({"id": 42}), Some("/id")).unwrap(),
            ("42".into(), "argument")
        );
        let g = call_key("t", &json!({"id": 4.5}), Some("/id")).unwrap();
        assert!(g.0.starts_with("g:") && g.0.len() == 34 && g.1 == "generated");
    }
}
