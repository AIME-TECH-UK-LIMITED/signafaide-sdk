//! Spec 1.3 (§12): check receipts (§12.1), approvals of held calls (§12.2) and stop records
//! (§12.3): their forms, how the witness writes them, and how the tool side verifies a check
//! receipt. Packs carry approvals and stop records (check 6); check receipts never.

use super::{is_hex64, is_pointer, rules::resolve, safe_int};
use crate::sign::Domain;
use crate::{jcs, sha256, time, valid_agent_name, valid_project_id, Hash, KeyEntry};
use serde_json::{json, Map, Value};

/// `CHECK_RECEIPT_MS` (§9): how long a check receipt lets its call run.
pub const CHECK_RECEIPT_MS: i64 = 300_000;
/// `HOLD_MS` (§9): how long a held call waits for a person, and the most a client may wait.
pub const HOLD_MS: i64 = 900_000;
/// `MAX_CLOCK_SKEW` (§2.2): how far the tool side's clock may be behind the witness's.
pub const MAX_CLOCK_SKEW_MS: i64 = 300_000;
/// Where an MCP `tools/call` request carries the receipt (§12.1): `params._meta[...]`.
pub const MCP_META_KEY: &str = "uk.co.signafaide/receipt";

/// The reasons the tool side refuses a call (§12.1), in the order it checks them.
pub const REASONS: [&str; 9] = [
    "missing",
    "malformed",
    "not_signed",
    "other_project",
    "other_tool",
    "other_agent",
    "other_arguments",
    "expired",
    "reused",
];

const RECEIPT_KEYS: [&str; 14] = [
    "v",
    "record_hash",
    "batch_hash",
    "project",
    "env",
    "agent",
    "key_id",
    "tool",
    "args_hash",
    "disclosed",
    "disclosed_hash",
    "issued",
    "expires",
    "approval",
];

fn salt_ok(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn exact(o: &Map<String, Value>, keys: &[&str], what: &str) -> Result<(), String> {
    if let Some(k) = o.keys().find(|k| !keys.contains(&k.as_str())) {
        return Err(format!("{what} has the unknown field '{k}'"));
    }
    if let Some(k) = keys.iter().find(|k| !o.contains_key(**k)) {
        return Err(format!("{what} lacks the field '{k}'"));
    }
    Ok(())
}

fn time_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|t| time::parse(t).is_ok())
}

fn tool_ok(v: &Value) -> bool {
    v.as_str().is_some_and(|s| (1..=128).contains(&s.chars().count()))
}

fn key_id_ok(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// `sha256(args_salt || JCS(input))` (§12.1). `salt` is 32 lowercase hex characters.
pub fn args_hash(salt: &str, input: &Value) -> crate::Result<Hash> {
    let mut bytes = crate::model::parse_salt(salt)?.to_vec();
    bytes.extend_from_slice(jcs::canonicalize(input)?.as_bytes());
    Ok(sha256(&bytes))
}

/// The disclosed values of `arguments` at `pointers`, as §10.4 builds them: each present field.
pub fn disclosed_of(arguments: &Value, pointers: &[&str]) -> Value {
    let mut m = Map::new();
    for p in pointers {
        if let Some(v) = resolve(arguments, p) {
            m.insert((*p).to_string(), v.clone());
        }
    }
    Value::Object(m)
}

/// Whether a check receipt object follows §12.1 field by field.
pub fn validate_check_receipt(r: &Value) -> Result<(), String> {
    let o = r.as_object().ok_or("a check receipt is an object")?;
    exact(o, &RECEIPT_KEYS, "the check receipt")?;
    if safe_int(&o["v"]) != Some(1) {
        return Err("the check receipt's v must be 1".into());
    }
    for k in ["record_hash", "batch_hash", "args_hash"] {
        if !is_hex64(&o[k]) {
            return Err(format!("the check receipt's {k} is 64 lowercase hex"));
        }
    }
    if !o["project"].as_str().is_some_and(valid_project_id) || !matches!(o["env"].as_str(), Some("test" | "live")) {
        return Err("the check receipt names a project and an env (test or live)".into());
    }
    if !o["agent"].as_str().is_some_and(valid_agent_name) || !key_id_ok(&o["key_id"]) || !tool_ok(&o["tool"]) {
        return Err("the check receipt names an agent, a key id and a tool".into());
    }
    let d = o["disclosed"]
        .as_array()
        .filter(|d| d.len() <= 64)
        .ok_or("the check receipt's disclosed is a list of at most 64 pointers")?;
    if !d.iter().all(|p| p.as_str().is_some_and(is_pointer)) {
        return Err("the check receipt's disclosed holds JSON Pointers".into());
    }
    if d.is_empty() != o["disclosed_hash"].is_null()
        || !(o["disclosed_hash"].is_null() || is_hex64(&o["disclosed_hash"]))
    {
        return Err("the check receipt's disclosed_hash is 64 hex exactly when disclosed is not empty".into());
    }
    if !time_ok(&o["issued"]) || !time_ok(&o["expires"]) {
        return Err("the check receipt's issued and expires are protocol times".into());
    }
    let (i, e) = (
        time::parse(o["issued"].as_str().unwrap()).unwrap(),
        time::parse(o["expires"].as_str().unwrap()).unwrap(),
    );
    if e != i + CHECK_RECEIPT_MS {
        return Err("the check receipt expires CHECK_RECEIPT_MS (300 s) after it was issued".into());
    }
    if !(o["approval"].is_null() || is_hex64(&o["approval"])) {
        return Err("the check receipt's approval is null or an approval_hash".into());
    }
    Ok(())
}

/// The `by` of an approval or a stop record (§12.2): `{person: "usr_<n>", role}`.
fn by_ok(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    o.len() == 2
        && o.get("person").and_then(Value::as_str).is_some_and(|p| {
            p.strip_prefix("usr_").is_some_and(|n| {
                !n.is_empty() && n.len() <= 16 && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0')
            })
        })
        && matches!(
            o.get("role").and_then(Value::as_str),
            Some("owner" | "admin" | "developer")
        )
}

/// Whether an approval object follows §12.2 field by field.
pub fn validate_approval(a: &Value) -> Result<(), String> {
    let o = a.as_object().ok_or("an approval is an object")?;
    exact(
        o,
        &[
            "v",
            "record_hash",
            "batch_hash",
            "project",
            "env",
            "agent",
            "tool",
            "args_hash",
            "decision",
            "by",
            "time",
        ],
        "the approval",
    )?;
    if safe_int(&o["v"]) != Some(1) {
        return Err("the approval's v must be 1".into());
    }
    for k in ["record_hash", "batch_hash", "args_hash"] {
        if !is_hex64(&o[k]) {
            return Err(format!("the approval's {k} is 64 lowercase hex"));
        }
    }
    if !o["project"].as_str().is_some_and(valid_project_id) || !matches!(o["env"].as_str(), Some("test" | "live")) {
        return Err("the approval names a project and an env (test or live)".into());
    }
    if !o["agent"].as_str().is_some_and(valid_agent_name) || !tool_ok(&o["tool"]) {
        return Err("the approval names an agent and a tool".into());
    }
    if !matches!(o["decision"].as_str(), Some("approve" | "reject")) {
        return Err("the approval's decision is approve or reject".into());
    }
    if !by_ok(&o["by"]) {
        return Err("the approval's by is {person: usr_<id>, role: owner, admin or developer}".into());
    }
    if !time_ok(&o["time"]) {
        return Err("the approval's time is a protocol time".into());
    }
    Ok(())
}

/// Whether an identity statement follows §12.5 field by field: `{user_id, email, project,
/// issued_at}`.
pub fn validate_identity(s: &Value) -> Result<(), String> {
    let o = s.as_object().ok_or("an identity statement is an object")?;
    exact(
        o,
        &["user_id", "email", "project", "issued_at"],
        "the identity statement",
    )?;
    if !by_ok(&json!({"person": o["user_id"], "role": "admin"})) {
        return Err("the identity statement's user_id is usr_ and a decimal number".into());
    }
    let email_ok = o["email"].as_str().is_some_and(|e| {
        let n = e.chars().count();
        (3..=254).contains(&n)
            && e.split('@').count() == 2
            && !e.starts_with('@')
            && !e.ends_with('@')
            && !e.chars().any(|c| c.is_control() || c == ' ')
    });
    if !email_ok {
        return Err("the identity statement's email is an email address".into());
    }
    if !o["project"].as_str().is_some_and(valid_project_id) {
        return Err("the identity statement names a project".into());
    }
    if !time_ok(&o["issued_at"]) {
        return Err("the identity statement's issued_at is a protocol time".into());
    }
    Ok(())
}

/// Whether a stop record follows §12.3 field by field.
pub fn validate_stop(s: &Value) -> Result<(), String> {
    let o = s.as_object().ok_or("a stop record is an object")?;
    exact(
        o,
        &["v", "project", "env", "seq", "prev", "agent", "stop", "by", "time"],
        "the stop record",
    )?;
    if safe_int(&o["v"]) != Some(1) {
        return Err("the stop record's v must be 1".into());
    }
    if !o["project"].as_str().is_some_and(valid_project_id) || !matches!(o["env"].as_str(), Some("test" | "live")) {
        return Err("the stop record names a project and an env (test or live)".into());
    }
    let seq = safe_int(&o["seq"])
        .filter(|s| *s >= 1)
        .ok_or("the stop record's seq is 1 or more")?;
    match (&o["prev"], seq) {
        (Value::Null, 1) => {}
        (p, s) if s > 1 && is_hex64(p) => {}
        _ => return Err("the stop record's prev is the stop_hash of seq - 1, null exactly when seq is 1".into()),
    }
    if !(o["agent"].is_null() || o["agent"].as_str().is_some_and(valid_agent_name)) {
        return Err("the stop record's agent is null (the project) or an agent name".into());
    }
    if !o["stop"].is_boolean() {
        return Err("the stop record's stop is true or false".into());
    }
    if !by_ok(&o["by"]) {
        return Err("the stop record's by is {person: usr_<id>, role: owner, admin or developer}".into());
    }
    if o["stop"] == false && !matches!(o["by"]["role"].as_str(), Some("owner" | "admin")) {
        return Err("only an admin or owner lifts a stop".into());
    }
    if !time_ok(&o["time"]) {
        return Err("the stop record's time is a protocol time".into());
    }
    Ok(())
}

/// The check receipt the witness writes for a decision it allowed (§12.1). `envelope` is the
/// record's envelope, `key_id` its signing key, `issued` the ruling's `server_time` (or the
/// approval's `time`), `approval` the `approval_hash` of an approved hold.
#[allow(clippy::too_many_arguments)]
pub fn check_receipt(
    envelope: &Value,
    key_id: &str,
    record_hash: &str,
    batch_hash: &str,
    args_hash: &str,
    issued: &str,
    approval: Option<&str>,
) -> crate::Result<Value> {
    let at = time::parse(issued)?;
    let c = &envelope["checks"];
    Ok(json!({
        "v": 1,
        "record_hash": record_hash,
        "batch_hash": batch_hash,
        "project": envelope["project"],
        "env": envelope["env"],
        "agent": envelope["agent"],
        "key_id": key_id,
        "tool": envelope["name"],
        "args_hash": args_hash,
        "disclosed": c["disclosed"].as_array().cloned().unwrap_or_default(),
        "disclosed_hash": c["disclosed_hash"],
        "issued": issued,
        "expires": time::format(at + CHECK_RECEIPT_MS),
        "approval": approval,
    }))
}

/// What the tool side knows when it checks a receipt (§12.1).
pub struct ToolSide<'a> {
    /// The tool side's own project and env: from its API key, or given to it. A receipt for
    /// another project or env is refused (`other_project`), whatever else it says.
    pub project: &'a str,
    pub env: &'a str,
    /// The declared name (§2.6) of the tool being called.
    pub tool: &'a str,
    /// The arguments the tool is about to run with, as the client recorded them (`input`).
    pub arguments: &'a Value,
    /// The agents that may call the tool, when the tool side names them.
    pub agents: Option<&'a [String]>,
    /// The tool side's clock, in ms since the epoch.
    pub now_ms: i64,
    /// The service keys it pins and the revoked ids among them.
    pub keys: &'a [KeyEntry],
    pub revoked: &'a [String],
}

/// Check a receipt the tool was handed (§12.1): `None` when the call may run, else the reason it
/// is refused. `seen(record_hash)` says whether the tool side already accepted a receipt for that
/// record; the caller marks it used only after this returns `None`.
pub fn verify_receipt(pass: Option<&Value>, side: &ToolSide, seen: &dyn Fn(&str) -> bool) -> Option<&'static str> {
    let Some(pass) = pass else { return Some("missing") };
    let Some(p) = pass.as_object() else {
        return Some("malformed");
    };
    if exact(
        p,
        &[
            "check_receipt",
            "check_receipt_sig",
            "service_key_id",
            "args_salt",
            "disclosed_salt",
        ],
        "the receipt",
    )
    .is_err()
    {
        return Some("malformed");
    }
    let r = &p["check_receipt"];
    if validate_check_receipt(r).is_err()
        || !p["check_receipt_sig"].is_string()
        || !p["service_key_id"].is_string()
        || !salt_ok(&p["args_salt"])
        || !(if r["disclosed_hash"].is_null() {
            p["disclosed_salt"].is_null()
        } else {
            salt_ok(&p["disclosed_salt"])
        })
    {
        return Some("malformed");
    }
    let Ok(h) = crate::hash::hash_json(r) else {
        return Some("malformed");
    };
    let issued = r["issued"].as_str().unwrap_or_default();
    if crate::keyset::key_problem(
        side.keys,
        side.revoked,
        p["service_key_id"].as_str().unwrap_or_default(),
        issued,
        Domain::CheckReceipt,
        &h,
        p["check_receipt_sig"].as_str().unwrap_or_default(),
    )
    .is_some()
    {
        return Some("not_signed");
    }
    if r["project"].as_str() != Some(side.project) || r["env"].as_str() != Some(side.env) {
        return Some("other_project");
    }
    if r["tool"].as_str() != Some(side.tool) {
        return Some("other_tool");
    }
    if let Some(agents) = side.agents {
        if !agents.iter().any(|a| r["agent"].as_str() == Some(a.as_str())) {
            return Some("other_agent");
        }
    }
    let args_ok = args_hash(p["args_salt"].as_str().unwrap_or_default(), side.arguments)
        .is_ok_and(|a| r["args_hash"].as_str() == Some(a.hex().as_str()));
    let disclosed_ok = r["disclosed_hash"].is_null() || {
        let ptrs: Vec<&str> = r["disclosed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let d = disclosed_of(side.arguments, &ptrs);
        super::disclosed_hash(&d, p["disclosed_salt"].as_str().unwrap_or_default())
            .is_ok_and(|x| r["disclosed_hash"].as_str() == Some(x.hex().as_str()))
    };
    if !args_ok || !disclosed_ok {
        return Some("other_arguments");
    }
    let (i, e) = (
        time::parse(issued).unwrap_or(i64::MAX),
        time::parse(r["expires"].as_str().unwrap_or_default()).unwrap_or(0),
    );
    if side.now_ms >= e || side.now_ms < i - MAX_CLOCK_SKEW_MS {
        return Some("expired");
    }
    if seen(r["record_hash"].as_str().unwrap_or_default()) {
        return Some("reused");
    }
    None
}

/// The sentence a tool side gives with a refusal (§12.1): the reason, and that the tool runs only
/// through signafAIde in strict mode with the witness reachable.
pub fn refusal_message(tool: &str, reason: &str) -> String {
    let why = match reason {
        "missing" => "the call came without a check receipt (a call with no ruling has none: a strict tool under fail: open whose witness did not answer in time, test mode, or no API key)",
        "malformed" => "its check receipt is malformed",
        "not_signed" => "its check receipt is not signed by a service key of the witness",
        "other_project" => "its check receipt is for another project or env than this tool serves",
        "other_tool" => "its check receipt is for another tool",
        "other_agent" => "its check receipt is for an agent this tool does not accept",
        "other_arguments" => "its check receipt is for other arguments than the call has",
        "expired" => "its check receipt has expired (a receipt lets its call run for 5 minutes)",
        "reused" => "its check receipt was already used (a receipt lets one call run)",
        _ => "its check receipt was refused",
    };
    format!(
        "{tool} did not run: {why}. This tool runs only when it is called through signafAIde in strict mode, with the witness reachable, which hands it a receipt for each allowed call."
    )
}
