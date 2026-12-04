//! A hostile tool definition, in each place the verifier reads one: a tool's fingerprints from its
//! name, description and input schema (§11.1), a rule set with reviewed definitions (§12.4), and a
//! record's checks envelope, which carries the tool findings (§8).
#![no_main]

use libfuzzer_sys::fuzz_target;
use signafaide_core::checks::{envelope, rules::RuleSet, strip_schema, tool_fingerprints};
use signafaide_core::model::Kind;

fuzz_target!(|data: &[u8]| {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let name = v["name"].as_str().unwrap_or("tool");
    let description = v["description"].as_str().unwrap_or("");
    let schema = v.get("inputSchema").or_else(|| v.get("input_schema")).unwrap_or(&v);
    let _ = strip_schema(schema);
    let _ = tool_fingerprints(name, description, schema, v.get("serverInfo"));
    let _ = RuleSet::parse(&v);
    let _ = RuleSet::parse_local(&v);
    let checks = v.get("checks").unwrap_or(&v);
    for kind in [Kind::Decision, Kind::Outcome, Kind::Note] {
        let _ = envelope::validate(kind, name, checks);
    }
});
