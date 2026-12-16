//! Deterministic test vectors (`spec/vectors.json`) shared by every implementation.
//! Keys come from fixed seeds and every time is fixed, so the output is byte-for-byte stable.

use crate::bitcoin::{mine_header, BlockHeader};
use crate::merkle::Tree;
use crate::ots::{Attestation, DetachedFile, Op, Timestamp};
use crate::sign::{Domain, Keypair};
use crate::verify::{self, Options, CHECKS};
use crate::*;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The tool-call checks vectors (`vectors.json` `checks`).
#[path = "vectors_checks.rs"]
pub mod checks_vectors;
use checks_vectors::PackTamper;

pub const PROJECT: &str = "prj_01JCZQ8Z5X3V7N2M4K6H8G0F1D";
pub const AGENT: &str = "agent-a";
const AGENT_KEY_FROM: &str = "2026-11-13T09:00:00.000Z";
const SERVICE_KEY_FROM: &str = "2026-11-01T00:00:00.000Z";
const CALENDAR: &str = "https://a.pool.opentimestamps.org";

fn seed(start: u8) -> [u8; 32] {
    std::array::from_fn(|i| start + i as u8)
}

/// Agent key: seed bytes 0x00..0x1f.
pub fn agent_key() -> Keypair {
    Keypair::from_seed(&seed(0x00))
}

/// Service key: seed bytes 0x20..0x3f.
pub fn service_key() -> Keypair {
    Keypair::from_seed(&seed(0x20))
}

/// An unrelated key used to forge signatures: seed bytes 0x40..0x5f.
pub fn other_key() -> Keypair {
    Keypair::from_seed(&seed(0x40))
}

/// Spec 1.2: a hybrid agent key, Ed25519 seed bytes 0x60..0x7f and ML-DSA-65 seed 0x80..0x9f.
pub fn hybrid_agent_key() -> Keypair {
    Keypair::from_seeds(&seed(0x60), &seed(0x80))
}

/// Spec 1.2: a hybrid service key, Ed25519 seed bytes 0xa0..0xbf and ML-DSA-65 seed 0xc0..0xdf.
pub fn hybrid_service_key() -> Keypair {
    Keypair::from_seeds(&seed(0xa0), &seed(0xc0))
}

/// The hybrid service key's entry, its ML-DSA-65 half attached (a keys document lists it in `pq_keys`).
pub fn hybrid_service_key_entry() -> KeyEntry {
    let k = hybrid_service_key();
    KeyEntry {
        key_id: k.key_id(),
        public_key: k.public_key_b64(),
        valid_from: SERVICE_KEY_FROM.into(),
        valid_to: None,
        pq_public_key: k.pq_public_key_b64(),
    }
}

/// The keys document of a witness whose key is hybrid (§5, 1.2).
pub fn hybrid_keys_document() -> Value {
    let e = hybrid_service_key_entry();
    json!(KeysDocument {
        keys: vec![e.clone()],
        revoked: vec![],
        pq_keys: pq_keys_of(&[e]),
    })
}

/// The customer's manifest when the agent's key is hybrid (`signafaide-agent-keys/2`).
pub fn hybrid_agent_keys_document() -> AgentKeysDocument {
    AgentKeysDocument {
        format: AGENT_KEYS_FORMAT_2.into(),
        keys: vec![agent_key_entry(AGENT, &hybrid_agent_key(), AGENT_KEY_FROM, None)],
    }
}

/// When the rotated fixture's classical agent key was retired and its hybrid key began.
pub const ROTATED_AT: &str = "2026-11-13T10:00:02.000Z";

/// The manifest of the rotated fixture: the classical key until `ROTATED_AT`, then the hybrid one.
pub fn rotated_agent_keys_document() -> AgentKeysDocument {
    AgentKeysDocument {
        format: AGENT_KEYS_FORMAT_2.into(),
        keys: vec![
            agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, Some(ROTATED_AT)),
            agent_key_entry(AGENT, &hybrid_agent_key(), ROTATED_AT, None),
        ],
    }
}

/// drand quicknet round 33920212, published at 2026-11-13T10:00:00.000Z (the vectors' time).
pub fn drand_vector_round() -> Drand {
    let signature = "b09e838e2d800efdb10a24554d8223c2c5103c5f6a7c87e6b37734487b1d1fd3191f99e64d2d0dc4fc00867118df261b";
    Drand {
        chain: drand::QUICKNET_CHAIN.into(),
        round: 33_920_212,
        randomness: sha256(&hex::decode(signature).unwrap()).hex(),
        signature: signature.into(),
    }
}

/// drand quicknet round 123 (public, verifiable offline).
pub fn drand_round_123() -> Drand {
    let signature = "b75c69d0b72a5d906e854e808ba7e2accb1542ac355ae486d591aa9d43765482e26cd02df835d3546d23c4b13e0dfc92";
    Drand {
        chain: drand::QUICKNET_CHAIN.into(),
        round: 123,
        randomness: sha256(&hex::decode(signature).unwrap()).hex(),
        signature: signature.into(),
    }
}

pub fn service_key_entry() -> KeyEntry {
    let k = service_key();
    KeyEntry {
        key_id: k.key_id(),
        public_key: k.public_key_b64(),
        valid_from: SERVICE_KEY_FROM.into(),
        valid_to: None,
        pq_public_key: None,
    }
}

/// A self-signed agent-key manifest entry (§2.5).
pub fn agent_key_entry(agent: &str, k: &Keypair, valid_from: &str, valid_to: Option<&str>) -> AgentKeyEntry {
    let mut e = AgentKeyEntry {
        agent: agent.into(),
        key_id: k.key_id(),
        public_key: k.public_key_b64(),
        valid_from: valid_from.into(),
        valid_to: valid_to.map(String::from),
        sig: String::new(),
        pq_public_key: k.pq_public_key_b64(),
    };
    e.sig = k.sign(Domain::AgentKey, &e.signed_hash().unwrap());
    e
}

/// The customer's manifest for the vectors' agent: `signafaide keys export`.
pub fn agent_keys_document() -> AgentKeysDocument {
    AgentKeysDocument {
        format: AGENT_KEYS_FORMAT.into(),
        keys: vec![agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, None)],
    }
}

/// A head signed by the vectors' service key.
pub fn signed_head(agent: &str, seq: u64, record_hash: Hash, server_time: &str) -> SignedHead {
    let head = Head {
        project: PROJECT.into(),
        env: Env::Live,
        agent: agent.into(),
        seq,
        record_hash,
        server_time: server_time.into(),
    };
    let head_sig = service_key().sign(Domain::Head, &head.hash().unwrap());
    SignedHead { head, head_sig }
}

/// The Merkle root (header byte order) a synthetic confirmed proof commits to.
pub fn confirmed_block_root(digest: &Hash) -> [u8; 32] {
    let m1 = Op::Prepend(vec![0x11; 32]).apply(&digest.0).unwrap();
    Op::Sha256.apply(&m1).unwrap().try_into().unwrap()
}

/// The Merkle root a synthetic confirmed proof commits to, as an explorer shows it.
pub fn confirmed_block_root_display(digest: &Hash) -> String {
    let mut m2 = confirmed_block_root(digest);
    m2.reverse();
    hex::encode(m2)
}

/// A block header holding `root`, with valid (regtest-easy) proof of work, as an explorer serves it.
pub fn header_json(root: &[u8; 32]) -> Value {
    let h = mine_header(root, 1_763_028_000);
    json!({"hash": h.hash, "header": hex::encode(&h.header)})
}

/// A header holding `root` whose hash does not meet the target its nBits claims.
pub fn header_without_work_json(root: &[u8; 32]) -> Value {
    let mut h: BlockHeader = mine_header(root, 1_763_028_000);
    for nonce in 0u32.. {
        h.header[76..80].copy_from_slice(&nonce.to_le_bytes());
        let mut id = sha256(&sha256(&h.header).0).0;
        id.reverse();
        if id[0] >= 0x80 {
            return json!({"hash": hex::encode(id), "header": hex::encode(&h.header)});
        }
    }
    unreachable!()
}

/// Sign a pack's export statement with the vectors' service key (§7): what the service does
/// when it builds a pack, and what a holder of the pack cannot do.
pub fn sign_export(pack: &mut Value) {
    sign_export_with(pack, &service_key());
}

/// `sign_export` with another service key (the hybrid fixtures, 1.2).
pub fn sign_export_with(pack: &mut Value, sk: &Keypair) {
    pack["export_sig"] = json!("");
    let p: Pack = from_value(pack).unwrap();
    let h = p.statement().unwrap().hash().unwrap();
    pack["export_sig"] = json!(sk.sign(Domain::Export, &h));
}

/// A proof with more attestations than `ots::MAX_NODES` allows (a memory bomb in miniature).
pub fn oversized_ots(digest: &Hash) -> Vec<u8> {
    let leaf = |i: usize| Attestation::Pending {
        uri: format!("https://c{i}.example"),
    };
    let ts = Timestamp {
        msg: digest.0.to_vec(),
        attestations: (0..=crate::ots::MAX_NODES).map(leaf).collect(),
        ops: vec![],
    };
    DetachedFile {
        digest: digest.0,
        timestamp: ts,
    }
    .serialize()
}

/// A pending OTS proof: digest → append(nonce) → sha256 → pending calendar attestation.
pub fn pending_ots(digest: &Hash) -> Vec<u8> {
    let nonce: Vec<u8> = (0xa0..0xb0).collect();
    let m1 = Op::Append(nonce.clone()).apply(&digest.0).unwrap();
    let m2 = Op::Sha256.apply(&m1).unwrap();
    let leaf = Timestamp {
        msg: m2,
        attestations: vec![Attestation::Pending { uri: CALENDAR.into() }],
        ops: vec![],
    };
    let mid = Timestamp {
        msg: m1,
        attestations: vec![],
        ops: vec![(Op::Sha256, leaf)],
    };
    let ts = Timestamp {
        msg: digest.0.to_vec(),
        attestations: vec![],
        ops: vec![(Op::Append(nonce), mid)],
    };
    DetachedFile {
        digest: digest.0,
        timestamp: ts,
    }
    .serialize()
}

/// A synthetic confirmed proof (structure only: the Bitcoin attestation is invented).
pub fn confirmed_ots(digest: &Hash, height: u64) -> Vec<u8> {
    let m1 = Op::Prepend(vec![0x11; 32]).apply(&digest.0).unwrap();
    let m2 = Op::Sha256.apply(&m1).unwrap();
    let leaf = Timestamp {
        msg: m2,
        attestations: vec![Attestation::Bitcoin { height }],
        ops: vec![],
    };
    let mid = Timestamp {
        msg: m1,
        attestations: vec![],
        ops: vec![(Op::Sha256, leaf)],
    };
    let ts = Timestamp {
        msg: digest.0.to_vec(),
        attestations: vec![],
        ops: vec![(Op::Prepend(vec![0x11; 32]), mid)],
    };
    DetachedFile {
        digest: digest.0,
        timestamp: ts,
    }
    .serialize()
}

/// A tamper applied while the pack is built, re-signing everything downstream so only
/// the targeted check fails.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Build {
    Valid,
    ForkedPrev,
    ForkedBatchPrev,
    WrongDrandRound,
    OtsForOtherDigest,
    /// Seq 3 is signed with a time before seq 2's.
    TimeBackwards,
    /// Seq 4 is dated 5 minutes after its batch's server_time.
    TimeAfterBatch,
    /// Batch 2's server_time is before batch 1's.
    BatchTimeBackwards,
    /// Batch 1's server_time is before its drand round was published.
    BatchBeforeRound,
    /// The anchor is dated before batch 2, which it covers.
    AnchorBeforeBatch,
    /// The anchor's proof is a (synthetic) confirmed one.
    Confirmed,
    /// Seq 4 belongs to a second agent, `agent-b` (its seq 1).
    TwoAgents,
    /// Batch 1 claims a drand round far beyond any protocol time.
    HugeRound,
    /// Seq 3 is an instance-start note (§8): a new instance continued after seq 2.
    InstanceStart,
    /// Seq 2 is an instance-stop note and seq 3 the next instance's start note: a clean restart.
    CleanRestart,
    /// Spec 1.2: the agent and the service sign with hybrid keys (Ed25519 and ML-DSA-65).
    Hybrid,
    /// Spec 1.2: the service key is hybrid; the agent's classical key signs seq 1 to 3 and was
    /// rotated at `ROTATED_AT` to a hybrid key, which signs seq 4.
    Rotated,
}

pub struct Fixture {
    pub records: Vec<(SignedRecord, Hash)>,
    pub receipts: Vec<Receipt>,
    pub batches: Vec<(Batch, Hash, String)>,
    pub anchor: PackAnchor,
    pub pack: Value,
}

/// Record `i`'s content salt: the first 16 bytes of sha256("salt-<i>"), as 32 hex characters.
pub fn sample_salt(i: usize) -> String {
    hex::encode(&sha256(format!("salt-{i}").as_bytes()).0[..16])
}

/// One record of a fixture: (kind, name, time, content, whether the content is stored).
type Sample = (Kind, String, String, Value, bool);

fn sample_contents() -> Vec<Sample> {
    let s = |kind: Kind, name: &str, time: &str, content: Value, store: bool| {
        (kind, name.to_string(), time.to_string(), content, store)
    };
    vec![
        s(
            Kind::Decision,
            "approve_payout",
            "2026-11-13T10:00:00.000Z",
            json!({"input": {"invoice": "INV-1001", "amount": 1250.5}, "output": {"approved": true},
                   "model": "model-x", "reason": "Within the approval limit.",
                   "meta": {"tags": ["finance", "\u{e9}t\u{e9}", "\u{1F600}"], "ratio": 0.1, "big": 1e21, "zero": -0.0}}),
            true,
        ),
        s(
            Kind::Outcome,
            "approve_payout",
            "2026-11-13T10:00:00.500Z",
            json!({"output": {"paid": true, "amount": 1250.5}}),
            true,
        ),
        s(
            Kind::Note,
            "nightly_summary",
            "2026-11-13T10:00:01.000Z",
            json!({"text": "line1\nline2\t\"quoted\" \\ \u{1f}"}),
            false,
        ),
        s(
            Kind::Decision,
            "reject_refund",
            "2026-11-13T10:04:59.000Z",
            json!({"input": {"order": "A-9"}, "output": {"refund": false}}),
            false,
        ),
    ]
}

/// The records of a tool-coverage vector (§2.6), from (kind, name): hash-only, one second apart
/// from 10:00:00. A tool note is named for `name` as a declaration holds it.
fn coverage_contents(items: &[(Kind, &str)]) -> Vec<Sample> {
    let tools = items
        .iter()
        .filter(|(k, n)| matches!(coverage::tool_note(*k, n), Some(coverage::ToolNote::Tool { .. })))
        .count();
    items
        .iter()
        .enumerate()
        .map(|(i, (kind, name))| {
            let content = match (kind, coverage::tool_note(*kind, name)) {
                (_, Some(coverage::ToolNote::Header)) => json!({"source": "declared", "tools": tools}),
                (_, Some(coverage::ToolNote::Tool { name, recorded })) => json!({"tool": name, "recorded": recorded}),
                (Kind::Outcome, _) => json!({"output": {"done": true}}),
                _ => json!({"input": {"order": format!("A-{i}")}}),
            };
            (
                *kind,
                name.to_string(),
                format!("2026-11-13T10:00:{i:02}.000Z"),
                content,
                false,
            )
        })
        .collect()
}

fn build(mode: Build) -> Fixture {
    build_with(mode, sample_contents())
}

/// A pack of `contents`: the first three records in batch 1, the rest in batch 2. An outcome
/// refers to the decision before it.
fn build_with(mode: Build, contents: Vec<Sample>) -> Fixture {
    let hybrid = matches!(mode, Build::Hybrid | Build::Rotated);
    let sk = if hybrid { hybrid_service_key() } else { service_key() };
    let sk_entry = if hybrid {
        hybrid_service_key_entry()
    } else {
        service_key_entry()
    };
    let ak_for = |i: usize| match mode {
        Build::Hybrid => hybrid_agent_key(),
        Build::Rotated if i >= 3 => hybrid_agent_key(),
        _ => agent_key(),
    };
    let ak = ak_for(0);
    let mut records: Vec<(SignedRecord, Hash)> = Vec::new();
    let mut prev = None;
    let mut decision: Option<Hash> = None;
    for (i, (mut kind, name, time, mut content, store)) in contents.into_iter().enumerate() {
        let name = if matches!(mode, Build::InstanceStart | Build::CleanRestart) && i == 2 {
            let unsent = if mode == Build::CleanRestart { "none" } else { "unknown" };
            content = json!({"continues_after_seq": 2, "continues_after": records[1].1, "earlier_unsent": unsent});
            INSTANCE_START.to_string()
        } else if mode == Build::CleanRestart && i == 1 {
            kind = Kind::Note;
            content = json!({"stopped_after_seq": 1, "stopped_after": records[0].1, "outbox": "empty"});
            INSTANCE_STOP.to_string()
        } else {
            name
        };
        let time = match (mode, i) {
            (Build::TimeBackwards, 2) => "2026-11-13T10:00:00.200Z".to_string(),
            (Build::TimeAfterBatch, 3) => "2026-11-13T10:10:00.001Z".to_string(),
            _ => time,
        };
        let second = mode == Build::TwoAgents && i == 3;
        let mut envelope = Envelope {
            v: 1,
            kind,
            project: PROJECT.into(),
            env: Env::Live,
            agent: if second { "agent-b".into() } else { AGENT.into() },
            seq: if second { 1 } else { i as u64 + 1 },
            prev: if second { None } else { prev },
            time,
            name,
            content_hash: content_hash(&content, &sample_salt(i)).unwrap(),
            reference: if kind == Kind::Outcome { decision } else { None },
            checks: None,
        };
        if mode == Build::ForkedPrev && i == 3 {
            envelope.prev = Some(sha256(b"forged prev"));
        }
        let hash = envelope.record_hash().unwrap();
        let ak = ak_for(i);
        let sig = ak.sign(Domain::Record, &hash);
        records.push((
            SignedRecord {
                envelope,
                key_id: ak.key_id(),
                sig,
                content: store.then_some(content),
                salt: store.then(|| sample_salt(i)),
                disclosed: None,
                disclosed_salt: None,
            },
            hash,
        ));
        if kind == Kind::Decision {
            decision = Some(hash);
        }
        prev = Some(hash);
    }

    let groups: [(std::ops::Range<usize>, &str, Option<Drand>); 2] = [
        (
            0..3,
            if mode == Build::BatchBeforeRound {
                "2026-11-13T09:59:59.000Z"
            } else {
                "2026-11-13T10:00:01.250Z"
            },
            Some(drand_vector_round()),
        ),
        (
            3..records.len(),
            if mode == Build::BatchTimeBackwards {
                "2026-11-13T10:00:01.000Z"
            } else {
                "2026-11-13T10:05:00.000Z"
            },
            None,
        ),
    ];
    let (mut batches, mut receipts) = (Vec::new(), Vec::new());
    let mut prev_batch: Option<Hash> = None;
    for (seq, (range, server_time, mut drand)) in groups.into_iter().enumerate() {
        let seq = seq as u64 + 1;
        let hashes: Vec<Hash> = records[range.clone()].iter().map(|r| r.1).collect();
        let tree = Tree::new(&hashes).unwrap();
        if let Some(d) = drand.as_mut() {
            match mode {
                Build::WrongDrandRound => d.round = 124,
                Build::HugeRound => d.round = 4_000_000_000_000_000,
                _ => {}
            }
        }
        let mut batch = Batch {
            v: 1,
            project: PROJECT.into(),
            env: Env::Live,
            seq,
            prev: prev_batch,
            root: tree.root(),
            size: hashes.len() as u64,
            server_time: server_time.into(),
            drand,
        };
        if mode == Build::ForkedBatchPrev && seq == 2 {
            batch.prev = Some(sha256(b"forged batch"));
        }
        let bh = batch.hash().unwrap();
        let bsig = sk.sign(Domain::Batch, &bh);
        let last = &records[range.end - 1];
        let head = Head {
            project: PROJECT.into(),
            env: Env::Live,
            agent: last.0.envelope.agent.clone(),
            seq: last.0.envelope.seq,
            record_hash: last.1,
            server_time: server_time.into(),
        };
        let head_sig = sk.sign(Domain::Head, &head.hash().unwrap());
        for (i, h) in hashes.iter().enumerate() {
            receipts.push(Receipt {
                record_hash: *h,
                index: i as u64,
                proof: tree.path(i),
                batch: batch.clone(),
                batch_hash: bh,
                batch_sig: bsig.clone(),
                service_key_id: sk.key_id(),
                head: head.clone(),
                head_sig: head_sig.clone(),
                ruling: None,
                ruling_sig: None,
                ruling_error: None,
                approval: None,
                approval_sig: None,
            });
        }
        batches.push((batch, bh, bsig));
        prev_batch = Some(bh);
    }

    let batch_hashes: Vec<Hash> = batches.iter().map(|b| b.1).collect();
    let tree = Tree::new(&batch_hashes).unwrap();
    let created = if mode == Build::AnchorBeforeBatch {
        "2026-11-13T10:04:00.000Z"
    } else {
        "2026-11-13T11:00:00.000Z"
    };
    let confirmed = mode == Build::Confirmed;
    let mut anchor = Anchor {
        v: 1,
        seq: 1,
        prev: None,
        root: tree.root(),
        size: batch_hashes.len() as u64,
        created: created.into(),
        keys_hash: service_keys_hash(std::slice::from_ref(&sk_entry), time::parse(created).unwrap()).unwrap(),
        ots: String::new(),
        status: if confirmed {
            AnchorStatus::Confirmed
        } else {
            AnchorStatus::Pending
        },
        bitcoin_block: confirmed.then_some(900_000),
        tsa: None,
    };
    // The public timestamp covers the anchor hash (§4), so it fixes keys_hash and created too.
    let anchor_hash = anchor.hash().unwrap();
    let ots_digest = if mode == Build::OtsForOtherDigest {
        tree.root()
    } else {
        anchor_hash
    };
    anchor.ots = STANDARD.encode(if confirmed {
        confirmed_ots(&ots_digest, 900_000)
    } else {
        pending_ots(&ots_digest)
    });
    let anchor_sig = sk.sign(Domain::Anchor, &anchor_hash);
    let paths: BTreeMap<Hash, AnchorPath> = batch_hashes
        .iter()
        .enumerate()
        .map(|(i, h)| {
            (
                *h,
                AnchorPath {
                    index: i as u64,
                    path: tree.path(i),
                },
            )
        })
        .collect();
    let anchor = PackAnchor {
        anchor,
        anchor_sig,
        paths,
    };

    let pack_records: Vec<Value> = records
        .iter()
        .zip(&receipts)
        .map(|((r, _), rc)| {
            serde_json::to_value(PackRecord {
                envelope: r.envelope.clone(),
                key_id: r.key_id.clone(),
                sig: r.sig.clone(),
                content: r.content.clone(),
                salt: r.salt.clone(),
                disclosed: r.disclosed.clone(),
                disclosed_salt: r.disclosed_salt.clone(),
                receipt: rc.clone(),
            })
            .unwrap()
        })
        .collect();
    let agents: &[&str] = if mode == Build::TwoAgents {
        &[AGENT, "agent-b"]
    } else {
        &[AGENT]
    };
    let heads = if mode == Build::TwoAgents {
        vec![&receipts[2], &receipts[3]]
    } else {
        vec![receipts.last().unwrap()]
    };
    let agent_key_of = |a: &str, k: &Keypair, from: &str, to: Option<&str>| AgentKey {
        agent: a.into(),
        key_id: k.key_id(),
        public_key: k.public_key_b64(),
        valid_from: from.into(),
        valid_to: to.map(String::from),
        pq_public_key: k.pq_public_key_b64(),
    };
    let agent_keys: Vec<AgentKey> = if mode == Build::Rotated {
        vec![
            agent_key_of(AGENT, &agent_key(), AGENT_KEY_FROM, Some(ROTATED_AT)),
            agent_key_of(AGENT, &hybrid_agent_key(), ROTATED_AT, None),
        ]
    } else {
        agents
            .iter()
            .map(|a| agent_key_of(a, &ak, AGENT_KEY_FROM, None))
            .collect()
    };
    let mut pack = serde_json::to_value(Pack {
        format: if hybrid { PACK_FORMAT_2 } else { PACK_FORMAT }.into(),
        generated: "2026-11-13T12:00:00.000Z".into(),
        project: PROJECT.into(),
        project_name: None,
        env: Env::Live,
        service_keys: vec![sk_entry.clone()],
        service_pq_keys: Some(pq_keys_of(std::slice::from_ref(&sk_entry))).filter(|k| !k.is_empty()),
        agent_keys,
        filter: PackFilter::default(),
        heads: heads
            .iter()
            .map(|rc| SignedHead {
                head: rc.head.clone(),
                head_sig: rc.head_sig.clone(),
            })
            .collect(),
        batches: None,
        receipt_heads: None,
        records: pack_records,
        anchors: vec![serde_json::to_value(&anchor).unwrap()],
        rule_sets: None,
        local_rules: None,
        stops: None,
        identities: None,
        export_sig: String::new(),
    })
    .unwrap();
    // 1.2: a `/2` pack holds each batch and receipt head once (§7); a `/1` is left as it is.
    compact_pack(&mut pack).unwrap();
    sign_export_with(&mut pack, &sk);
    Fixture {
        records,
        receipts,
        batches,
        anchor,
        pack,
    }
}

pub fn valid_fixture() -> Fixture {
    build(Build::Valid)
}

/// Inputs for a tampered pack or a variant besides the pack: the default is the vectors'
/// `keys_document`, `agent_keys_document`, no head file and offline Bitcoin.
#[derive(Default)]
pub struct Inputs {
    pub keys: Option<Value>,
    /// `Some(Value::Null)`: no agent keys at all (NOT INDEPENDENT).
    pub agent_keys: Option<Value>,
    pub trust_embedded_agent_keys: bool,
    pub head: Option<Value>,
    /// height -> `{hash, header}` as an explorer serves them.
    pub bitcoin: Option<Value>,
    /// The service checks its own pack with its own key registry.
    pub by_service: bool,
    /// The service keys came over plain http from a local address.
    pub service_keys_plain_http: bool,
    /// Service keys from the pack (`--trust-embedded-keys`): no `keys` is used.
    pub trust_embedded_keys: bool,
    /// Revoked ids applied besides the keys document's (a release's pinned revocations, §7).
    pub revoked: Option<Vec<String>>,
    /// Spec 1.4: the RFC 3161 trust anchors (`--tsa-roots`), each a DER certificate in standard base64.
    pub tsa_roots: Option<Vec<String>>,
}

impl Inputs {
    pub fn to_json(&self, into: &mut Value) {
        for (k, v) in [
            ("keys", &self.keys),
            ("agent_keys", &self.agent_keys),
            ("head", &self.head),
            ("bitcoin", &self.bitcoin),
            ("revoked", &self.revoked.as_ref().map(|r| json!(r))),
            ("tsa_roots", &self.tsa_roots.as_ref().map(|r| json!(r))),
        ] {
            if let Some(v) = v {
                into[k] = v.clone();
            }
        }
        for (k, on) in [
            ("trust_embedded_agent_keys", self.trust_embedded_agent_keys),
            ("by_service", self.by_service),
            ("service_keys_plain_http", self.service_keys_plain_http),
            ("trust_embedded_keys", self.trust_embedded_keys),
        ] {
            if on {
                into[k] = json!(true);
            }
        }
    }

    /// Verifier options from a vector entry (`keys`, `agent_keys`, `trust_embedded_agent_keys`, `head`, `bitcoin`).
    pub fn options(entry: &Value, defaults: &Value) -> Options {
        let flag = |k: &str| entry.get(k).and_then(Value::as_bool).unwrap_or(false);
        let mut keys: KeysDocument = from_value(entry.get("keys").unwrap_or(&defaults["keys_document"])).unwrap();
        attach_pq_keys(&mut keys.keys, &keys.pq_keys).unwrap();
        let agent_keys = match entry.get("agent_keys") {
            Some(Value::Null) => None,
            Some(v) => Some(verify::agent_keys_from_text(&v.to_string()).unwrap()),
            None => Some(verify::agent_keys_from_text(&defaults["agent_keys_document"].to_string()).unwrap()),
        };
        let bitcoin = match entry.get("bitcoin") {
            Some(Value::Object(m)) => verify::Bitcoin::Checked(
                m.iter()
                    .map(|(h, r)| {
                        (
                            h.parse().unwrap(),
                            verify::block_header_from_hex(r["hash"].as_str().unwrap(), r["header"].as_str().unwrap()),
                        )
                    })
                    .collect(),
            ),
            _ => verify::Bitcoin::Offline,
        };
        // Revoked ids: the keys document's, and any given besides (§5, §7).
        let mut revoked: Vec<String> = keys.revoked.into_iter().map(|r| r.key_id).collect();
        for id in entry.get("revoked").and_then(Value::as_array).into_iter().flatten() {
            let id = id.as_str().unwrap().to_string();
            if !revoked.contains(&id) {
                revoked.push(id);
            }
        }
        let trust_embedded_keys = flag("trust_embedded_keys");
        Options {
            service_keys: (!trust_embedded_keys).then_some(keys.keys),
            revoked_service_keys: revoked,
            trust_embedded_keys,
            agent_keys,
            trust_embedded_agent_keys: entry
                .get("trust_embedded_agent_keys")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            heads: entry
                .get("head")
                .map(|h| verify::heads_from_text(&h.to_string()).unwrap()),
            bitcoin,
            by_service: flag("by_service"),
            service_keys_plain_http: flag("service_keys_plain_http"),
            tsa_roots: entry.get("tsa_roots").and_then(Value::as_array).map(|a| {
                a.iter()
                    .map(|c| STANDARD.decode(c.as_str().unwrap()).unwrap())
                    .collect()
            }),
            ..Default::default()
        }
    }
}

fn head_file(heads: &[SignedHead]) -> Value {
    let mut agents = serde_json::Map::new();
    for h in heads {
        agents.insert(h.head.agent.clone(), serde_json::to_value(h).unwrap());
    }
    json!({PROJECT: {"live": agents}})
}

/// One tampered pack per rule: (check id, what was changed, pack, other inputs). In each, the
/// named check is the lowest-numbered one that fails.
pub fn tampered_packs() -> Vec<(&'static str, &'static str, Value, Inputs)> {
    let valid = valid_fixture().pack;
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut p = valid.clone();
        f(&mut p);
        p
    };
    let drop_seq = |seqs: &[u64]| {
        edit(&|p| {
            p["records"]
                .as_array_mut()
                .unwrap()
                .retain(|r| !seqs.contains(&r["envelope"]["seq"].as_u64().unwrap()))
        })
    };
    let other = other_key();
    let none = Inputs::default;
    let root = valid_fixture().anchor.anchor.root;
    let confirmed = build(Build::Confirmed).pack;
    let mut moved_keys = json!({"keys": [service_key_entry()]});
    moved_keys["keys"][0]["valid_from"] = json!("2020-01-01T00:00:00.000Z");
    let fx = valid_fixture();
    let newer = signed_head(AGENT, 5, sha256(b"a fifth record"), "2026-11-13T10:06:00.000Z");
    // The service re-signs the export statement: a change the service itself makes.
    let signed = |f: &dyn Fn(&mut Value)| {
        let mut p = valid.clone();
        f(&mut p);
        sign_export(&mut p);
        p
    };
    let pop = |p: &mut Value| {
        p["records"].as_array_mut().unwrap().pop();
    };
    let receipt_head = |p: &mut Value, i: usize| {
        let rc = p["records"][i]["receipt"].clone();
        p["heads"] = json!([{"head": rc["head"], "head_sig": rc["head_sig"]}]);
    };
    let final_head = SignedHead {
        head: fx.receipts[3].head.clone(),
        head_sig: fx.receipts[3].head_sig.clone(),
    };
    let two = build(Build::TwoAgents).pack;
    let two_from = {
        let mut p = two.clone();
        p["filter"]["from"] = json!("2026-11-13T09:30:00.000Z");
        sign_export(&mut p);
        p
    };
    let two_agents = || Inputs {
        agent_keys: Some(json!(AgentKeysDocument {
            format: AGENT_KEYS_FORMAT.into(),
            keys: vec![
                agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, None),
                agent_key_entry("agent-b", &agent_key(), AGENT_KEY_FROM, None)
            ],
        })),
        ..Inputs::default()
    };
    let retired_at = |t: &str| Inputs {
        agent_keys: Some(json!(AgentKeysDocument {
            format: AGENT_KEYS_FORMAT.into(),
            keys: vec![agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, Some(t))]
        })),
        ..Inputs::default()
    };
    // A second, different anchor with seq 1, over batch 1 alone, signed by the service.
    let duplicate_anchor = {
        let (_, bh, _) = &fx.batches[0];
        let tree = Tree::new(&[*bh]).unwrap();
        let created = "2026-11-13T11:30:00.000Z";
        let anchor = Anchor {
            v: 1,
            seq: 1,
            prev: None,
            root: tree.root(),
            size: 1,
            created: created.into(),
            keys_hash: service_keys_hash(&[service_key_entry()], time::parse(created).unwrap()).unwrap(),
            ots: STANDARD.encode(pending_ots(&tree.root())),
            status: AnchorStatus::Pending,
            bitcoin_block: None,
            tsa: None,
        };
        let anchor_sig = service_key().sign(Domain::Anchor, &anchor.hash().unwrap());
        serde_json::to_value(PackAnchor {
            anchor,
            anchor_sig,
            paths: [(*bh, AnchorPath { index: 0, path: vec![] })].into(),
        })
        .unwrap()
    };
    let mut out = vec![
        ("schema", "an unknown field was added to an envelope", edit(&|p| p["records"][0]["envelope"]["extra"] = json!(1)), none()),
        ("schema", "an envelope names another project", edit(&|p| p["records"][0]["envelope"]["project"] = json!("prj_01JCZQ8Z5X3V7N2M4K6H8G0F1E")), none()),
        ("record_hash", "an envelope's name was changed after signing", edit(&|p| p["records"][1]["envelope"]["name"] = json!("approve_payout_x")), none()),
        ("record_sig", "a record was re-signed with a key that is not the agent's", edit(&|p| {
            let h = Hash::from_hex(p["records"][2]["receipt"]["record_hash"].as_str().unwrap()).unwrap();
            p["records"][2]["sig"] = json!(other.sign(Domain::Record, &h));
        }), none()),
        ("record_sig", "the agent's key is not in the customer's agent keys (a key the service added)", valid.clone(), Inputs {
            agent_keys: Some(json!(AgentKeysDocument { format: AGENT_KEYS_FORMAT.into(), keys: vec![agent_key_entry(AGENT, &other, AGENT_KEY_FROM, None)] })),
            ..none()
        }),
        ("record_sig", "no independent agent keys: they would come from the pack (NOT INDEPENDENT)", valid.clone(), Inputs { agent_keys: Some(Value::Null), ..none() }),
        ("record_sig", "the key was revoked before the service received seq 4", edit(&|p| p["agent_keys"][0]["valid_to"] = json!("2026-11-13T10:04:59.500Z")), none()),
        ("chain", "the agent re-signed seq 4 with a prev that skips seq 3 (a fork)", build(Build::ForkedPrev).pack, none()),
        ("chain", "seq 3 was dropped from the middle of the chain", drop_seq(&[3]), none()),
        ("chain", "seq 1 was dropped and the export declares no from filter", drop_seq(&[1]), none()),
        ("chain", "seq 3 is dated before seq 2", build(Build::TimeBackwards).pack, none()),
        ("chain", "seq 4 is dated more than 300 s after its batch's server_time", build(Build::TimeAfterBatch).pack, none()),
        ("merkle", "a Merkle proof hash was replaced", edit(&|p| p["records"][0]["receipt"]["proof"][0] = json!(sha256(b"x").hex())), none()),
        ("batch_sig", "a batch_sig was made with a key that is not the service's", edit(&|p| {
            let h = Hash::from_hex(p["records"][3]["receipt"]["batch_hash"].as_str().unwrap()).unwrap();
            p["records"][3]["receipt"]["batch_sig"] = json!(other.sign(Domain::Batch, &h));
        }), none()),
        ("batch_chain", "the service signed batch 2 with a prev that is not batch 1", build(Build::ForkedBatchPrev).pack, none()),
        ("batch_chain", "batch 2's server_time is before batch 1's", build(Build::BatchTimeBackwards).pack, none()),
        ("head_sig", "a signed head's server_time was changed", edit(&|p| p["records"][0]["receipt"]["head"]["server_time"] = json!("2026-11-13T10:00:02.000Z")), none()),
        ("head_sig", "seq 4 was dropped from the end (the export head is seq 4)", drop_seq(&[4]), none()),
        ("head_sig", "the client's head file holds seq 5, which the pack lacks", valid.clone(), Inputs { head: Some(head_file(std::slice::from_ref(&newer))), ..none() }),
        ("drand", "batch 1 claims the next drand round with this round's signature", build(Build::WrongDrandRound).pack, none()),
        ("drand", "batch 1's server_time is before its drand round was published", build(Build::BatchBeforeRound).pack, none()),
        ("anchor", "a hash in a batch's anchor path was replaced", edit(&|p| {
            let paths = p["anchors"][0]["paths"].as_object_mut().unwrap();
            let first = paths.values_mut().next().unwrap();
            first["path"][0] = json!(sha256(b"x").hex());
        }), none()),
        ("anchor", "the service key's valid_from was moved back after the anchor (keys_hash)", valid.clone(), Inputs { keys: Some(moved_keys), ..none() }),
        ("anchor", "the anchor is dated before a batch it covers", build(Build::AnchorBeforeBatch).pack, none()),
        ("anchor", "two different signed anchors with the same seq", edit(&|p| p["anchors"].as_array_mut().unwrap().push(duplicate_anchor.clone())), none()),
        ("ots", "the OTS proof timestamps the anchor root, not the anchor hash (which commits to keys_hash)", build(Build::OtsForOtherDigest).pack, none()),
        ("ots", "the OTS proof has more operations and attestations than allowed", edit(&|p| p["anchors"][0]["anchor"]["ots"] = json!(STANDARD.encode(oversized_ots(&root)))), none()),
        ("ots", "the OTS proof's standard base64 has a bit set past its end", edit(&|p| {
            let ots = STANDARD.decode(p["anchors"][0]["anchor"]["ots"].as_str().unwrap()).unwrap();
            p["anchors"][0]["anchor"]["ots"] = json!(b64_trailing_bits(&ots));
        }), none()),
        ("ots", "the proof claims a Bitcoin block whose header has another Merkle root", confirmed.clone(), Inputs {
            bitcoin: Some(json!({"900000": header_json(&sha256(b"another block").0)})),
            ..none()
        }),
        ("schema", "the pack holds no records (an empty export)", edit(&|p| {
            p["records"] = json!([]);
            p["agent_keys"] = json!([]);
            p["anchors"] = json!([]);
            p["heads"] = json!([]);
        }), none()),
        ("content", "stored content was edited after the record was signed", edit(&|p| p["records"][0]["content"]["reason"] = json!("Edited later.")), none()),
        ("content", "the stored content's salt was replaced", edit(&|p| p["records"][0]["salt"] = json!(sample_salt(9))), none()),
        ("content", "stored content without its salt", edit(&|p| {
            p["records"][0].as_object_mut().unwrap().remove("salt");
        }), none()),
        // completeness games by anyone who hands the pack on (the export statement is not re-signed).
        ("head_sig", "the last record was dropped and the export head swapped for the receipt head of the last kept record", edit(&|p| {
            pop(p);
            receipt_head(p, 2);
        }), none()),
        ("head_sig", "the last record was dropped and the filter's to set to 2099, with the client's head", edit(&|p| {
            pop(p);
            p["filter"]["to"] = json!("2099-01-01T00:00:00.000Z");
        }), Inputs { head: Some(head_file(std::slice::from_ref(&final_head))), ..none() }),
        ("head_sig", "the last record was dropped and the filter's agents set to another agent, so the client's head is skipped", edit(&|p| {
            pop(p);
            receipt_head(p, 2);
            p["filter"]["agents"] = json!(["zz-unrelated"]);
        }), Inputs { head: Some(head_file(std::slice::from_ref(&final_head))), ..none() }),
        ("chain", "seq 1 to 3 were dropped and the filter's from set to 1970", edit(&|p| {
            p["records"].as_array_mut().unwrap().drain(0..3);
            p["filter"]["from"] = json!("1970-01-01T00:00:00.000Z");
        }), none()),
        ("head_sig", "with a from filter, a whole agent's records were dropped", {
            let mut p = two_from.clone();
            p["records"].as_array_mut().unwrap().pop();
            p
        }, two_agents()),
        // The export statement itself.
        ("head_sig", "export_sig was made with a key that is not the service's", edit(&|p| {
            let st: Pack = from_value(p).unwrap();
            p["export_sig"] = json!(other.sign(Domain::Export, &st.statement().unwrap().hash().unwrap()));
        }), none()),
        ("head_sig", "generated was changed after the service signed the export", edit(&|p| p["generated"] = json!("2026-11-13T13:00:00.000Z")), none()),
        ("head_sig", "project_name was changed after the service signed the export", edit(&|p| {
            p["project_name"] = json!("claims automation");
            sign_export(p);
            p["project_name"] = json!("someone else's project");
        }), none()),
        // What the service signs must still hold together.
        ("chain", "the service signed an export whose from filter is before the agent's first key, and the chain starts at seq 4", signed(&|p| {
            p["records"].as_array_mut().unwrap().drain(0..3);
            p["filter"]["from"] = json!("2026-11-13T08:00:00.000Z");
        }), none()),
        ("head_sig", "the service signed an export holding a record outside its filter", signed(&|p| p["filter"]["to"] = json!("2026-11-13T10:04:00.000Z")), none()),
        ("head_sig", "the service signed an export head newer than the pack's generated time", signed(&|p| p["generated"] = json!("2026-11-13T10:04:59.000Z")), none()),
        ("head_sig", "the service signed an export head for an agent with no records in the pack", signed(&|p| {
            let h = signed_head("agent-z", 1, sha256(b"agent-z"), "2026-11-13T10:05:00.000Z");
            p["heads"].as_array_mut().unwrap().push(json!(h));
        }), none()),
        ("head_sig", "the service signed an export cut at the end whose to filter is more than 300 s after the head", signed(&|p| {
            pop(p);
            p["filter"]["to"] = json!("2026-11-13T10:20:00.000Z");
        }), Inputs { head: Some(head_file(std::slice::from_ref(&final_head))), ..none() }),
        // Key retirement (§2.5): the customer's manifest ends the key.
        ("record_sig", "seq 4 was signed after the agent's key was retired (the customer's manifest)", valid.clone(), retired_at("2026-11-13T10:04:00.000Z")),
        // Encoding edges every verifier must treat alike.
        ("schema", "generated is in year 0000", edit(&|p| p["generated"] = json!("0000-01-01T00:00:00.000Z")), none()),
        ("schema", "filter.agents holds an agent name with a trailing newline", edit(&|p| p["filter"]["agents"] = json!(["agent-a\n"])), none()),
        ("drand", "batch 1 claims a drand round far beyond any protocol time", build(Build::HugeRound).pack, none()),
        // Tool-call checks (§2.8, §3.5, §7 checks 1, 6, 8 and 12).
        ("schema", "a decision's checks.result is not the strongest of its entries (signed as written)", checks_vectors::checks_pack(PackTamper::BadChecks), none()),
        ("batch_sig", "a ruling was changed to block after the witness signed it", checks_vectors::checks_pack(PackTamper::RulingChanged), none()),
        ("batch_sig", "spec 1.3: a person's approval of a held call was changed to a rejection after the witness signed it", checks_vectors::checks_pack(PackTamper::HeldApprovalChanged), none()),
        ("head_sig", "spec 1.3: an emergency stop record was dropped from the pack after the export was signed", checks_vectors::checks_pack(PackTamper::HeldStopDropped), none()),
        ("head_sig", "spec 1.3: a person's approval was taken out of the pack after the export was signed (the export statement binds approvals)", {
            let mut p = checks_vectors::checks_pack(PackTamper::Held);
            let rc = p["records"].as_array_mut().unwrap().iter_mut().map(|r| &mut r["receipt"]).find(|r| r.get("approval").is_some()).unwrap();
            let o = rc.as_object_mut().unwrap();
            o.remove("approval");
            o.remove("approval_sig");
            p
        }, none()),
        ("batch_sig", "spec 1.3: a receipt has approval null and approval_sig null (an approval is absent or valid)", {
            let mut p = checks_vectors::checks_pack(PackTamper::Held);
            let rc = p["records"].as_array_mut().unwrap().iter_mut().map(|r| &mut r["receipt"]).find(|r| r.get("approval").is_some()).unwrap();
            rc["approval"] = Value::Null;
            rc["approval_sig"] = Value::Null;
            p
        }, none()),
        ("batch_sig", "spec 1.3: a receipt has approval null beside its approval_sig", {
            let mut p = checks_vectors::checks_pack(PackTamper::Held);
            let rc = p["records"].as_array_mut().unwrap().iter_mut().map(|r| &mut r["receipt"]).find(|r| r.get("approval").is_some()).unwrap();
            rc["approval"] = Value::Null;
            p
        }, none()),
        ("batch_sig", "spec 1.3: an identity statement's email was changed after the witness signed it", checks_vectors::checks_pack(PackTamper::HeldIdentityBadSig), none()),
        ("batch_sig", "spec 1.3: an identity statement names a person no approval or stop record of the pack names", checks_vectors::checks_pack(PackTamper::HeldIdentityMismatch), none()),
        ("batch_sig", "a ruling was copied onto the receipt of the outcome, which did not ask for one", {
            let mut p = checks_vectors::checks_pack(PackTamper::Valid);
            let (g, sig) = (p["records"][0]["receipt"]["ruling"].clone(), p["records"][0]["receipt"]["ruling_sig"].clone());
            p["records"][1]["receipt"]["ruling"] = g;
            p["records"][1]["receipt"]["ruling_sig"] = sig;
            p
        }, none()),
        ("head_sig", "a decision names rule set version 2 with another rules_hash than the pack holds", checks_vectors::checks_pack(PackTamper::RulesHashMismatch), none()),
        ("head_sig", "the rule set version in the pack was changed after the service signed it", {
            let mut p = checks_vectors::checks_pack(PackTamper::Valid);
            p["rule_sets"][0]["rules"]["default"] = json!("block");
            sign_export(&mut p);
            p
        }, none()),
        ("head_sig", "the rule set version was dropped from the pack after the service signed the export", {
            let mut p = checks_vectors::checks_pack(PackTamper::Valid);
            p.as_object_mut().unwrap().remove("rule_sets");
            p
        }, none()),
        ("content", "a disclosed value differs from the call's input (its disclosed_hash matches)", checks_vectors::checks_pack(PackTamper::DisclosedDiffers), none()),
        ("content", "a disclosed value was changed after the record was signed", {
            let mut p = checks_vectors::checks_pack(PackTamper::Valid);
            p["records"][0]["disclosed"]["/amount"] = json!(300);
            p
        }, none()),
        ("head_sig", "spec 1.1: local rules changed after the decision named their hash", checks_vectors::checks_pack(PackTamper::LocalRulesChanged), none()),
        ("head_sig", "spec 1.1: local rules that no record of the pack names", checks_vectors::checks_pack(PackTamper::LocalRulesUnnamed), none()),
    ];
    out.extend(hybrid_tampered());
    out.extend(tsa_tampered());
    out
}

/// Packs and inputs that must pass, with the expected check values.
pub fn variants() -> Vec<(&'static str, Value, Inputs)> {
    let fx = valid_fixture();
    let valid = fx.pack.clone();
    let none = Inputs::default;
    let root = fx.anchor.anchor.root;
    let confirmed = build(Build::Confirmed).pack;
    let _ = root;
    let signed = |f: &dyn Fn(&mut Value)| {
        let mut p = valid.clone();
        f(&mut p);
        sign_export(&mut p);
        p
    };
    let from = signed(&|p| {
        p["records"].as_array_mut().unwrap().remove(0);
        p["filter"]["from"] = json!("2026-11-13T10:00:00.500Z");
    });
    let to = signed(&|p| {
        p["records"].as_array_mut().unwrap().pop();
        p["filter"]["to"] = json!("2026-11-13T10:04:00.000Z");
    });
    let last = &fx.receipts[3];
    let client_head = || {
        Some(head_file(&[SignedHead {
            head: last.head.clone(),
            head_sig: last.head_sig.clone(),
        }]))
    };
    let confirmed_root = confirmed_block_root(&build(Build::Confirmed).anchor.anchor.hash().unwrap());
    let mut two = build(Build::TwoAgents).pack;
    two["filter"]["from"] = json!("2026-11-13T09:30:00.000Z");
    sign_export(&mut two);
    let two_agents = Inputs {
        agent_keys: Some(json!(AgentKeysDocument {
            format: AGENT_KEYS_FORMAT.into(),
            keys: vec![
                agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, None),
                agent_key_entry("agent-b", &agent_key(), AGENT_KEY_FROM, None)
            ],
        })),
        ..none()
    };
    let unanchored = signed(&|p| {
        p["anchors"] = json!([]);
        p["generated"] = json!("2026-11-13T13:00:00.000Z");
    });
    let named = signed(&|p| {
        p["project_name"] = json!("claims automation");
    });
    let not_yet_anchored = signed(&|p| {
        p["anchors"] = json!([]);
    });
    let instance_start = build(Build::InstanceStart).pack;
    let clean_restart = build(Build::CleanRestart).pack;
    // The same clean restart exported from the start note on: the stop note is outside the pack,
    // so the pack cannot show it and the start counts as one with no stop before it.
    let mut cut_restart = build(Build::CleanRestart).pack;
    cut_restart["filter"]["from"] = json!("2026-11-13T10:00:01.000Z");
    let cut: Vec<Value> = cut_restart["records"].as_array().unwrap()[2..].to_vec();
    cut_restart["records"] = json!(cut);
    sign_export(&mut cut_restart);
    // Tool declarations (§2.6) and the coverage they give (§7).
    use Kind::{Decision as D, Note as N, Outcome as O};
    let cover = |items: &[(Kind, &str)]| build_with(Build::Valid, coverage_contents(items)).pack;
    let long_tool = format!("crm.{}", "update_customer_record_".repeat(5));
    let long_note = coverage::tool_note_name(&long_tool, true);
    let all_recorded = cover(&[
        (N, "signafaide.tools"),
        (N, "signafaide.tool/approve_payout"),
        (N, "signafaide.tool/reject_refund"),
        (D, "approve_payout"),
        (O, "approve_payout"),
        (D, "reject_refund"),
    ]);
    let unrecorded = cover(&[
        (N, "signafaide.tools"),
        (N, "signafaide.tool/approve_payout"),
        (N, "signafaide.tool_unrecorded/send_email"),
        (N, "signafaide.tool_unrecorded/delete_file"),
        (D, "approve_payout"),
        (O, "approve_payout"),
        (D, "reject_refund"),
        (D, "escalate"),
        (D, "signafaide.internal"),
    ]);
    let redeclared = cover(&[
        (N, "signafaide.tools"),
        (N, "signafaide.tool/approve_payout"),
        (N, "signafaide.tool_unrecorded/old_tool"),
        (N, "signafaide.tools"),
        (N, "signafaide.tool_unrecorded/approve_payout"),
        (N, "signafaide.tool/reject_refund"),
        (N, "signafaide.tool/approve_payout"),
        (D, "approve_payout"),
    ]);
    let one_unrecorded = cover(&[
        (N, "signafaide.tools"),
        (N, "signafaide.tool_unrecorded/send_email"),
        (D, "approve_payout"),
        (O, "approve_payout"),
    ]);
    let empty_list = cover(&[
        (N, "signafaide.tools"),
        (D, "approve_payout"),
        (O, "approve_payout"),
        (N, "nightly_summary"),
    ]);
    let long_names = cover(&[
        (N, "signafaide.tools"),
        (N, &long_note),
        (N, "signafaide.tool/approve_payout"),
        (D, &long_tool),
        (O, &long_tool),
    ]);
    // The same declaration exported from its third record on: the header is outside the pack, so
    // the tool note left in it belongs to a declaration the pack does not hold.
    let mut cut_declaration = cover(&[
        (N, "signafaide.tools"),
        (N, "signafaide.tool/approve_payout"),
        (N, "signafaide.tool_unrecorded/send_email"),
        (D, "approve_payout"),
        (O, "approve_payout"),
    ]);
    cut_declaration["filter"]["from"] = json!("2026-11-13T10:00:02.000Z");
    let cut: Vec<Value> = cut_declaration["records"].as_array().unwrap()[2..].to_vec();
    cut_declaration["records"] = json!(cut);
    sign_export(&mut cut_declaration);
    let two_declared = build_with(
        Build::TwoAgents,
        coverage_contents(&[
            (N, "signafaide.tools"),
            (N, "signafaide.tool/approve_payout"),
            (D, "approve_payout"),
            (D, "reject_refund"),
        ]),
    )
    .pack;
    // Telemetry notes (§2.7): tools recorded from telemetry spans, and sampled telemetry.
    let telemetry_notes = cover(&[
        (N, "signafaide.telemetry_sampled"),
        (N, "signafaide.telemetry/start/approve_payout"),
        (D, "approve_payout"),
        (O, "approve_payout"),
        (N, "signafaide.telemetry/end/send_email"),
        (D, "send_email"),
        (O, "send_email"),
        (N, "signafaide.telemetry/end/approve_payout"),
        (D, "approve_payout"),
        (O, "approve_payout"),
    ]);
    let telemetry_before = cover(&[
        (N, "signafaide.telemetry_parent_sampled"),
        (N, "signafaide.telemetry/start/approve_payout"),
        (D, "approve_payout"),
        (O, "approve_payout"),
        (D, "signafaide.telemetry_sampled"),
    ]);
    let two_agent_keys = || Inputs {
        agent_keys: Some(json!(AgentKeysDocument {
            format: AGENT_KEYS_FORMAT.into(),
            keys: vec![
                agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, None),
                agent_key_entry("agent-b", &agent_key(), AGENT_KEY_FROM, None)
            ],
        })),
        ..none()
    };
    let mut out = vec![
        ("independent service and agent keys, offline", valid.clone(), none()),
        ("young batches no anchor covers yet: anchors and public timestamp pending", not_yet_anchored, none()),
        ("a pack that names its project (signed in the export statement)", named, none()),
        ("agent keys from the pack, trusted explicitly", valid.clone(), Inputs { agent_keys: Some(Value::Null), trust_embedded_agent_keys: true, ..none() }),
        ("a confirmed proof checked against its block header", confirmed.clone(), Inputs { bitcoin: Some(json!({"900000": header_json(&confirmed_root)})), ..none() }),
        ("a confirmed proof, offline", confirmed.clone(), none()),
        ("a block header that does not meet its own proof of work is not trusted: not checked", confirmed.clone(), Inputs {
            bitcoin: Some(json!({"900000": header_without_work_json(&confirmed_root)})),
            ..none()
        }),
        ("a block header that does not hash to the block it was served for is not trusted: not checked", confirmed, Inputs {
            bitcoin: Some({
                let mut h = header_json(&confirmed_root);
                h["hash"] = json!(sha256(b"another block").hex());
                json!({"900000": h})
            }),
            ..none()
        }),
        ("an export from a time: the chain starts mid-way", from, none()),
        ("an export up to a time: the chain ends before the head", to.clone(), none()),
        ("an export up to a time, with the client's head after it", to, Inputs { head: client_head(), ..none() }),
        ("the client's head file matches the pack", valid.clone(), Inputs { head: client_head(), ..none() }),
        ("two agents, exported from a time", two, two_agents),
        ("a retired key's records from before its retirement (the customer's manifest)", valid.clone(), Inputs {
            agent_keys: Some(json!(AgentKeysDocument {
                format: AGENT_KEYS_FORMAT.into(),
                keys: vec![agent_key_entry(AGENT, &agent_key(), AGENT_KEY_FROM, Some("2026-11-13T10:05:30.000Z"))],
            })),
            ..none()
        }),
        ("batches older than the anchor window that no anchor covers: not timestamped", unanchored, none()),
        ("checked by the service with its own key registry", valid.clone(), Inputs { agent_keys: Some(Value::Null), by_service: true, ..none() }),
        ("service keys fetched over plain http from a local address", valid, Inputs { service_keys_plain_http: true, ..none() }),
        ("a new instance continued the chain after seq 2 (an instance-start note)", instance_start, none()),
        ("a clean restart: the start note at seq 3 follows a stop note at seq 2", clean_restart, none()),
        ("a clean restart exported from its start note on: the stop note is outside the pack", cut_restart, none()),
        ("a tool declaration: every declared tool is recorded", all_recorded, none()),
        ("a tool declaration with unrecorded tools, and recorded tools it does not list", unrecorded, none()),
        ("a second tool declaration replaces the first; a tool in both forms takes the later note", redeclared, none()),
        ("a tool declaration with one tool, not recorded", one_unrecorded, none()),
        ("a tool declaration with no tools", empty_list, none()),
        ("a tool name too long for a declaration is cut and matched to its decision", long_names, none()),
        ("a tool declaration exported from after its header: the tool note left is ignored", cut_declaration, none()),
        ("two agents: one declared its tools, the other did not", two_declared, two_agent_keys()),
        ("telemetry notes: tools recorded from sampled telemetry spans, decisions written before, after and both", telemetry_notes, none()),
        ("telemetry notes: sampling that follows the caller, one tool with its decision written before the tool ran; a decision named like a telemetry note is not one", telemetry_before, none()),
        ("tool-call checks: a protected call ruled allow by the witness, its outcome, the rule set version and the disclosed values", checks_vectors::checks_pack(PackTamper::Valid), none()),
        ("tool-call checks: the pack an auditor link gives, without the disclosed values", checks_vectors::checks_pack(PackTamper::NoDisclosed), none()),
        ("spec 1.1: the local rules the decision names, added by the client, shown in words", checks_vectors::checks_pack(PackTamper::LocalRules), none()),
        ("spec 1.1: rule set version 3 with On and Calibrating rules and an exception; the ruling names a Calibrating rule that would have blocked", checks_vectors::checks_pack(PackTamper::Calibrating), none()),
        ("spec 1.3: a call held by rule set version 3, approved by a person, its outcome (approved), and the project's emergency stop records", checks_vectors::checks_pack(PackTamper::Held), none()),
        ("spec 1.3: the held pack with identity statements: the report names each person's email beside the id", checks_vectors::checks_pack(PackTamper::HeldIdentities), none()),
    ];
    out.extend(hybrid_variants());
    out.extend(tsa_variants());
    out
}

// --- spec 1.4: RFC 3161 tokens (§4.1), made by spec/tsa/make.sh -----------------------------

pub const TSA_RSA: &[u8] = include_bytes!("../../spec/tsa/rsa.tsr");
pub const TSA_EC: &[u8] = include_bytes!("../../spec/tsa/ec.tsr");
pub const TSA_OTHER_ANCHOR: &[u8] = include_bytes!("../../spec/tsa/rsa-other-anchor.tsr");

/// The certificates of a PEM file of spec/tsa, as `tsa_roots` holds them.
pub fn tsa_roots(pem: &[u8]) -> Vec<String> {
    crate::tsa::read_certificates(pem)
        .unwrap()
        .iter()
        .map(|c| STANDARD.encode(c))
        .collect()
}

fn with_token(pack: &Value, token: &[u8]) -> Value {
    let mut p = pack.clone();
    for a in p["anchors"].as_array_mut().unwrap() {
        a["anchor"]["tsa"] = json!(STANDARD.encode(token));
    }
    p
}

/// A token with one byte of its GeneralizedTime changed (its TSTInfo then no longer has the
/// hash its signed message-digest attribute holds).
pub fn tsa_changed_time(token: &[u8]) -> Vec<u8> {
    let mut t = token.to_vec();
    let i = t.windows(2).position(|w| w == [0x18, 0x0f]).unwrap() + 2 + 13;
    t[i] = if t[i] == b'0' { b'1' } else { b'0' };
    t
}

/// `rsa.tsr` with the start of its intermediate certificate's notBefore replaced by `junk`
/// (the same number of bytes, so the DER stays whole): a certificate of the token that is not the
/// signer's, so only the reading of its time decides.
pub fn tsa_inter_time_changed(junk: &[u8]) -> Vec<u8> {
    let inter = crate::tsa::read_certificates(include_bytes!("../../spec/tsa/inter-rsa.pem")).unwrap();
    let mut t = TSA_RSA.to_vec();
    let at = t
        .windows(inter[0].len())
        .position(|w| w == inter[0].as_slice())
        .unwrap();
    let i = at + t[at..].windows(2).position(|w| w == [0x17, 0x0d]).unwrap() + 2;
    t[i..i + junk.len()].copy_from_slice(junk);
    t
}

/// A token with its genTime's year changed to `year` (four digits) after it was signed.
pub fn tsa_gen_time_year(token: &[u8], year: &[u8; 4]) -> Vec<u8> {
    let mut t = token.to_vec();
    let i = t.windows(2).position(|w| w == [0x18, 0x0f]).unwrap() + 2;
    t[i..i + 4].copy_from_slice(year);
    t
}

/// The standard base64 of `token` (whose length is not a multiple of 3) with a bit set past its
/// end, in the last character before the padding: the same bytes to a lenient decoder, but not
/// the standard base64 of any bytes (`ots` §4, `tsa` §4.1).
pub fn b64_trailing_bits(token: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert!(!token.len().is_multiple_of(3));
    let mut s = STANDARD.encode(token);
    let i = s.trim_end_matches('=').len() - 1;
    let v = ALPHABET.iter().position(|c| *c == s.as_bytes()[i]).unwrap();
    s.replace_range(i..=i, &char::from(ALPHABET[v | 1]).to_string());
    s
}

/// Spec 1.4, check 11 when only some anchors carry a token: anchor 1 (the vectors' anchor) with
/// the RSA token and a proof confirmed at block 900,000, and anchor 2, over batch 2 again, with no
/// token and a proof confirmed at block 899,000. The pack, and the two block headers.
pub fn tsa_two_anchors() -> (Value, Value) {
    let fx = build(Build::Confirmed);
    let (sk, entry) = (service_key(), service_key_entry());
    let first = fx.anchor.anchor.hash().unwrap();
    let (bh, _) = fx.anchor.paths.iter().find(|(_, p)| p.index == 1).unwrap();
    let tree = Tree::new(std::slice::from_ref(bh)).unwrap();
    let created = "2026-11-13T11:30:00.000Z";
    let mut second = Anchor {
        v: 1,
        seq: 2,
        prev: Some(first),
        root: tree.root(),
        size: 1,
        created: created.into(),
        keys_hash: service_keys_hash(std::slice::from_ref(&entry), time::parse(created).unwrap()).unwrap(),
        ots: String::new(),
        status: AnchorStatus::Confirmed,
        bitcoin_block: Some(899_000),
        tsa: None,
    };
    let h = second.hash().unwrap();
    second.ots = STANDARD.encode(confirmed_ots(&h, 899_000));
    let anchor = PackAnchor {
        anchor: second,
        anchor_sig: sk.sign(Domain::Anchor, &h),
        paths: BTreeMap::from([(
            *bh,
            AnchorPath {
                index: 0,
                path: tree.path(0),
            },
        )]),
    };
    let mut pack = with_token(&fx.pack, TSA_RSA);
    pack["anchors"].as_array_mut().unwrap().push(json!(anchor));
    sign_export_with(&mut pack, &sk);
    let headers = json!({
        "900000": header_json(&confirmed_block_root(&first)),
        "899000": header_json(&confirmed_block_root(&h)),
    });
    (pack, headers)
}

/// Spec 1.4: packs with RFC 3161 tokens on their anchors.
pub fn tsa_variants() -> Vec<(&'static str, Value, Inputs)> {
    let valid = valid_fixture().pack;
    let confirmed = build(Build::Confirmed).pack;
    let rsa_roots = || Inputs {
        tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/root-rsa.pem"))),
        ..Inputs::default()
    };
    let (two, headers) = tsa_two_anchors();
    vec![
        ("spec 1.4: an RFC 3161 token on the anchor, verified offline against the TSA's root: the anchor is fixed by it", with_token(&valid, TSA_RSA), rsa_roots()),
        ("spec 1.4: an RFC 3161 token signed with ECDSA, its ESSCertID with SHA-1", with_token(&valid, TSA_EC), Inputs {
            tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/root-ec.pem"))),
            ..Inputs::default()
        }),
        ("spec 1.4: an RFC 3161 token with no trust anchor given: not checked, and the OpenTimestamps proof decides", with_token(&valid, TSA_RSA), Inputs::default()),
        ("spec 1.4: an RFC 3161 token that does not chain to the trust anchor given: not checked", with_token(&valid, TSA_RSA), Inputs {
            tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/other-root.pem"))),
            ..Inputs::default()
        }),
        ("spec 1.4: an RFC 3161 token beside a proof that is confirmed, offline: the token fixes the anchor", with_token(&confirmed, TSA_RSA), rsa_roots()),
        ("spec 1.4: an RFC 3161 token whose signer certificate has a critical extension no verifier knows: not checked", with_token(&valid, TSA_EDGE_CRITICAL), edge_roots()),
        ("spec 1.4: an RFC 3161 token whose chain goes through a root whose key usage has no keyCertSign: not checked", with_token(&valid, TSA_EDGE_NOKCS), Inputs {
            tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/edge-nokcs-root.pem"))),
            ..Inputs::default()
        }),
        ("spec 1.4: an RFC 3161 token signed with ECDSA on P-521, not an algorithm of 1.4: not checked", with_token(&valid, TSA_EDGE_P521), edge_roots()),
        ("spec 1.4: an RFC 3161 token whose chain needs more than 16 certificate signatures checked: not checked", with_token(&valid, TSA_DER_CAP), der_edge_roots()),
        ("spec 1.4: two anchors, only the first with a token, both proofs confirmed and checked: the latest block is reported", two.clone(), Inputs {
            bitcoin: Some(headers.clone()),
            ..rsa_roots()
        }),
        ("spec 1.4: two anchors, only the first with a token, both proofs confirmed and checked, no trust anchor given", two, Inputs {
            bitcoin: Some(headers),
            ..Inputs::default()
        }),
    ]
}

pub const TSA_EDGE_BIGEXP: &[u8] = include_bytes!("../../spec/tsa/edge-bigexp.tsr");
pub const TSA_DER_OUTER_ALG: &[u8] = include_bytes!("../../spec/tsa/der-edge-outer-alg.tsr");
pub const TSA_DER_TSTINFO_EXTRA: &[u8] = include_bytes!("../../spec/tsa/der-edge-tstinfo-extra.tsr");
pub const TSA_DER_FEB31: &[u8] = include_bytes!("../../spec/tsa/der-edge-feb31.tsr");
pub const TSA_DER_EXT_TRAILING: &[u8] = include_bytes!("../../spec/tsa/der-edge-ext-trailing.tsr");
pub const TSA_DER_CAP: &[u8] = include_bytes!("../../spec/tsa/der-edge-cap.tsr");

fn der_edge_roots() -> Inputs {
    Inputs {
        tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/der-edge-root.pem"))),
        ..Inputs::default()
    }
}
pub const TSA_EDGE_CRITICAL: &[u8] = include_bytes!("../../spec/tsa/edge-critical.tsr");
pub const TSA_EDGE_NOKCS: &[u8] = include_bytes!("../../spec/tsa/edge-nokcs.tsr");
pub const TSA_EDGE_P521: &[u8] = include_bytes!("../../spec/tsa/edge-p521.tsr");

fn edge_roots() -> Inputs {
    Inputs {
        tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/edge-root.pem"))),
        ..Inputs::default()
    }
}

/// Spec 1.4: anchors whose RFC 3161 token must fail check 11 (or check 10, when the anchor
/// itself cannot be read).
pub fn tsa_tampered() -> Vec<(&'static str, &'static str, Value, Inputs)> {
    let valid = valid_fixture().pack;
    let roots = || Inputs {
        tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/root-rsa.pem"))),
        ..Inputs::default()
    };
    let mut bad_sig = TSA_RSA.to_vec();
    let n = bad_sig.len();
    bad_sig[n - 10] ^= 0x01;
    let mut null_tsa = valid.clone();
    null_tsa["anchors"][0]["anchor"]["tsa"] = Value::Null;
    let mut not_b64 = valid.clone();
    not_b64["anchors"][0]["anchor"]["tsa"] = json!("not a token");
    let mut trailing = valid.clone();
    trailing["anchors"][0]["anchor"]["tsa"] = json!(b64_trailing_bits(TSA_EC));
    let ec_roots = Inputs {
        tsa_roots: Some(tsa_roots(include_bytes!("../../spec/tsa/root-ec.pem"))),
        ..Inputs::default()
    };
    vec![
        (
            "ots",
            "spec 1.4: an RFC 3161 token over another anchor's digest",
            with_token(&valid, TSA_OTHER_ANCHOR),
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose signature was changed",
            with_token(&valid, &bad_sig),
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose genTime was changed after it was signed",
            with_token(&valid, &tsa_changed_time(TSA_RSA)),
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token that is not base64",
            not_b64,
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token over another anchor's digest fails with no trust anchor given too",
            with_token(&valid, TSA_OTHER_ANCHOR),
            Inputs::default(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose standard base64 has a bit set past its end",
            trailing,
            ec_roots,
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token with a certificate whose time holds a multi-byte character where a digit belongs",
            with_token(&valid, &tsa_inter_time_changed(b"\xe2\x82\xac")),
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token with a certificate whose year starts with a sign",
            with_token(&valid, &tsa_inter_time_changed(b"+")),
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose genTime is in year 0 (changed after it was signed)",
            with_token(&valid, &tsa_gen_time_year(TSA_RSA, b"0000")),
            roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token signed with an RSA key whose public exponent is 2^33 + 1",
            with_token(&valid, TSA_EDGE_BIGEXP),
            edge_roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose intermediate certificate's outer signature algorithm is not DER",
            with_token(&valid, TSA_DER_OUTER_ALG),
            der_edge_roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose TSTInfo has a field after its last one",
            with_token(&valid, TSA_DER_TSTINFO_EXTRA),
            der_edge_roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose signer certificate is valid from 31 February",
            with_token(&valid, TSA_DER_FEB31),
            der_edge_roots(),
        ),
        (
            "ots",
            "spec 1.4: an RFC 3161 token whose signer certificate has bytes after its extensions, inside their wrapper",
            with_token(&valid, TSA_DER_EXT_TRAILING),
            der_edge_roots(),
        ),
        (
            "anchor",
            "spec 1.4: an anchor whose tsa is null",
            null_tsa,
            Inputs::default(),
        ),
    ]
}

/// The inputs of a hybrid fixture (1.2): the hybrid witness's keys and the given manifest.
pub fn hybrid_inputs(manifest: AgentKeysDocument) -> Inputs {
    Inputs {
        keys: Some(hybrid_keys_document()),
        agent_keys: Some(json!(manifest)),
        ..Inputs::default()
    }
}

/// Spec 1.2: packs with hybrid signatures that must pass.
pub fn hybrid_variants() -> Vec<(&'static str, Value, Inputs)> {
    let hybrid = build(Build::Hybrid).pack;
    // The same agent key as the customer wrote it before 1.2: its Ed25519 half only, in a `/1`
    // manifest. The pack gives its ML-DSA-65 half, so the key is still hybrid (either source can
    // only make the rule stricter).
    let classical_view = AgentKeysDocument {
        format: AGENT_KEYS_FORMAT.into(),
        keys: vec![agent_key_entry(
            AGENT,
            &Keypair::from_seed(&seed(0x60)),
            AGENT_KEY_FROM,
            None,
        )],
    };
    vec![
        ("spec 1.2: every signature is hybrid (Ed25519 and ML-DSA-65)", hybrid.clone(), hybrid_inputs(hybrid_agent_keys_document())),
        ("spec 1.2: a hybrid witness; the agent's classical key, rotated to a hybrid key after seq 3: seq 1 to 3 are classical only", build(Build::Rotated).pack, hybrid_inputs(rotated_agent_keys_document())),
        ("spec 1.2: the customer's manifest is from before 1.2 (no ML-DSA-65 key); the pack gives the key's ML-DSA-65 half, so both halves are still required", hybrid.clone(), hybrid_inputs(classical_view)),
        ("spec 1.2: the hybrid witness's keys taken from the pack (--trust-embedded-keys), service_pq_keys included", hybrid, Inputs { trust_embedded_keys: true, ..hybrid_inputs(hybrid_agent_keys_document()) }),
    ]
}

/// The same bytes in base64url with a non-zero unused trailing bit: a spelling every reader refuses,
/// since each byte string has exactly one (§1).
pub fn noncanonical(s: &Value) -> Value {
    let s = s.as_str().unwrap();
    assert!(s.len() % 4 >= 2, "a spelling with unused bits");
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = B64.iter().position(|&c| c == *s.as_bytes().last().unwrap()).unwrap();
    json!(format!("{}{}", &s[..s.len() - 1], B64[last ^ 1] as char))
}

/// Drop the ML-DSA-65 half of a hybrid signature.
pub fn strip_pq(sig: &Value) -> Value {
    json!(sig.as_str().unwrap().split('.').next().unwrap())
}

/// Spec 1.2: hybrid packs that must fail, (check id, what was changed, pack, inputs).
pub fn hybrid_tampered() -> Vec<(&'static str, &'static str, Value, Inputs)> {
    let hybrid = build(Build::Hybrid).pack;
    let inputs = || hybrid_inputs(hybrid_agent_keys_document());
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut p = hybrid.clone();
        f(&mut p);
        p
    };
    let classical = valid_fixture().pack;
    let edit_classical = |f: &dyn Fn(&mut Value)| {
        let mut p = classical.clone();
        f(&mut p);
        p
    };
    let mut no_pq_keys = hybrid_keys_document();
    no_pq_keys.as_object_mut().unwrap().remove("pq_keys");
    let other_pq = AgentKeysDocument {
        format: AGENT_KEYS_FORMAT_2.into(),
        keys: vec![agent_key_entry(
            AGENT,
            &Keypair::from_seeds(&seed(0x60), &seed(0xe0)),
            AGENT_KEY_FROM,
            None,
        )],
    };
    vec![
        ("record_sig", "spec 1.2: a hybrid record's ML-DSA-65 half stripped from its signature (a downgrade)", edit(&|p| {
            p["records"][0]["sig"] = strip_pq(&p["records"][0]["sig"]);
        }), inputs()),
        ("record_sig", "spec 1.2: a hybrid record's ML-DSA-65 half taken from another record's signature", edit(&|p| {
            let other = p["records"][1]["sig"].as_str().unwrap().split('.').nth(1).unwrap().to_string();
            let ed = p["records"][0]["sig"].as_str().unwrap().split('.').next().unwrap().to_string();
            p["records"][0]["sig"] = json!(format!("{ed}.{other}"));
        }), inputs()),
        ("record_sig", "spec 1.2: the agent key's ML-DSA-65 half and every record's ML-DSA-65 half stripped from the pack; the customer's manifest still names it", edit(&|p| {
            p["agent_keys"][0].as_object_mut().unwrap().remove("pq_public_key");
            for r in p["records"].as_array_mut().unwrap() {
                r["sig"] = strip_pq(&r["sig"]);
            }
        }), inputs()),
        ("record_sig", "spec 1.2: the customer's manifest and the pack give different ML-DSA-65 keys for the agent key", hybrid.clone(), hybrid_inputs(other_pq)),
        ("batch_sig", "spec 1.2: a batch signature's ML-DSA-65 half stripped", edit(&|p| {
            p["batches"][0]["batch_sig"] = strip_pq(&p["batches"][0]["batch_sig"]);
        }), inputs()),
        ("batch_sig", "spec 1.2: the pinned keys list the hybrid witness key without its ML-DSA-65 half: its hybrid signatures are refused", hybrid.clone(), Inputs {
            keys: Some(no_pq_keys),
            ..inputs()
        }),
        ("head_sig", "spec 1.2: the export statement's ML-DSA-65 half stripped", edit(&|p| {
            p["export_sig"] = strip_pq(&p["export_sig"]);
        }), inputs()),
        ("head_sig", "spec 1.2: an export head's ML-DSA-65 half stripped", edit(&|p| {
            p["heads"][0]["head_sig"] = strip_pq(&p["heads"][0]["head_sig"]);
        }), inputs()),
        ("anchor", "spec 1.2: the anchor signature's ML-DSA-65 half stripped", edit(&|p| {
            p["anchors"][0]["anchor_sig"] = strip_pq(&p["anchors"][0]["anchor_sig"]);
        }), inputs()),
        ("schema", "spec 1.2: a signafaide-pack/1 that holds ML-DSA-65 keys", edit(&|p| {
            p["format"] = json!(PACK_FORMAT);
        }), inputs()),
        ("schema", "spec 1.2: a shared batch removed from the pack: a receipt names a batch the pack does not hold", edit(&|p| {
            p["batches"].as_array_mut().unwrap().remove(1);
        }), inputs()),
        ("schema", "spec 1.2: a shared receipt head removed from the pack: a receipt names a head the pack does not hold", edit(&|p| {
            p["receipt_heads"].as_array_mut().unwrap().remove(1);
        }), inputs()),
        ("schema", "spec 1.2: a shared batch changed after the service signed it: its receipts name a batch the pack does not hold", edit(&|p| {
            p["batches"][0]["batch"]["size"] = json!(4);
        }), inputs()),
        ("batch_sig", "spec 1.2: the shared signatures of the two batches swapped", edit(&|p| {
            let a = p["batches"][0]["batch_sig"].take();
            p["batches"][0]["batch_sig"] = p["batches"][1]["batch_sig"].take();
            p["batches"][1]["batch_sig"] = a;
        }), inputs()),
        ("head_sig", "spec 1.2: the shared signatures of the two receipt heads swapped", edit(&|p| {
            let a = p["receipt_heads"][0]["head_sig"].take();
            p["receipt_heads"][0]["head_sig"] = p["receipt_heads"][1]["head_sig"].take();
            p["receipt_heads"][1]["head_sig"] = a;
        }), inputs()),
        ("schema", "spec 1.2: a signafaide-pack/1 with an empty service_pq_keys", edit_classical(&|p| {
            p["service_pq_keys"] = json!([]);
        }), Inputs::default()),
        ("schema", "spec 1.2: a signafaide-pack/1 with an empty batches list", edit_classical(&|p| {
            p["batches"] = json!([]);
        }), Inputs::default()),
        ("schema", "spec 1.2: a signafaide-pack/1 with an empty receipt_heads list", edit_classical(&|p| {
            p["receipt_heads"] = json!([]);
        }), Inputs::default()),
        ("schema", "spec 1.2: a signafaide-pack/2 with an empty service_pq_keys", edit(&|p| {
            p["service_pq_keys"] = json!([]);
        }), inputs()),
        ("schema", "spec 1.2: the pack's service_pq_keys entry spelled with non-zero trailing bits (the same bytes, not canonical base64url)", edit(&|p| {
            p["service_pq_keys"][0]["pq_public_key"] = noncanonical(&p["service_pq_keys"][0]["pq_public_key"]);
        }), inputs()),
        ("schema", "spec 1.2: a record signature's Ed25519 half spelled with non-zero trailing bits (the same bytes, not canonical base64url)", edit(&|p| {
            let sig = p["records"][0]["sig"].as_str().unwrap().to_string();
            let (ed, pq) = sig.split_once('.').unwrap();
            p["records"][0]["sig"] = json!(format!("{}.{pq}", noncanonical(&json!(ed)).as_str().unwrap()));
        }), inputs()),
        ("schema", "spec 1.2: an unused shared batch that cannot be canonicalised (an integer beyond 2^53)", edit(&|p| {
            p["batches"].as_array_mut().unwrap().push(json!({"batch": {"x": 9_007_199_254_740_993_u64}, "batch_sig": "x"}));
        }), inputs()),
        ("schema", "spec 1.2: a signafaide-pack/2 receipt that holds its batch signature itself", edit(&|p| {
            let sig = p["batches"][0]["batch_sig"].clone();
            p["records"][0]["receipt"]["batch_sig"] = sig;
        }), inputs()),
    ]
}

/// §2.2 monotonic time: the client's time for a new record, from its clock, the previous record's
/// time and the key's valid_from (`time::clamp`).
/// Spec 1.2 §2.9: the idempotency key of a call, from a named argument or generated.
fn calls_cases() -> Value {
    let cases: Vec<(&str, &str, Option<&str>, Value)> = vec![
        (
            "a string argument",
            "send_payment",
            Some("/payment_id"),
            json!({"payment_id": "pay-1", "amount": 10}),
        ),
        (
            "an integer argument",
            "book_room",
            Some("/booking"),
            json!({"booking": 42}),
        ),
        (
            "a nested argument",
            "ship_order",
            Some("/order/id"),
            json!({"order": {"id": "o-7", "items": 2}}),
        ),
        (
            "the argument is absent: generated",
            "send_payment",
            Some("/payment_id"),
            json!({"amount": 10}),
        ),
        (
            "the argument is an object: generated",
            "send_payment",
            Some("/payment_id"),
            json!({"payment_id": {"v": 1}}),
        ),
        (
            "the argument is a fraction: generated",
            "send_payment",
            Some("/payment_id"),
            json!({"payment_id": 1.5}),
        ),
        (
            "the argument is empty: generated",
            "send_payment",
            Some("/payment_id"),
            json!({"payment_id": ""}),
        ),
        (
            "no field: generated",
            "send_email",
            None,
            json!({"to": "a@example.com", "subject": "Invoice"}),
        ),
        (
            "no field, key order does not matter",
            "send_email",
            None,
            json!({"subject": "Invoice", "to": "a@example.com"}),
        ),
        (
            "no field, text beyond ASCII",
            "send_email",
            None,
            json!({"to": "b@example.com", "subject": "Facture \u{e9}t\u{e9} \u{20ac}"}),
        ),
        ("no arguments", "refresh_cache", None, json!(null)),
    ];
    let generated_keys: Vec<Value> = cases
        .into_iter()
        .map(|(name, tool, field, input)| {
            let (key, from) = crate::calls::call_key(tool, &input, field).unwrap();
            json!({"name": name, "tool": tool, "field": field, "input": input, "key": key, "key_from": from})
        })
        .collect();
    json!({
        "about": "Spec 1.2 §2.9: a call's idempotency key. key_from is argument when the value at field is a non-empty string or an integer, else generated: g: and the first 32 hex characters of sha256(JCS({tool, input})).",
        "generated_keys": generated_keys,
    })
}

fn time_clamp_cases() -> Vec<Value> {
    let cases: [(&str, &str, Option<&str>, Option<&str>); 5] = [
        (
            "clock ahead of the previous record",
            "2026-11-13T10:00:10.000Z",
            Some("2026-11-13T10:00:05.000Z"),
            Some("2026-11-13T09:00:00.000Z"),
        ),
        (
            "clock stepped back 5 s",
            "2026-11-13T10:00:00.000Z",
            Some("2026-11-13T10:00:05.000Z"),
            Some("2026-11-13T09:00:00.000Z"),
        ),
        (
            "same millisecond as the previous record",
            "2026-11-13T10:00:05.000Z",
            Some("2026-11-13T10:00:05.000Z"),
            None,
        ),
        (
            "first record, clock before the key was made",
            "2026-11-13T09:59:59.999Z",
            None,
            Some("2026-11-13T10:00:00.000Z"),
        ),
        (
            "first record, nothing to clamp to",
            "2026-11-13T10:00:00.000Z",
            None,
            None,
        ),
    ];
    cases
        .iter()
        .map(|(name, wall, prev, from)| {
            let (t, raised) = time::clamp(wall, *prev, *from).unwrap();
            json!({"name": name, "wall": wall, "prev": prev, "valid_from": from, "time": t, "raised": raised})
        })
        .collect()
}

/// §2.6: tool names as a declaration holds them, and the names of the notes that declare them.
fn tool_name_cases() -> Vec<Value> {
    let cases: Vec<(&str, String)> = vec![
        ("a short name is kept", "send_email".into()),
        ("a name with a slash and a dot is kept", "github/issues.create".into()),
        ("101 characters are kept", "a".repeat(101)),
        ("102 characters are cut", "a".repeat(102)),
        ("101 two-byte characters are kept", "\u{e9}".repeat(101)),
        (
            "102 two-byte characters are cut: characters are counted, the hash is over the UTF-8 bytes",
            "\u{e9}".repeat(102),
        ),
        (
            "101 characters outside the basic plane are kept (code points, not UTF-16 units)",
            "\u{1F600}".repeat(101),
        ),
        (
            "102 characters outside the basic plane are cut",
            "\u{1F600}".repeat(102),
        ),
        (
            "a long name with a prefix",
            format!("crm.{}", "update_customer_record_".repeat(5)),
        ),
        ("300 characters", format!("tool-{}", "x".repeat(295))),
    ];
    cases
        .into_iter()
        .map(|(name, tool)| {
            json!({
                "name": name,
                "tool": tool,
                "declared_name": coverage::declared_name(&tool),
                "recorded_note": coverage::tool_note_name(&tool, true),
                "unrecorded_note": coverage::tool_note_name(&tool, false),
            })
        })
        .collect()
}

fn expected(report: &verify::Report) -> Value {
    let mut checks = serde_json::Map::new();
    for c in &report.checks {
        checks.insert(
            c.id.into(),
            json!(c.value.clone().unwrap_or_else(|| serde_json::to_value(c.status)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string())),
        );
    }
    let mut out = json!({"result": report.result, "result_line": report.result_line(), "checks": checks, "coverage": report.coverage, "coverage_lines": report.coverage_lines(),
           "telemetry": report.telemetry, "telemetry_lines": report.telemetry_lines()});
    out["tool_call_checks"] = json!(report.tool_checks);
    out["tool_call_checks_lines"] = json!(report.tool_checks_lines());
    out["rules"] = json!(report.rules);
    out["rules_lines"] = json!(report.rules_lines());
    // Spec 1.2: the signature kinds, and their line.
    out["signatures"] = json!(report.signatures);
    out["signatures_line"] = json!(report.signatures.as_ref().map(|s| s.line()));
    // Spec 1.3: what people decided (approvals of held calls, emergency stops), when the pack has any.
    if !report.people.is_empty() {
        out["people_lines"] = json!(report.people);
    }
    out
}

fn jcs_cases() -> Vec<Value> {
    let ok = [
        ("literals", r#"[null,true,false]"#),
        ("empty containers", r#"{"a":{},"b":[]}"#),
        (
            "key order by UTF-16 code units (RFC 8785 3.2.3)",
            r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#,
        ),
        ("nested sorting", r#"{"b":[{"z":1,"a":2}],"a":{"d":4,"c":3}}"#),
        ("short escapes", r#""\b\t\n\f\r\"\\""#),
        ("other control characters", r#""\u0000\u0001\u001f""#),
        (
            "not escaped: solidus, DEL, U+2028, non-ASCII",
            r#""/\u007f\u2028é\u00e9😀 ""#,
        ),
        ("surrogate pair escape becomes the character", r#""\ud83d\ude00""#),
        (
            "RFC 8785 3.2.2.3 numbers",
            r#"[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]"#,
        ),
        ("zero and negative zero", r#"[0,-0,0.0,-0.0]"#),
        ("integers", r#"[1,-1,1.0,100,9007199254740991,-9007199254740991]"#),
        ("decimal fractions", r#"[0.1,0.5,1.5,-1.5,123.456]"#),
        (
            "exponent boundaries",
            r#"[1e20,1e21,1e-6,1e-7,1.2345678901234568e20,0.000001234,100000000000000000000.0]"#,
        ),
        (
            "extremes",
            r#"[5e-324,1.7976931348623157e308,-1.7976931348623157e308,2.2250738585072014e-308]"#,
        ),
        (
            "float literals beyond 2^53 are doubles",
            r#"[9007199254740993.0,1e300]"#,
        ),
        (
            "an integer-valued float literal at 2^53 is a double",
            r#"[9007199254740992.0,-9007199254740992.0]"#,
        ),
        (
            "exponent literals are doubles, even when integral",
            r#"[1E2,1e0,25e-1,1E+21]"#,
        ),
        (
            "float literals of integers inside objects",
            r#"{"a":1.0,"b":{"c":[2.50,-0.0]}}"#,
        ),
        (
            "RFC 8785 appendix sample",
            r#"{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}"#,
        ),
    ];
    let mut out: Vec<Value> = ok
        .iter()
        .map(|(name, input)| json!({"name": name, "input": input, "output": jcs::canonicalize_str(input).unwrap()}))
        .collect();
    for (name, input) in [
        ("integer 2^53 is rejected", "9007199254740992"),
        ("integer -2^53 is rejected", "-9007199254740992"),
        ("integer 2^53+1 is rejected", "[9007199254740993]"),
        ("integer 2^64-1 is rejected", "18446744073709551615"),
        (
            "integer literal 123456789012345680000 is rejected",
            "123456789012345680000",
        ),
        (
            "an unsafe integer nested in an object is rejected",
            r#"{"a":{"b":[1,123456789012345678901]}}"#,
        ),
        (
            "integer 2^53+2 next to a safe one is rejected",
            "[9007199254740991,9007199254740994]",
        ),
    ] {
        assert!(jcs::canonicalize_str(input).is_err());
        out.push(json!({"name": name, "input": input, "error": "unsafe_integer", "exact_integer_only": true}));
    }
    for (name, input) in [
        ("1e400 overflows a double", "[1e400]"),
        ("-1e400 overflows a double", "-1e400"),
    ] {
        assert!(jcs::canonicalize_str(input).is_err());
        out.push(json!({"name": name, "input": input, "error": "number_out_of_range"}));
    }
    out
}

fn key_json(name: &str, seed_start: u8, k: &Keypair) -> Value {
    json!({"name": name, "seed_hex": hex::encode(seed(seed_start)), "public_key": k.public_key_b64(), "key_id": k.key_id()})
}

type Mutation = Box<dyn Fn(&mut Value)>;

fn invalid_envelopes(valid: &Value) -> Vec<Value> {
    let cases: Vec<(&str, Mutation)> = vec![
        ("unknown field", Box::new(|e| e["extra"] = json!(true))),
        (
            "missing ref",
            Box::new(|e| {
                e.as_object_mut().unwrap().remove("ref");
            }),
        ),
        (
            "missing prev",
            Box::new(|e| {
                e.as_object_mut().unwrap().remove("prev");
            }),
        ),
        ("v is 2", Box::new(|e| e["v"] = json!(2))),
        ("unknown kind", Box::new(|e| e["kind"] = json!("action"))),
        ("seq is 0", Box::new(|e| e["seq"] = json!(0))),
        ("seq is a float", Box::new(|e| e["seq"] = json!(1.5))),
        (
            "seq is the float literal 1.0",
            Box::new(|e| e["seq"] = serde_json::from_str("1.0").unwrap()),
        ),
        (
            "seq is an unsafe integer",
            Box::new(|e| e["seq"] = json!(9_007_199_254_740_992u64)),
        ),
        (
            "missing project",
            Box::new(|e| {
                e.as_object_mut().unwrap().remove("project");
            }),
        ),
        (
            "project is not a project id",
            Box::new(|e| e["project"] = json!("prj_lowercase")),
        ),
        ("env is not test or live", Box::new(|e| e["env"] = json!("prod"))),
        ("prev set at seq 1", Box::new(|e| e["prev"] = json!(sha256(b"p").hex()))),
        ("prev null at seq 2", Box::new(|e| e["seq"] = json!(2))),
        ("agent has uppercase", Box::new(|e| e["agent"] = json!("Agent-A"))),
        ("agent starts with a dot", Box::new(|e| e["agent"] = json!(".agent"))),
        (
            "agent ends with a newline",
            Box::new(|e| e["agent"] = json!("agent-a\n")),
        ),
        (
            "time without milliseconds",
            Box::new(|e| e["time"] = json!("2026-11-13T10:00:00Z")),
        ),
        (
            "time with offset",
            Box::new(|e| e["time"] = json!("2026-11-13T10:00:00.000+01:00")),
        ),
        ("empty name", Box::new(|e| e["name"] = json!(""))),
        (
            "name of 129 characters",
            Box::new(|e| e["name"] = json!("x".repeat(129))),
        ),
        (
            "uppercase hex",
            Box::new(|e| e["content_hash"] = json!(sha256(b"c").hex().to_uppercase())),
        ),
        ("ref on a decision", Box::new(|e| e["ref"] = json!(sha256(b"r").hex()))),
        ("outcome without ref", Box::new(|e| e["kind"] = json!("outcome"))),
    ];
    cases
        .into_iter()
        .map(|(name, f)| {
            let mut e = valid.clone();
            f(&mut e);
            assert!(Envelope::parse(&e).is_err(), "{name}");
            json!({"name": name, "envelope": e})
        })
        .collect()
}

/// Every vector, as written to `spec/vectors.json`.
pub fn generate() -> Value {
    let fx = valid_fixture();
    let (ak, sk, ok) = (agent_key(), service_key(), other_key());
    let probe = sha256(b"signafaide");

    let signatures: Vec<Value> = [
        Domain::Record,
        Domain::Batch,
        Domain::Head,
        Domain::Anchor,
        Domain::Draft,
    ]
    .iter()
    .map(|&d| {
        json!({"domain": d.as_str(), "key": "service", "hash": probe.hex(),
                   "message_hex": hex::encode(sign::message(d, &probe)), "sig": sk.sign(d, &probe)})
    })
    .collect();
    let record_sig = sk.sign(Domain::Record, &probe);
    let cross_domain: Vec<Value> = ["batch", "head", "anchor", "draft"]
        .iter()
        .map(|d| json!({"sig_domain": "record", "verify_domain": d, "key": "service", "hash": probe.hex(), "sig": record_sig, "valid": false}))
        .collect();

    let records: Vec<Value> = fx
        .records
        .iter()
        .zip(sample_contents())
        .enumerate()
        .map(|(i, ((r, h), (_, _, _, content, store)))| {
            let ev = serde_json::to_value(&r.envelope).unwrap();
            json!({
                "content": content,
                "content_jcs": jcs::canonicalize(&content).unwrap(),
                "salt": sample_salt(i),
                "content_hash": r.envelope.content_hash,
                "stored": store,
                "envelope": ev,
                "envelope_jcs": jcs::canonicalize(&ev).unwrap(),
                "record_hash": h,
                "key_id": r.key_id,
                "sig": r.sig,
            })
        })
        .collect();

    let trees: Vec<Value> = (1..=7usize)
        .map(|n| {
            let items: Vec<Hash> = (0..n).map(|i| sha256(format!("item-{i}").as_bytes())).collect();
            let t = Tree::new(&items).unwrap();
            json!({
                "items": items,
                "leaf_hashes": items.iter().map(merkle::leaf_hash).collect::<Vec<_>>(),
                "root": t.root(),
                "paths": (0..n).map(|i| t.path(i)).collect::<Vec<_>>(),
            })
        })
        .collect();

    let (b1, b1h, b1sig) = &fx.batches[0];
    let b1v = serde_json::to_value(b1).unwrap();
    let rc0 = &fx.receipts[0];
    let headv = serde_json::to_value(&rc0.head).unwrap();
    let anchor = &fx.anchor.anchor;
    let anchor_core = serde_json::to_value(anchor.core()).unwrap();
    let root = anchor.root;

    let defaults =
        json!({"keys_document": {"keys": [service_key_entry()]}, "agent_keys_document": agent_keys_document()});
    let report = verify::verify_pack(&fx.pack, &Inputs::options(&json!({}), &defaults)).unwrap();
    assert!(report.passed(), "{}", report.to_text());
    let tampered: Vec<Value> = tampered_packs()
        .into_iter()
        .map(|(check, what, pack, inputs)| {
            let mut t = json!({"check": check, "tamper": what, "first_failed": check, "pack": pack});
            inputs.to_json(&mut t);
            let r = verify::verify_pack(&t["pack"], &Inputs::options(&t, &defaults)).unwrap();
            assert_eq!(r.first_failed(), Some(check), "{what}\n{}", r.to_text());
            t
        })
        .collect();
    let variants: Vec<Value> = variants()
        .into_iter()
        .map(|(name, pack, inputs)| {
            let mut t = json!({"name": name, "pack": pack});
            inputs.to_json(&mut t);
            let r = verify::verify_pack(&t["pack"], &Inputs::options(&t, &defaults)).unwrap();
            assert!(r.passed(), "{name}\n{}", r.to_text());
            t["expect"] = expected(&r);
            // The instance-start note (§7 check 4) is part of the expected chain detail.
            if let Some(n) = r.checks[3]
                .detail
                .split("; ")
                .find(|n| n.starts_with(INSTANCE_NOTE) || n.starts_with(CLEAN_RESTART_NOTE))
            {
                t["expect"]["chain_note"] = json!(n);
            }
            t
        })
        .collect();
    let pk: Pack = from_value(&fx.pack).unwrap();
    let st = pk.statement().unwrap();
    let export_statement = serde_json::to_value(&st).unwrap();
    let export_records_hash = st.records_hash;
    let export_hash = st.hash().unwrap();
    let registration = Registration {
        project: PROJECT.into(),
        env: Env::Live,
        agent: AGENT.into(),
        public_key: ak.public_key_b64(),
        valid_from: AGENT_KEY_FROM.into(),
        pq_public_key: None,
    };
    let rv = serde_json::to_value(&registration).unwrap();
    let rh = registration.hash().unwrap();
    let keys_created = "2026-11-13T11:00:00.000Z";
    let two_keys = vec![
        KeyEntry {
            key_id: ok.key_id(),
            public_key: ok.public_key_b64(),
            valid_from: "2026-12-01T00:00:00.000Z".into(),
            valid_to: None,
            pq_public_key: None,
        },
        service_key_entry(),
    ];

    let mut out = json!({
        "spec": "signafaide/v1",
        "about": "Generated by signafaide-core (cargo run --bin gen-vectors). Every implementation must reproduce these values byte for byte. Strings named *_jcs are the exact canonical UTF-8 text. A tampered entry's or variant's inputs: keys, agent_keys (null: none), trust_embedded_agent_keys, head, bitcoin (height -> {hash, header} as an explorer serves them), by_service, service_keys_plain_http, tsa_roots (spec 1.4: the RFC 3161 trust anchors, DER certificates in standard base64).",
        "jcs": jcs_cases(),
        "jcs_note": "Numbers are judged by their literal: an integer literal (no fraction, no exponent) beyond ±(2^53-1) is rejected; every other literal is a double. Entries with exact_integer_only need a parser that keeps integer literals (Python json, a BigInt-aware JS parser); plain JSON.parse cannot run them. A JavaScript SDK canonicalizing its own values rejects integer-valued numbers with 2^53 <= |x| < 1e21, because JSON.stringify writes those as integer literals.",
        "sha256": [
            {"utf8": "", "hex": sha256(b"").hex()},
            {"utf8": "abc", "hex": sha256(b"abc").hex()},
            {"utf8": "signafaide", "hex": probe.hex()},
        ],
        "time": [
            {"input": "2026-11-13T10:00:00.000Z", "unix_ms": time::parse("2026-11-13T10:00:00.000Z").unwrap()},
            {"input": "2024-02-29T23:59:59.999Z", "unix_ms": time::parse("2024-02-29T23:59:59.999Z").unwrap()},
            {"input": "2026-11-13T10:00:00Z", "error": "invalid_time"},
            {"input": "2025-02-29T00:00:00.000Z", "error": "invalid_time"},
            {"input": "2026-11-13T10:00:00.000+00:00", "error": "invalid_time"},
            {"input": "0000-01-01T00:00:00.000Z", "error": "invalid_time"},
        ],
        "time_clamp": time_clamp_cases(),
        "agent_names": {
            "valid": ["a", "agent-a", "billing.bot_2", "0", "a".repeat(64)],
            "invalid": ["", "Agent", "-a", ".a", "_a", "a b", "a/b", "a".repeat(65), "a\n", "agent-a\n"],
        },
        "project_ids": {"valid": [PROJECT], "invalid": ["prj_01jczq8z5x3v7n2m4k6h8g0f1d", "prj_01JCZQ8Z5X3V7N2M4K6H8G0F1", "prj_81JCZQ8Z5X3V7N2M4K6H8G0F1D", "prj_01JCZQ8Z5X3V7N2M4K6H8G0F1U"]},
        "keys": [key_json("agent", 0x00, &ak), key_json("service", 0x20, &sk), key_json("other", 0x40, &ok)],
        "signatures": signatures,
        "cross_domain": cross_domain,
        "records": records,
        "invalid_envelopes": invalid_envelopes(&serde_json::to_value(&fx.records[0].0.envelope).unwrap()),
        "merkle": {"trees": trees},
        "batch": {
            "batch": b1v,
            "batch_jcs": jcs::canonicalize(&b1v).unwrap(),
            "batch_hash": b1h,
            "batch_sig": b1sig,
            "record_hashes": fx.records[..3].iter().map(|r| r.1).collect::<Vec<_>>(),
            "root": b1.root,
            "proofs": fx.receipts[..3].iter().map(|r| json!({"index": r.index, "proof": r.proof})).collect::<Vec<_>>(),
        },
        "head": {"head": headv, "head_jcs": jcs::canonicalize(&headv).unwrap(), "head_hash": rc0.head.hash().unwrap(), "head_sig": rc0.head_sig},
        "receipts": fx.receipts,
        "anchor": {
            "anchor": anchor,
            "signed_part_jcs": jcs::canonicalize(&anchor_core).unwrap(),
            "anchor_hash": anchor.hash().unwrap(),
            "anchor_sig": fx.anchor.anchor_sig,
            "paths": fx.anchor.paths,
        },
        "ots": [
            {"name": "pending (calendar promise)", "digest": root, "base64": STANDARD.encode(pending_ots(&root)), "status": "pending", "calendars": [CALENDAR]},
            {"name": "confirmed (synthetic Bitcoin attestation)", "digest": root, "base64": STANDARD.encode(confirmed_ots(&root, 900_000)), "status": "confirmed@900000",
             "bitcoin": [{"height": 900_000, "merkle_root": confirmed_block_root_display(&root)}]},
            {"name": "more operations and attestations than allowed", "digest": root, "base64": STANDARD.encode(oversized_ots(&root)), "error": "ots_limit"},
        ],
        "ots_limits": {"max_proof_bytes": crate::ots::MAX_PROOF_BYTES, "max_nodes": crate::ots::MAX_NODES},
        "drand": [
            {"beacon": drand_round_123(), "valid": true},
            {"beacon": drand_vector_round(), "valid": true},
            {"beacon": {"chain": drand::QUICKNET_CHAIN, "round": 124, "randomness": drand_round_123().randomness, "signature": drand_round_123().signature}, "valid": false},
        ],
        "drand_time": [
            {"round": 33_920_212, "server_time": "2026-11-13T10:00:01.250Z", "valid": true},
            {"round": 33_920_212, "server_time": "2026-11-13T10:02:00.000Z", "valid": true},
            {"round": 33_920_212, "server_time": "2026-11-13T10:02:00.001Z", "valid": false},
            {"round": 33_920_212, "server_time": "2026-11-13T09:59:59.999Z", "valid": false},
            {"round": 4_000_000_000_000_000u64, "server_time": "2026-11-13T10:00:00.000Z", "valid": false},
            {"round": 0, "server_time": "2026-11-13T10:00:00.000Z", "valid": false},
        ],
        "keys_document": {"keys": [service_key_entry()]},
        "agent_keys_document": agent_keys_document(),
        "registration": {
            "registration": rv,
            "registration_jcs": jcs::canonicalize(&rv).unwrap(),
            "registration_hash": rh,
            "proof": ak.sign(Domain::Register, &rh),
            "rotation": {"key": "other", "key_id": ok.key_id(), "sig": ok.sign(Domain::Rotate, &rh)},
        },
        "keys_hash": {
            "keys": two_keys,
            "created": keys_created,
            "committed_jcs": jcs::canonicalize(&json!([{"key_id": service_key_entry().key_id, "public_key": service_key_entry().public_key, "valid_from": SERVICE_KEY_FROM}])).unwrap(),
            "keys_hash": service_keys_hash(&two_keys, time::parse(keys_created).unwrap()).unwrap(),
        },
        "max_clock_skew_ms": verify::MAX_CLOCK_SKEW_MS,
        "anchor_window_ms": verify::ANCHOR_WINDOW_MS,
        "drand_max_round": drand::MAX_ROUND,
        "export": {
            "statement": export_statement,
            "statement_jcs": jcs::canonicalize(&export_statement).unwrap(),
            "records_hash": export_records_hash,
            "statement_hash": export_hash,
            "export_sig": fx.pack["export_sig"],
            "result_line": report.result_line(),
        },
        "block_headers": [
            {"name": "Bitcoin's genesis block", "hash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
             "header": "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
             "merkle_root": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", "valid": true},
            {"name": "the genesis header with its nonce changed", "hash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
             "header": "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7d", "valid": false},
            {"name": "a header without the work its nBits claims", "hash": header_without_work_json(&[7; 32])["hash"], "header": header_without_work_json(&[7; 32])["header"], "valid": false},
        ],
        "pack": {"pack": fx.pack, "expect": expected(&report)},
        "tampered": tampered,
        "variants": variants,
        "check_ids": CHECKS.iter().map(|c| c.0).collect::<Vec<_>>(),
    });
    // Added here, not inside the macro above, which is at its expansion limit.
    out["tool_names"] = json!(tool_name_cases());
    out["checks"] = checks_vectors::generate();
    out["spec_1_3"] = checks_vectors::receipts_section();
    out["key_lifecycle"] = key_lifecycle(&out);
    out["hybrid"] = hybrid_section();
    out["calls"] = calls_cases();
    out["max_record_age_ms"] = json!(crate::calls::MAX_RECORD_AGE_MS);
    out["tool_names_note"] = json!("Tool declarations (spec 2.6). declared_name is the tool's name as a declaration holds it: the name itself up to 101 characters (Unicode code points), else its first 92 characters, a tilde and the first 8 hex characters of sha256(UTF-8 tool name). recorded_note and unrecorded_note are the envelope names of the two notes that declare the tool. A variant's expect.coverage is the report's coverage object and expect.coverage_lines its coverage lines, in order. Telemetry notes (spec 2.7): a variant's expect.telemetry is the report's telemetry object (agents with a telemetry note only) and expect.telemetry_lines its telemetry lines, in order.");
    out
}

/// Spec 1.2 hybrid signatures (§1, §2.4, §2.5, §5): the keys from their seeds, a signature per
/// domain, signatures that must fail, a hybrid registration, manifest, keys document and keys_hash.
/// ML-DSA-65 here is deterministic (FIPS 204, empty context); an implementation that signs hedged
/// (randomised) makes other, equally valid signatures, so it reproduces the keys and verifies the
/// signatures rather than reproducing them.
fn hybrid_section() -> Value {
    let (ak, sk, ok) = (hybrid_agent_key(), hybrid_service_key(), agent_key());
    let probe = sha256(b"signafaide");
    let key = |name: &str, ed: u8, pq: u8, k: &Keypair| {
        json!({"name": name, "seed_hex": hex::encode(seed(ed)), "pq_seed_hex": hex::encode(seed(pq)),
               "secret": k.secret_b64(), "public_key": k.public_key_b64(), "pq_public_key": k.pq_public_key_b64(), "key_id": k.key_id()})
    };
    let domains = [
        Domain::Record,
        Domain::Batch,
        Domain::Head,
        Domain::Anchor,
        Domain::Register,
        Domain::Rotate,
        Domain::AgentKey,
        Domain::Export,
        Domain::Draft,
        Domain::Ruling,
        Domain::Rules,
        Domain::Fingerprints,
    ];
    let signatures: Vec<Value> = domains
        .iter()
        .map(|&d| {
            let k = if matches!(d, Domain::Record | Domain::Register | Domain::Rotate | Domain::AgentKey | Domain::Draft) { ("agent", &ak) } else { ("service", &sk) };
            let sig = k.1.sign(d, &probe);
            assert_eq!(sign::verify(&k.1.public_key_b64(), k.1.pq_public_key_b64().as_deref(), d, &probe, &sig).unwrap(), sign::SigKind::Hybrid);
            json!({"domain": d.as_str(), "key": k.0, "hash": probe.hex(), "message_hex": hex::encode(sign::message(d, &probe)), "sig": sig})
        })
        .collect();
    let good = ak.sign(Domain::Record, &probe);
    let (ed, pq) = good.split_once('.').unwrap();
    let mut flipped = sign::b64url_decode(pq).unwrap();
    flipped[100] ^= 0x01;
    let other_domain = ak.sign(Domain::Draft, &probe);
    let classical = ok.sign(Domain::Record, &probe);
    // `pq_known`: whether the verifier knows the key's ML-DSA-65 half (it is hybrid) or not.
    let invalid = vec![
        json!({"name": "the ML-DSA-65 half stripped (a downgrade)", "key": "agent", "pq_known": true, "sig": ed}),
        json!({"name": "the ML-DSA-65 half with one bit changed", "key": "agent", "pq_known": true, "sig": format!("{ed}.{}", sign::b64url(&flipped))}),
        json!({"name": "the ML-DSA-65 half over another domain", "key": "agent", "pq_known": true, "sig": format!("{ed}.{}", other_domain.split_once('.').unwrap().1)}),
        json!({"name": "the Ed25519 half over another domain", "key": "agent", "pq_known": true, "sig": format!("{}.{pq}", other_domain.split_once('.').unwrap().0)}),
        json!({"name": "an empty ML-DSA-65 half", "key": "agent", "pq_known": true, "sig": format!("{ed}.")}),
        json!({"name": "a third part", "key": "agent", "pq_known": true, "sig": format!("{good}.AA")}),
        json!({"name": "a truncated ML-DSA-65 half", "key": "agent", "pq_known": true, "sig": format!("{ed}.{}", &pq[..pq.len() - 4])}),
        json!({"name": "a hybrid signature for a key known as classical only", "key": "agent", "pq_known": false, "sig": good}),
    ];
    for c in &invalid {
        let pqk = if c["pq_known"].as_bool().unwrap() {
            ak.pq_public_key_b64()
        } else {
            None
        };
        assert!(
            sign::verify(
                &ak.public_key_b64(),
                pqk.as_deref(),
                Domain::Record,
                &probe,
                c["sig"].as_str().unwrap()
            )
            .is_err(),
            "{}",
            c["name"]
        );
    }
    let registration = Registration {
        project: PROJECT.into(),
        env: Env::Live,
        agent: AGENT.into(),
        public_key: ak.public_key_b64(),
        valid_from: AGENT_KEY_FROM.into(),
        pq_public_key: ak.pq_public_key_b64(),
    };
    let rv = serde_json::to_value(&registration).unwrap();
    let rh = registration.hash().unwrap();
    let created = "2026-11-13T11:00:00.000Z";
    let keys = vec![service_key_entry(), hybrid_service_key_entry()];
    let committed = json!([
        {"key_id": hybrid_service_key_entry().key_id, "public_key": hybrid_service_key_entry().public_key, "valid_from": SERVICE_KEY_FROM, "pq_public_key": sk.pq_public_key_b64()},
        {"key_id": service_key_entry().key_id, "public_key": service_key_entry().public_key, "valid_from": SERVICE_KEY_FROM},
    ]);
    let keys_hash = service_keys_hash(&keys, time::parse(created).unwrap()).unwrap();
    assert_eq!(
        keys_hash,
        crate::hash::hash_json(&{
            let mut c = committed.as_array().unwrap().clone();
            c.sort_by(|a, b| a["key_id"].as_str().cmp(&b["key_id"].as_str()));
            json!(c)
        })
        .unwrap()
    );
    let mut sorted = committed.as_array().unwrap().clone();
    sorted.sort_by(|a, b| a["key_id"].as_str().cmp(&b["key_id"].as_str()));
    json!({
        "about": "Specification 1.2: hybrid keys sign with Ed25519 and ML-DSA-65 (FIPS 204, ML-DSA.Sign with an empty context) over the same message bytes, written <ed25519>.<ml-dsa-65>, each base64url without padding. A key is hybrid when the place the verifier learns it from gives its pq_public_key; a hybrid key's signature without a valid ML-DSA-65 half fails, and a classical key's (Ed25519 only) verifies as classical only. secret is the 64-byte Ed25519 seed followed by the ML-DSA-65 seed (xi), base64url. The signatures here are deterministic ML-DSA; hedged signatures from another implementation differ and verify the same.",
        "sizes": {"ml_dsa_65_public_key_bytes": sign::ML_DSA_65_PUBLIC_KEY_BYTES, "ml_dsa_65_signature_bytes": sign::ML_DSA_65_SIGNATURE_BYTES},
        "keys": [key("agent", 0x60, 0x80, &ak), key("service", 0xa0, 0xc0, &sk)],
        "signatures": signatures,
        "invalid_signatures": {"domain": "record", "hash": probe.hex(), "cases": invalid},
        "classical": {"domain": "record", "hash": probe.hex(), "public_key": ok.public_key_b64(), "sig": classical, "kind": "classical_only"},
        "registration": {
            "registration": rv,
            "registration_jcs": jcs::canonicalize(&rv).unwrap(),
            "registration_hash": rh,
            "proof": ak.sign(Domain::Register, &rh),
            "rotation": {"key": "classical agent key (seed 0x00..0x1f)", "key_id": ok.key_id(), "sig": ok.sign(Domain::Rotate, &rh)},
        },
        "agent_keys_document": hybrid_agent_keys_document(),
        "rotated_agent_keys_document": rotated_agent_keys_document(),
        "keys_document": hybrid_keys_document(),
        "keys_hash": {
            "keys_document": {"keys": keys, "pq_keys": pq_keys_of(&keys)},
            "created": created,
            "committed_jcs": jcs::canonicalize(&json!(sorted)).unwrap(),
            "keys_hash": keys_hash,
        },
    })
}

/// `key_lifecycle` (spec §5, §7): revocation and rotation cases that every implementation runs
/// (the Rust core and standalone verifier, the npm verifier, the SDKs' verify, "Verify in your
/// browser", and the TypeScript and Python tool-call checks runtime) and must answer identically.
fn key_lifecycle(v: &Value) -> Value {
    let sk = service_key_entry();
    let sid = sk.key_id.clone();
    let doc = |keys: Value, revoked: Option<Value>| {
        let mut d = json!({ "keys": keys });
        if let Some(r) = revoked {
            d["revoked"] = r;
        }
        d
    };
    let retired = json!([{"key_id": sid, "public_key": sk.public_key, "valid_from": sk.valid_from, "valid_to": "2026-11-01T00:00:00.001Z"}]);
    let revoked_doc = doc(
        json!([sk]),
        Some(json!([{"key_id": sid, "revoked_at": null, "reason": "compromised", "later": 1}])),
    );
    let defaults = json!({"keys_document": {"keys": [sk.clone()]}, "agent_keys_document": agent_keys_document()});
    let variant = |name: &str| {
        v["variants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == name)
            .unwrap()
            .clone()
    };
    let v30 = "tool-call checks: a protected call ruled allow by the witness, its outcome, the rule set version and the disclosed values";
    let v30_pack = variant(v30)["pack"].clone();
    let mut packs = Vec::new();
    for (name, base, inputs) in [
        ("the service key revoked: batches, heads, the export and the anchors it signed fail; keys_hash still matches", "pack", json!({"keys": revoked_doc})),
        ("variant 30 with its service key revoked: the rule set and the ruling fail too", v30, json!({"keys": revoked_doc})),
        ("the service key retired before the batches: its signatures after valid_to fail", "pack", json!({"keys": doc(retired.clone(), None)})),
        ("service keys from the pack (--trust-embedded-keys) with the release's pinned revoked ids", "pack", json!({"trust_embedded_keys": true, "revoked": [sid]})),
        ("service keys from the pack (--trust-embedded-keys), nothing revoked", "pack", json!({"trust_embedded_keys": true})),
        ("keys given (--keys) without the revocation, with the release's pinned revoked ids: they always apply", "pack", json!({"revoked": [sid]})),
    ] {
        let pack = if base == "pack" { v["pack"]["pack"].clone() } else { variant(base)["pack"].clone() };
        let mut t = inputs;
        t["name"] = json!(name);
        t["base"] = json!(base);
        let r = verify::verify_pack(&pack, &Inputs::options(&t, &defaults)).unwrap();
        assert!(!r.to_text().contains("keys_hash does not match"), "{name}");
        t["expect"] = expected(&r);
        // Which items failed, per check: the same in every implementation.
        t["expect"]["failed_items"] = r
            .checks
            .iter()
            .filter(|c| !c.failures.is_empty())
            .map(|c| (c.id.to_string(), json!(c.failures.iter().map(|f| f.item.clone()).collect::<Vec<_>>())))
            .collect::<serde_json::Map<_, _>>()
            .into();
        packs.push(t);
    }
    // Rule set acceptance (§10.2 step 3 and §7 check 8): the variant 30 rule set version.
    let item = v30_pack["rule_sets"][0].clone();
    let rs_hash = crate::hash::hash_json(&item["rules"]).unwrap();
    let issued = item["rules"]["issued"].as_str().unwrap().to_string();
    let mut rule_sets = Vec::new();
    for (name, keys, revoked) in [
        ("accepted with the key active and not revoked", json!([sk]), json!([])),
        ("refused: the signing key is revoked", json!([sk]), json!([sid])),
        (
            "refused: the signing key was retired before it was issued",
            retired.clone(),
            json!([]),
        ),
    ] {
        let ks: Vec<KeyEntry> = serde_json::from_value(keys.clone()).unwrap();
        let rv: Vec<String> = serde_json::from_value(revoked.clone()).unwrap();
        let j = crate::keyset::key_problem(
            &ks,
            &rv,
            item["service_key_id"].as_str().unwrap(),
            &issued,
            Domain::Rules,
            &rs_hash,
            item["sig"].as_str().unwrap(),
        );
        rule_sets.push(json!({"name": name, "item": item, "project": v30_pack["project"], "env": v30_pack["env"], "keys": keys, "revoked": revoked,
                              "expect": j.map(|_| "signature")}));
    }
    // A ruling (§3.5) as the tool-call checks runtime takes it from a receipt.
    let rec = v30_pack["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["receipt"].get("ruling").is_some())
        .unwrap();
    let receipt = rec["receipt"].clone();
    let g_hash = crate::hash::hash_json(&receipt["ruling"]).unwrap();
    let g_at = receipt["ruling"]["server_time"].as_str().unwrap().to_string();
    let mut rulings = Vec::new();
    for (name, keys, revoked) in [
        ("accepted", json!([sk]), json!([])),
        ("refused: the signing key is revoked", json!([sk]), json!([sid])),
        (
            "refused: the signing key was not active when it ruled",
            retired.clone(),
            json!([]),
        ),
        ("refused: a key the witness does not have", json!([]), json!([])),
    ] {
        let ks: Vec<KeyEntry> = serde_json::from_value(keys.clone()).unwrap();
        let rv: Vec<String> = serde_json::from_value(revoked.clone()).unwrap();
        let j = crate::keyset::key_problem(
            &ks,
            &rv,
            receipt["service_key_id"].as_str().unwrap(),
            &g_at,
            Domain::Ruling,
            &g_hash,
            receipt["ruling_sig"].as_str().unwrap(),
        );
        rulings.push(json!({"name": name, "receipt": receipt, "keys": keys, "revoked": revoked, "expect": j}));
    }
    // The shared fingerprint list (§11.2): its first update, signed by the service key.
    let first = v["checks"]["fingerprint_list"]["updates"][0].clone();
    let mut lists = Vec::new();
    for (name, keys, revoked) in [
        ("accepted", json!([sk]), json!([])),
        ("refused: the signing key is revoked", json!([sk]), json!([sid])),
        (
            "refused: the signing key was retired before it was issued",
            retired.clone(),
            json!([]),
        ),
    ] {
        let ks: Vec<KeyEntry> = serde_json::from_value(keys.clone()).unwrap();
        let rv: Vec<String> = serde_json::from_value(revoked.clone()).unwrap();
        let h = crate::hash::hash_json(&first["list"]).unwrap();
        let j = crate::keyset::key_problem(
            &ks,
            &rv,
            first["service_key_id"].as_str().unwrap(),
            first["list"]["issued"].as_str().unwrap(),
            Domain::Fingerprints,
            &h,
            first["sig"].as_str().unwrap(),
        );
        let held = checks::fingerprints::accept(&checks::fingerprints::Held::default(), &first, &ks, &rv);
        assert_eq!(held.is_ok(), j.is_none(), "{name}");
        lists.push(json!({"name": name, "apply": [first], "keys": keys, "revoked": revoked,
                          "expect": {"error": j.map(|_| "signature"), "seq": if j.is_none() { 1 } else { 0 }}}));
    }
    // The cross-check of a release's pinned keys against the published list (§7).
    let p = |k: Value| json!({"keys": [k]});
    let mut pk = serde_json::to_value(&sk).unwrap();
    pk["valid_to"] = json!("2026-12-01T00:00:00.000Z");
    let other = json!({"key_id": "03396219237f75a6", "public_key": "JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0", "valid_from": "2026-12-01T00:00:00.000Z", "valid_to": null});
    let with_to = |to: Value| {
        let mut k = serde_json::to_value(&sk).unwrap();
        k["valid_to"] = to;
        k
    };
    let pinned_plain = p(serde_json::to_value(&sk).unwrap()).to_string();
    let mut pinned_revoking = p(serde_json::to_value(&sk).unwrap());
    pinned_revoking["revoked"] = json!([{"key_id": "1111111111111111"}]);
    let pinned_revoking = pinned_revoking.to_string();
    let cases: Vec<(&str, String, Value)> = vec![
        (
            "the same keys",
            pinned_plain.clone(),
            p(serde_json::to_value(&sk).unwrap()),
        ),
        ("a newer key there", pinned_plain.clone(), json!({"keys": [sk, other]})),
        (
            "retired there: the valid_to applies",
            pinned_plain.clone(),
            p(with_to(json!("2026-12-01T00:00:00.000Z"))),
        ),
        (
            "a valid_to there later than the pinned one: the pinned (earlier) one stays",
            p(pk.clone()).to_string(),
            p(with_to(json!("2027-01-01T00:00:00.000Z"))),
        ),
        (
            "a valid_to there earlier than the pinned one: it applies",
            p(pk.clone()).to_string(),
            p(with_to(json!("2026-11-20T00:00:00.000Z"))),
        ),
        (
            "revoked there: applied and named",
            pinned_plain.clone(),
            json!({"keys": [sk], "revoked": [{"key_id": sid, "revoked_at": null, "reason": null, "later": 1}]}),
        ),
        (
            "revoked in the pinned file: always applied, the published ones added",
            pinned_revoking.clone(),
            json!({"keys": [sk], "revoked": [{"key_id": sid}]}),
        ),
        (
            "a pinned key missing there",
            pinned_plain.clone(),
            json!({"keys": [other]}),
        ),
        (
            "a pinned key with other bytes there",
            pinned_plain.clone(),
            p(json!({"key_id": sid, "public_key": other["public_key"], "valid_from": sk.valid_from, "valid_to": null})),
        ),
        (
            "a valid_to there that is a number",
            pinned_plain.clone(),
            p(with_to(json!(5))),
        ),
        (
            "a valid_to there that is not a time",
            pinned_plain.clone(),
            p(with_to(json!("tomorrow"))),
        ),
        (
            "a revoked that is not a list",
            pinned_plain.clone(),
            json!({"keys": [sk], "revoked": {"key_id": sid}}),
        ),
        (
            "a revoked entry with a number for revoked_at",
            pinned_plain.clone(),
            json!({"keys": [sk], "revoked": [{"key_id": sid, "revoked_at": 5}]}),
        ),
        ("not a keys document", pinned_plain.clone(), json!({"key": []})),
    ];
    let cross: Vec<Value> = cases
        .into_iter()
        .map(|(name, pinned, published)| {
            let expect = crate::keyset::cross_check_json(&pinned, &published.to_string());
            json!({"name": name, "pinned": serde_json::from_str::<Value>(&pinned).unwrap(), "published": published, "expect": expect})
        })
        .collect();
    json!({
        "about": "Spec 5 and 7: service key revocation and rotation, the same in every implementation. packs: base is \"pack\" or a variant's name; keys and trust_embedded_keys as for variants; revoked: the release's pinned revoked ids, which every verifier applies whatever the keys' source (the keys document's ids are applied too); expect as for variants, plus failed_items: the items that failed, per check. rule_sets, rulings, fingerprint_lists: keys and revoked are the service keys and revoked ids the client holds; expect is null when accepted, else the refusal (rule sets and lists: signature; rulings: unknown_key, revoked, not_active or signature, judged in that order); a list's expect also holds the seq held after. cross_check: a release's pinned keys document against the published one; expect is {unreadable: true}, {differ: [problems]}, or the newer key ids, the retirements applied, the revoked ids named, and the keys and revoked ids verified with. stale_transitions (spec 8): a held rule set's or list's stale state {since, refused, retry, confirmed when true}, an event (signer_bad, refused, verified, pull_done, merge, unsigned, network, keys_changed, resaved), whether an object is held, and now; expect is the state after.",
        "packs": packs,
        "rule_sets": rule_sets,
        "rulings": rulings,
        "fingerprint_lists": lists,
        "cross_check": cross,
        "stale_transitions": stale_transitions(),
    })
}

/// `key_lifecycle.stale_transitions` (spec §8): the one transition of a held rule set's or list's
/// stale state, as both SDKs implement it (`staleTransition`, `stale_transition`).
fn stale_transitions() -> Value {
    serde_json::from_str(r#"[{"name": "the held object's signer revoked or no longer held: the clock starts", "state": {"since": null, "refused": null, "retry": null}, "event": {"type": "signer_bad"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-21T12:00:00.000Z", "refused": null, "retry": null}}, {"name": "the signer still bad: an earlier since stays", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null}, "event": {"type": "signer_bad"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null}}, {"name": "a refused signed item: the clock starts, the refusal kept for the words, a wait of 60 s", "state": {"since": null, "refused": null, "retry": null}, "event": {"type": "refused", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-21T12:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:01:00.000Z"}}}, {"name": "refused again: since stays, the refusal overwritten, the wait doubles", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 3, "until": "2026-11-21T11:59:00.000Z"}}, "event": {"type": "refused", "refused": {"cause": "unknown_key", "step": "signature", "key_id": "0f1e2d3c4b5a6978", "offered": 4}}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "unknown_key", "step": "signature", "key_id": "0f1e2d3c4b5a6978", "offered": 4}, "retry": {"failures": 4, "until": "2026-11-21T12:08:00.000Z"}}}, {"name": "the wait never passes an hour", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 10, "until": "2026-11-21T11:59:00.000Z"}}, "event": {"type": "refused", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 11, "until": "2026-11-21T13:00:00.000Z"}}}, {"name": "a wait ending more than an hour from now ends an hour from now", "state": {"since": null, "refused": null, "retry": {"failures": 2, "until": "2027-01-01T00:00:00.000Z"}}, "event": {"type": "network"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": null, "refused": null, "retry": {"failures": 2, "until": "2026-11-21T13:00:00.000Z"}}}, {"name": "an unsigned answer (304, null, empty) neither starts nor clears", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}, "event": {"type": "unsigned"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}}, {"name": "a network error neither starts nor clears", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}, "event": {"type": "network"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}}, {"name": "a key list change neither starts nor clears", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}, "event": {"type": "keys_changed"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}}, {"name": "a re-save neither starts nor clears", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}, "event": {"type": "resaved"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}}}, {"name": "only a verified object written clears, the wait too", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:05:00.000Z"}, "confirmed": true}, "event": {"type": "verified"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": null, "refused": null, "retry": null}}, {"name": "a since in the future counts as now", "state": {"since": "2999-01-01T00:00:00.000Z", "refused": null, "retry": null}, "event": {"type": "unsigned"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-21T12:00:00.000Z", "refused": null, "retry": null}}, {"name": "nothing held: a refusal waits but starts no clock", "state": {"since": null, "refused": null, "retry": null}, "event": {"type": "refused", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}}, "held": false, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": null, "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:01:00.000Z"}}}, {"name": "nothing held: a second refusal doubles the wait, still no clock", "state": {"since": null, "refused": {"cause": "step", "step": "reset", "key_id": null, "offered": null}, "retry": {"failures": 1, "until": "2026-11-21T11:59:30.000Z"}}, "event": {"type": "refused", "refused": {"cause": "step", "step": "reset", "key_id": null, "offered": null}}, "held": false, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": null, "refused": {"cause": "step", "step": "reset", "key_id": null, "offered": null}, "retry": {"failures": 2, "until": "2026-11-21T12:02:00.000Z"}}}, {"name": "nothing held: no signer, no clock", "state": {"since": null, "refused": null, "retry": null}, "event": {"type": "signer_bad"}, "held": false, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": null, "refused": null, "retry": null}}, {"name": "two processes: the earlier since stays", "state": {"since": "2026-11-21T12:00:00.000Z", "refused": null, "retry": null}, "event": {"type": "merge", "since": "2026-11-20T00:00:00.000Z"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null}}, {"name": "two processes: a since in the future from the other counts as now", "state": {"since": null, "refused": null, "retry": null}, "event": {"type": "merge", "since": "2999-01-01T00:00:00.000Z"}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-21T12:00:00.000Z", "refused": null, "retry": null}}, {"name": "a pull that began stale and did not clear: the mark is confirmed (noted from now on)", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null}, "event": {"type": "pull_done", "stale_before": true}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null, "confirmed": true}}, {"name": "a pull that began fresh: not confirmed (a one-off glitch is never noted)", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null}, "event": {"type": "pull_done", "stale_before": false}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null}}, {"name": "a refusal keeps the confirmation", "state": {"since": "2026-11-20T00:00:00.000Z", "refused": null, "retry": null, "confirmed": true}, "event": {"type": "refused", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}}, "held": true, "now": "2026-11-21T12:00:00.000Z", "expect": {"since": "2026-11-20T00:00:00.000Z", "refused": {"cause": "step", "step": "prev", "key_id": "a1b2c3d4e5f60718", "offered": 3}, "retry": {"failures": 1, "until": "2026-11-21T12:01:00.000Z"}, "confirmed": true}}]"#).unwrap()
}

#[cfg(test)]
mod shared_receipts {
    use super::*;

    /// 1.2: a `/2` pack's shared batches and heads put back into its receipts give exactly the
    /// receipts the witness signed (what replay and other readers show); a `/1` pack is untouched.
    #[test]
    fn a_compact_pack_expands_to_the_signed_receipts() {
        let f = build(Build::Hybrid);
        let full = pack_records_full(&f.pack).unwrap();
        let got: Vec<Receipt> = full.iter().map(|r| from_value(&r["receipt"]).unwrap()).collect();
        assert_eq!(got, f.receipts);
        assert_eq!(f.pack["batches"].as_array().unwrap().len(), 2);
        let v = build(Build::Valid);
        assert!(v.pack.get("batches").is_none() && v.pack.get("receipt_heads").is_none());
        assert_eq!(
            &pack_records_full(&v.pack).unwrap(),
            v.pack["records"].as_array().unwrap()
        );
    }
}
