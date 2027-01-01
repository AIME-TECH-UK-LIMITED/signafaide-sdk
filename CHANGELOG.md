# Changelog

Notable changes to the signafAIde SDK: the TypeScript and Python packages, the MCP server, the Rust core and verifier, the Claude Code plugin and the protocol spec.
Every release shares one version number and is a git tag; changes to the spec (`spec/SPEC.md`) are noted with the release that made them.
Records and packs written by a version verify with that version and later ones, unless an entry says otherwise.

## v0.8.1 (2027-01-01)

A small release: the hosted witness's old service key now has its end date in every package. On 30 December 2026 at 02:14 UTC the witness switched to the hybrid key `70598609b1e97f23` (Ed25519 + ML-DSA-65), which 0.7.0 and 0.8.0 already know. No code, protocol, setting or file format changes: records, packs, anchors, rule sets and receipts from earlier versions verify as they did.

**What to do.** On 0.7.0 or 0.8.0: nothing breaks if you stay; upgrade when convenient, and use 0.8.1 to check packs with `--offline`. On 0.6.0 or older: upgrade now. Those versions do not know the new key, so since the switch they refuse every call to a protected tool (one wrapped with `protect`, or set to Stop in the console).

- The hosted witness's old service key `7eb0111937aeef44` (Ed25519 only) is pinned with its end, 2026-12-30T02:14:35.854Z. Every verifier and SDK refuses a signature by it for that time or later, offline too; records, packs and anchors it signed before verify as they did. Versions up to 0.8.0 pin it with no end: `signafaide-verify` applies the end from the published list when it is online but not with `--offline`, and the SDKs' checks before a call do not apply it.
- The GitHub Action examples pin the action's v0.8.0 commit (they still pinned v0.7.0).
- Development only: dependency alerts cleared, and a new version of a dependency waits 7 days before this repository takes it. Neither changes the code or the dependencies you install. The source files do show them: the Python sdists hold the new tests, and `signafaide`'s also its `uv.lock` and uv settings; the npm `signafaide` package's `package.json` has a newer `@openai/agents-core` in its dev dependencies and a newer `tar` override, both of which npm ignores when you install the package.

## v0.8.0 (2026-12-17)

Public-sector frameworks, and spec 1.4: an RFC 3161 time-stamp token beside OpenTimestamps. Records and packs written by 0.7.0 verify unchanged; a pack whose anchors hold a token (`tsa`) needs a verifier of 0.8.0 or later.

- GOV.UK Notify (Python `signafaide.govuk_notify.wrap_notify`, TypeScript `wrapNotify`): records the four sends of the Notify client under `notify_send_email`, `notify_send_sms`, `notify_send_letter` and `notify_send_precompiled_letter`, with `recipient_origin` (whether the recipient appears in the user's instruction; signafAIde has no data-origin tracking, so the origin is a field a rule reads) and Notify's `notification_id` in the outcome. `templates/govuk-notify` holds a local rule that blocks a recipient not in the instruction and a witness rule that holds a bulk send for a person. The TypeScript wrapper's records hold the response's `data`, never the signed request: the TypeScript `Spec.call` gains the output picker the Python one has.
- Microsoft Agent Framework (Python): `signafaide.agent_framework.SignafaideMiddleware`, a function middleware that records, checks and protects every function call, MCP tools included. Agent Framework's own `execute_tool` spans are recorded by the span processor too, once per call with the middleware.
- Strands Agents: `signafaide.strands.SignafaideHooks`, a hook provider that swaps in a recording copy of each tool before it runs, MCP tools included.
- Amazon Bedrock Agents: `signafaide.bedrock.action_group`, a decorator for an action group's Lambda handler; a call that does not run answers the agent with a failed response. Docs for running on Bedrock AgentCore.
- Azure AI Foundry: a test with the real `azure-ai-agents` instrumentation shows that Foundry's tracing records no tool call (no `execute_tool` span), so the span processor cannot; Foundry function tools are plain functions, and `wrap_tools` records them. No new wrapper.
- `signafaide protect` names Agent Framework and Strands `@tool` functions by their import.
- Spec 1.4 (§4.1): an anchor's optional `tsa`, an RFC 3161 token over the same `anchor_hash` the OpenTimestamps proof covers. Every verifier checks it offline against the trust anchors given with `--tsa-roots` (no default; without it a token is not checked); a verified token fixes the anchor's time (`rfc3161@<genTime>` on check 11). The Rust core reads the token itself and checks signatures with RustCrypto `rsa`, `p256` and `p384` (feature `tsa`, on by default); Python with `cryptography`, TypeScript with BigInt RSA and `@noble/curves`. `spec/tsa/` holds the test TSA made with OpenSSL; `spec/vectors.json` gains five variants and six tampered packs (95 in all).
- **Breaking for Rust struct literals:** `signafaide_core::Anchor` has a new public field, `tsa: Option<String>` (spec 1.4, serialized only when present, never `null`). Code that builds an `Anchor` with a struct literal must set it (`tsa: None` keeps the old meaning); code that reads anchors, or builds them with `..` from another value, is unchanged. `tsa::accept_response` also takes the witness's trust anchors as a new last argument (`None` keeps the old checks). The JSON, the packs and the Python and TypeScript SDKs are unaffected.
- The witness's side of spec 1.4 in the Rust core: `tsa::request` builds the `TimeStampReq` (SHA-256 imprint over `anchor_hash`, a 64-bit nonce, `certReq`, an optional policy) and `tsa::accept_response` accepts a `TimeStampResp` only as §4.1 says (granted, the same imprint and nonce, `genTime` within 300 s, nothing a verifier would fail or could not check, and, given the witness's own trust anchors, a chain to one of them), so the witness keeps a token every verifier reads the same way.
- Spec 1.4 review: every verifier reads the times of a token and its certificates as ASCII digits only (a multi-byte character there panicked the Rust core; a sign in a year split the verdicts) and year 0 as year 0 (Python raised, TypeScript read it as 1900); takes an RSA public exponent only odd and from 3 to 2^33 − 1, judged before any arithmetic (Python and TypeScript took any, at a cost the token chose); refuses standard base64 with bits set past its end in `tsa` and `ots`, as the Rust core did; uses an issuer certificate only with `keyCertSign` when it has a key usage, and no certificate with a critical extension it does not know; and in check 11 reports a confirmed proof with the others when its anchor also has a verified token (it was left out, so `confirmed@` could name an earlier block). New vectors for each, and a `tsa` fuzz target.
- Spec 1.4 review, round 2: a certificate's outer signature algorithm is read in step 1 and must equal the one it signs, so a malformed one fails the token in every verifier (the Rust core reported it `not checked`); the TSTInfo, the signing-certificate attribute and a certificate's extensions wrapper take nothing after their fields; a day past the end of its month (31 February) is no date; a `tsa` longer than the base64 of 65,536 bytes is refused before it is decoded; and a verifier checks at most 16 certificate signatures for one token's chain, each pair once, so a token full of would-be issuers with costly keys stays cheap (a hostile 64 KB token: Rust about 700 ms to 35 ms, Python about 250 ms to 30 ms, TypeScript about 1.9 s to 165 ms).
- GOV.UK Notify, review round 2: recipient matching is ASCII only and the same in both SDKs (lookalikes and zero-width or control characters never match); a letter needs every non-empty address line in the instruction, and a first line that is only a postcode or one character never matches; `+44 (0)` is read as `0`, and a recipient with letters is no phone number. `spec/notify-recipient-cases.json` holds the shared cases.
- The MCP quickstart (`signafaide_quickstart`, local and hosted) knows the frameworks `agent-framework`, `strands` and `bedrock-agents` (Python snippets; other languages get the plain one), and `signafaide_setup` detects Agent Framework and Strands projects. `spec/guidance.json` lists them.
- The Rust core's test vectors (`signafaide_core::vectors`, the `gen-vectors` binary) are behind a new feature, `vectors`, on by default. They embed the test TSA's files from `spec/tsa`, outside the crate, so the verifier's sdist (which holds only `core/` and `verifier/`) failed to build; the verifier now builds the core without them. A crate that uses `vectors` with `default-features = false` must turn it on.
- Docs for each in `docs/frameworks/` and `docs/rfc-3161-timestamps.md`; runnable examples in `examples/microsoft-agent-framework`, `examples/strands-agents` and `examples/bedrock-action-group`.

- The Claude Code plugin (0.7.2) no longer points the user to the local MCP server (`signafaide agent setup`) for explaining one record's ruling: the Claude directory refuses a plugin whose text adds an MCP server it does not declare. `signafaide status`, `verify` and `check` still show the rules and rulings.
- The Claude Code plugin (0.7.1) is the skill only: it no longer includes the hosted MCP server, so installing it connects Claude to nothing. The hosted MCP server (`https://api.signafaide.co.uk/mcp`) is unchanged and can still be added by hand; the local MCP server from `signafaide agent setup` is unchanged.
- TypeScript verifier: an agent-keys document or pack whose `format` is not a string (for example an object with a broken `toString`) is refused with its usual message instead of crashing with a TypeError. Found by the new fuzz test.
- This repository's copy of the GitHub Action said 0.6.0 as its default version while the published action v0.7.0 already ran 0.7.0; its default now follows the release (0.8.0 here, used from the next action release), and the release check covers it.

## v0.7.0 (2026-12-04)

Spec 1.3: checks an agent cannot skip (`spec/SPEC.md` §12). Records stay `v: 1`, and records and packs written by 0.6.x verify with 0.7.0 unchanged. It is not purely additive: once a project's rule set has an emergency stop on, or a tool definition a person approved (`reviewed`), SDKs before 0.7.0 refuse its versions, keep the version they hold and take no rule update until they are updated (a version with no stop on and no review has neither key, so they keep working until then). A pack that holds anything new (a held call's approval, an emergency stop record, a ruling with basis `hold` or `stop`, a `stop` check entry, a 1.3 `found` code, an outcome ruling `approved`) needs a 0.7.0 verifier. 0.7.0 replaces 0.6.1, which was not published.

- Check receipts (§12.1): when the witness allows a strict call, it also signs a check receipt bound to the agent's key id, the tool, a salted hash of the call's arguments (`args_hash`, sent beside the record, never in a pack) and the record, valid for 5 minutes. The SDK hands it to the tool: in the same process while the wrapped function runs (Python a context variable, TypeScript `AsyncLocalStorage`), or for an MCP server in `params._meta["uk.co.signafaide/receipt"]`. The tool side verifies it with the pinned service keys (hybrid keys need both halves): Python `@requires_receipt` and `check_receipt`, TypeScript `requireReceipt`, `checkReceipt` and `receiptGuard` (an MCP server's tool handler). A call with no receipt, a receipt for other arguments or other disclosed values, an expired or reused receipt, or one not signed by a service key is refused with `receipt_refused` and the reason (`missing`, `malformed`, `not_signed`, `other_project`, `other_tool`, `other_agent`, `other_arguments`, `expired`, `reused`); the message says that the tool runs only through signafAIde in strict mode with the witness reachable. The tool side refuses a receipt for another project or env (`other_project`), since the witness signs receipts for every project, free sandboxes included: it uses the project and env the SDK on that machine learned for its API key, or the `project` and `env` it is given, and refuses every receipt while it knows neither. A receipt is used once per process, or once per machine with a shared directory (`used_dir`, `usedDir`); a tool served by several machines behind a load balancer can accept it once on each within its 5 minutes. In test mode a call with no receipt runs, as strict calls run without a ruling there.
- The gateway forwards a strict `tools/call` only with a check receipt that verifies for that tool, those arguments and its own project and env, and hands it to the server in `_meta`. A strict call under `fail: open` that got no ruling has no receipt: the gateway does not forward it and answers `receipt_refused`, naming `fail: open`.
- A witness before spec 1.3 (a self-hosted 0.6 witness) refuses `args_hash` in its record schema. The SDK then sends the records again without it, stops sending it to that witness for the rest of the process and prints one warning: strict calls still get their ruling there, but no check receipt, so a tool that requires one refuses them.
- Holds and signed approvals (§12.2): a rule's action can be `hold`. The witness rules a held call `block` with basis `hold`; the SDK waits up to 15 minutes (`hold_timeout_ms` in the checks file sets it lower) and asks `GET /v1/approvals/{record_hash}`. A developer, admin or owner approves or rejects it in the console (Held calls); the witness signs the approval naming the console user by id (`usr_<id>`), the tool and the exact arguments hash. An approved call runs with its check receipt and its outcome says `ruling: approved`; a rejected one raises `blocked` (`check: approval`); one nobody decided in time raises `hold_expired`. While an emergency stop covers the project or the agent, the console refuses to approve a held call (409; rejecting still works), and an SDK that receives an approval checks the stop in the rule set again and does not run the call if it is on. Exports carry the approval on the decision's receipt and bind it in the export statement (`approvals`), so an approval cannot be taken out of a pack; `"approval": null` fails the pack in every verifier. Every verifier checks it and reports `held call approved by usr_42 (admin) at ...`.
- Emergency stop (§12.3): one console switch per project and env and one per agent stops every protected tool. Developers switch it on; only admins and owners lift it. Each switch is a signed stop record and a new rule set version with `stop`: the witness rules the next strict call `block` with basis `stop` (in watch mode too), and a client that fetched the version blocks the call itself with a `stop` check entry, also when the witness cannot be reached. Exports carry the stop records (bound by the export statement); verifiers report each switch. The switch and Approve work on every plan, also in a project without a live rule set beside another project's. Revoking a key is still a separate thing.
- Tool rules (§12.4): one shared, deterministic rule set, `spec/tool-rules.json` (shipped in both SDKs), reads what an agent is shown of a tool: instructions aimed at the model, role and system-prompt claims, fake tool results, coercion to call tools, secrecy, exfiltration cues, web and email addresses, zero-width, bidi and tag characters, look-alike letters in a word, hidden markup and whitespace padding, base64 blobs, length and repetition, and sentences that instruct the model added since this machine approved the tool. Each rule has an id and a reason, named in the `blocked` error and at the gateway; records carry only the `found` codes (`long_description`, `hidden_text`, `embedded_address`, `mixed_scripts`, `changed_instruction`, beside the 1.1 codes). No model reads a tool and no text leaves the machine. `spec/tool-rules-cases.json` holds the cases for each rule and a corpus of ordinary descriptions that no rule flags; both SDKs pass every case. A flagged tool is refused until a person approves that exact definition in the console (Flagged tools), which publishes it in the rule set's `reviewed`.
- Pins two new hybrid (Ed25519 + ML-DSA-65) service keys of the hosted witness: `70598609b1e97f23` and the spare `8c0a89ffd861a094`, both valid from 10 December 2026. The witness switches to `70598609b1e97f23` after this release, at or after 2026-12-10T12:00:00.000Z; until then it signs with `7eb0111937aeef44`. Anchors made from 10 December 2026 count the new keys in their `keys_hash`, so verifying them needs `signafaide-verify` 0.7.0 or later.
- `spec/vectors.json` has a `spec_1_3` section (signatures over the new domains `check_receipt`, `approval` and `stop`, arguments hashes, the tool side's verdict on each receipt case, approvals, stop records, rule sets with `hold`, `stop` and `reviewed`, rulings with basis `hold` and `stop`, envelopes, words), a pack variant with a held call, its approval and stop records, receipt cases for another project and the other env, and tampered packs (89 in all) for a changed approval, a dropped stop record, an approval taken out, `approval: null` with or without its signature, and identity statements with a bad signature or for a person the pack does not name.
- Identity statements (§12.5): an export can include, signed, the email of each person its approvals and stop records name (`signafaide export --identities`, the console's export checkbox for owners and admins, `GET /v1/export?identities=true` for a key an owner or admin allowed to export values and emails). Every verifier checks them and prints the email beside `usr_<id>`; one that does not verify fails the pack.

## v0.6.0 (2026-12-03)

Spec 1.2: post-quantum signatures beside Ed25519. Records and packs written by 0.5.x and earlier verify with 0.6.0 unchanged (reported as classical only); packs, manifests and signatures from hybrid keys need 0.6.0 or later.

- Hybrid keys: every key the SDK makes from now on (an agent's first key, `keys create`, `keys rotate`, a repair's new key) is an Ed25519 key with an ML-DSA-65 key (NIST FIPS 204) beside it, each from its own seed. It signs every item with both, over the same bytes, written `<Ed25519>.<ML-DSA-65>` in the same fields as before. A key made before 0.6.0 keeps signing classically until it is rotated; it is never rotated by itself. When the SDK or the CLI loads such a key it prints one line on stderr, once per process, that the key is classical and that `signafaide keys rotate` makes it hybrid (a quiet recorder prints nothing).
- The ML-DSA-65 public key travels with the key: `pq_public_key` in the registration (`POST /v1/agents`), in the agent-key manifest (format `signafaide-agent-keys/2`, self-signed with both halves), in a pack's agent keys and in the key file; `pq_keys`, a sibling of `keys`, in the service keys document; `service_pq_keys` in a pack (format `signafaide-pack/2`). Anchors' `keys_hash` covers a hybrid service key's ML-DSA-65 key.
- No downgrade: whether a key is hybrid comes from where the verifier learns the key, never from the signature. A hybrid key's signature without its ML-DSA-65 half, or with a bad one, fails in every verifier (Rust core and `signafaide-verify`, Python, TypeScript, the npm verifier); a key the customer's manifest and the pack disagree on fails its records.
- A `signafaide-pack/2` holds each batch's and each receipt head's signature once, in `batches` and `receipt_heads`; its receipts refer to them by `batch_hash` and `head_hash`. A hybrid signature is about 4.4 KB, so a pack no longer repeats two of them per record. `signafaide-pack/1` packs are written exactly as before.
- Every verifier reports the signature kinds of a pack: `signatures: records: <h> hybrid (Ed25519 + ML-DSA-65), <c> classical only (Ed25519); export statement: ...`, and `signatures` in `--json`. A classical-only record still passes.
- Libraries: the Rust core uses RustCrypto `ml-dsa` 0.1.2, Python `cryptography` 48 or later (now the minimum). TypeScript uses Node's own ML-DSA-65 (`node:crypto`, OpenSSL) on Node 24.7 and later, and `@noble/post-quantum` 0.7.1 elsewhere (older Node, browsers, edge runtimes); both give the same keys and verify each other's signatures.
- The service's security event export to a SIEM stays Ed25519 only, so each event still fits Splunk's default 10,000-byte event.
- A pack's `service_pq_keys` holds only the service keys that made an ML-DSA-65 signature in it, so a hybrid key published ahead of the witness's switch leaves its packs `signafaide-pack/1`.
- Every reader judges a pack the same way: `batches`, `receipt_heads` or `service_pq_keys` in a `/1` pack, even empty, an empty `service_pq_keys` in a `/2` pack, and a shared entry that cannot be written in JCS make it malformed; a record signature that is not the §1 form fails check 1 in the Rust core too.
- base64url is read canonical only in Python and TypeScript too (unused trailing bits zero), as the Rust core always did: a public key or signature has exactly one spelling.
- Python: on a `cryptography` build without ML-DSA-65 (one built against OpenSSL older than 3.5), making or using a hybrid key, rotating a key, or verifying a pack with ML-DSA-65 keys stops with one clear error naming the cause and the fix (the PyPI wheel, `cryptography>=48`); no classical key is made instead, a rotation leaves the old key in place, and classical keys keep recording.
- Rust: `ml-dsa` is built with `zeroize`, so the ML-DSA-65 seed and expanded key (and those of a clone) are wiped when dropped, as the Ed25519 key already was.
- TypeScript: `keysDocument(keys, revoked)` writes a key set read by `serviceKeySet` back as a keys document (`pq_keys` beside `keys`).
- The drand round's BLS signature is drand's own and stays as drand signs it; it is only verified.
- The witness refuses a record whose time is more than 7 days (`MAX_RECORD_AGE`, spec §3.1, §9) before the `server_time` of the batch it would join, with the new error code `too_old` (400), whose error object names the record. A record already accepted keeps its receipt when sent again. This is a service policy, not a property of the records: packs and verification do not change. The Python and TypeScript SDKs (the MCP server and the gateway use the TypeScript one) never retry such a record: when this machine's clock agrees it is that old, they set it aside in `.signafaide/held/` with the newer unsent records of its chain (kept, still verifiable with `signafaide verify`), write a signed `signafaide.repair` note with code `too_old` that marks the gap (same key, no rotation), print one warning line, and the agent's newer records ship. When this machine's clock says the record is newer, the chain stays blocked and `signafaide repair` sets the records aside without a new key. `vectors.json` has `max_record_age_ms`.
- Calls with uncertain outcomes (spec §2.9): `idempotency` on `record`, `protect` and `wrap_tool(s)` / `wrapTool(s)`, and `signafaide gateway --idempotency`, record each call's idempotency key (from a named argument, or generated from the tool and its arguments) in its decision's content, and its state in its outcome's (`confirmed`, with `provider_ref` from a `receipt` pointer; `unknown`; `not_run`). A retry links to the key's earlier call. Reserved notes (`signafaide.retry/...`, `signafaide.call_unknown/...`, `signafaide.retry_refused/...`) say the same for hash-only records. A retry rule refuses a retry while the earlier call is unknown (or also once confirmed); it is Calibrating by default (`on: false`: the call runs and one line says it would have been refused). `signafaide status` and `signafaide prove` show the states and retries. Records and packs do not change. `vectors.json` `calls.generated_keys` has the keys.
- `spec/vectors.json` has a `hybrid` section (keys from seeds, a signature per domain, the cases that must fail, a registration, manifests, a keys document, a `keys_hash`), 4 hybrid pack variants and 23 hybrid tampered packs (6 for the shared batch and head signatures, 7 for the readers' agreement on malformed packs and non-canonical base64url).

## v0.5.9 (2026-11-24)

Spec stays 1.1; records do not change. The skill and the plugin follow the Anthropic Software Directory Policy more closely.

- The skill no longer suggests mentioning signafAIde when the user has not asked for it.
- When `protect` offers the project note (CLAUDE.md / AGENTS.md, read by later coding sessions), No is now the default, and the skill says that `protect` offers it; the skill tells a coding agent not to run `agent setup` itself, since it changes CLAUDE.md and the MCP configuration.
- The skill says the gateway is for the application's agent, not the coding session, and only with the user's agreement.
- The plugin README matches the skill, and lists example prompts and how to try it without an account.

## v0.5.8 (2026-11-24)

Spec stays 1.1; records do not change. The coding-agent skill and the plugin follow the Anthropic Software Directory Policy.

- The skill, the Claude Code plugin, the Cursor and Gemini manifests and the MCP quickstart tool describe when to use signafAIde narrowly: when the user asks to add it, to check or block an AI agent's tool calls, or for a signed audit trail. Before, they fired on any tool that pays, deletes, sends or runs commands.
- The skill tells a coding agent to add signafAIde, install it or run its commands only once the user has asked for it and agreed; otherwise it may mention it once and leave the decision to the user.
- `protect` without a person at a terminal (a coding agent's `--yes`) no longer writes the project note to AGENTS.md or CLAUDE.md; a person running `protect` or `init` in a terminal is still offered it.

## v0.5.7 (2026-11-24)

Spec stays 1.1; records do not change. No change to how the SDK or the verifiers behave.

- The conformance script makes its test HTTPS certificate with `openssl` at the start of each run and deletes the test CA's private key once it has signed; no private key is kept in the repository (`scripts/fixtures/tls` is gone).
- The READMEs no longer explain how to clear the macOS quarantine flag: on a Mac, use the npm or PyPI package until the macOS binaries are notarised.
- The GitHub Action's description is under 125 characters (GitHub Marketplace), and the examples pin signafaide-action v0.5.6.

## v0.5.6 (2026-11-24)

Spec stays 1.1; records do not change. Fewer surprises for a developer trying it for the first time.

- `protect` asks about the free sandbox before any rule question, and says that blocking needs the witness while recording does not. A person who says no keeps their answers: the rules are kept in `signafaide.checks.json` (as `proposed`, Calibrating, blocking nothing) and the next `protect` offers them instead of asking again.
- `signafaide check` on a protected tool with no API key exits 1 and says a real run would be refused (`no_key`); before, it said "nothing to evaluate" and exited 0. A tool that is only recorded still exits 0.
- `protect` without a terminal and without `--yes` shows the code change and writes nothing (exit 1); before, it wrote the change. `--yes` is unchanged.
- `status` and `prove` say when the witness's newest record of an agent was signed by a key this machine does not hold (another machine or folder uses the same agent name): one agent name = one key. `prove` then makes no proof, since its pack would fail the agent signatures, unless `--force`.

## v0.5.5 (2026-11-23)

Spec stays 1.1; records do not change. Release fix: v0.5.4 was tagged but never published to npm or PyPI (a publish path bug); 0.5.5 is the first published `signafaide-verify` and has v0.5.4's changes below, with the fix and the changes in this entry.

- Breaking: Python 3.9 is no longer supported (end of life October 2025); Python 3.10 or later is required.
- Breaking: Node.js 18 is no longer supported (end of life April 2025); the npm packages need Node.js 20 or later.
- `release.yml` publishes the npm package from `./dist/...`: without the `./`, npm read the path as a GitHub repository and the v0.5.4 publish failed before npm or PyPI had it.
- Supply chain: OpenSSF Scorecard and CodeQL run on the repository, every GitHub Action is pinned to a commit, Dependabot proposes weekly updates, and the remaining vulnerability findings in the lockfiles are cleared. SECURITY.md gives the security@ address and response targets.
- The packages are built with tsup 9 (building needs Node.js 22.18 or later); CI installs the packed `signafaide`, `signafaide-mcp` and `signafaide-verify` packages on Node.js 20 and runs them there.
- README: a recorded demo of the payout example, a diagram of how a call is checked and proved, and how to protect a tool in code; a code of conduct, issue forms and a pull request template.

## v0.5.4 (2026-11-20)

Spec stays 1.1; records do not change. The new standalone `signafaide-verify` packages start at this version.

- `signafaide-verify` for auditors, on its own: on PyPI (the release binaries in wheels, no Python dependencies; an sdist elsewhere, which needs a Rust toolchain), on npm (the TypeScript verifier in one file, no dependencies, Node.js 20 or later), and as single binaries for Linux (static), macOS and Windows on GitHub Releases, with `SHA256SUMS`, signed build provenance, `LICENSE` and `THIRD-PARTY-NOTICES.md`.
- Spec §5 and §7 (1.1, additive): an optional `revoked` list in the service keys document. Without `--keys`, `signafaide-verify` verifies with the hosted witness's keys pinned in its release. Keys are append-only (never removed, their id, public key and `valid_from` never changed; key entries never gain fields), and a revoked key stays in the list and in `keys_hash`, only barred from verifying. Online, it checks that every pinned key is in `https://signafaide.co.uk/.well-known/signafaide-keys.json` with the same bytes; a retirement (`valid_to`) or revocation there is applied and named and the run goes on, newer keys and unknown fields are allowed; a missing or changed pinned key, or a malformed `revoked`, stops it with `KEYS DIFFER` and exit code 2. Every verifier (the Rust core and binary, the npm command, the SDKs' `signafaide verify`) reads keys with one loader: the whole list for `keys_hash` and the revoked ids; a revoked entry needs only `key_id`. With `--keys`, a key that document revokes verifies nothing, and keys that are not exactly the pinned set (any entry's id, public key, `valid_from` or `valid_to` differs, or a revocation) are named in the result line: `PASS (service keys from --keys differ from the pinned set): ...`. When the list cannot be read it verifies with the pinned keys and says so; `--offline` makes no request. A `service keys:` line above the result line, and `service_keys_source` and `service_keys_cross_check` in `--json`, say where the keys came from.
- Every `signafaide-verify` refuses service keys that are not `{"keys": [...]}`, follows no redirect, and reads at most 1 MiB of a key list (`--keys`, `--agent-keys`, the published list) and at most 64 KiB of an explorer answer, in the Rust binary and the npm package alike. Content files skip draft lines and lines whose content is not an object, and a content directory may hold JSON array files.
- Tool-call checks: the default witness's keys and revoked ids come from the package's `service-keys.json`; the published key list is read again 10 minutes after a good read and 60 s after a failed one (one `tried` time in `checks/keys.json`, shared by every process), before a rule set, a list item or a ruling is judged. Revocations are never refused or dropped: from any valid key list the client keeps exactly the revoked ids naming a key it holds (for the default witness also up to 64 naming keys not pinned yet); a self-hosted witness's keys are merged, never dropped, up to 64, and a list that drops or changes a held key or passes the limit has its key changes refused, its revocations applied. Keep, then fail closed: each held rule set and the held list has a state file (`<env>.state.json`, `fingerprints.state.json`); when its signer is revoked or no longer held, or a signed replacement is refused, it is enforced as held for 7 days (`REVOKED_GRACE_MS`) from when the client first learned it, shown in `checks status` (`STALE ...; enforced as held until <UTC>`, exit 0, then `PROBLEM ...; protected calls are refused`, exit 1) with words by cause, said once a day and noted once per agent once the mark outlives a pull; after that, or at once for a copy that is unreadable or fails its own signature, every protected call is refused (`rules_unavailable`, its decision still written), except in test mode. Only writing a verified object clears it; unsigned answers, network errors and key list changes never do. While stale the rule set is fetched without `If-None-Match` and the list from a snapshot; the list is written once, at the end of a clean pull. A refused signed item waits 60 s doubling to an hour (also with nothing held; an `until` further ahead counts as an hour from now), and a strict ruling naming a refused newer version wakes no fetch meanwhile; a clean pull, another SDK version, and `signafaide pull` / `signafaide rules pull` (the key list, the rule set and the list, at once) end the wait. A broken copy keeps protecting the tools its last verified version protected from the console (kept in `<env>.protect.json`: written after the copy, kept in step with every verified copy read, union-only); with no record for its version the protection list is unknown and every checked call is refused ("protection list unknown: every checked call is refused until the rule set verifies; run `signafaide pull`"), while the gateway still lists tools; a strict ruling naming the refused version wakes nothing, a newer one is fetched at once (at most once a minute per version and 3 a minute in all, kept on disk); a protect record without a version never counts; `signafaide check` and `rules test` apply the same refusal (exit 1); status reads and writes only this witness's state files.
- Sending: an explicit `flush` of a recorder whose background sender stopped on a project-wide refusal (`quota_exceeded`, `invalid_key`, `plan_required`) keeps that stop while it runs and ends it only after a flush that sent records and met no refusal or failure (a network error or an unresolved project keeps it), or, with nothing to ship, after one `GET /v1/project` the witness accepts (within the flush's timeout); before, the stop ended at the flush's start and the background sender could send alongside it. In Python, `close()` also stops the rule set and list fetcher (as in TypeScript).
- `prove --files` and `keys export` print the one auditor command, `npx` or `uvx signafaide-verify@0.5.4`, with `--keys` only for a self-hosted witness.
- The Rust verifier says "signature does not verify" for a bad signature, as the Python and TypeScript verifiers do.
- Releases of `signafaide-verify` are made by `release.yml`, run by hand on main after a preflight of every prerequisite, and published to PyPI and npm through trusted publishing only (CONTRIBUTING.md).
- `scripts/verify-vectors.mjs` runs the spec vectors and the input cases through every `signafaide-verify`, with the public timestamp vectors and the published key lists served by a local https server. CI and the release check run it, and the release check requires `signafaide-verify` at the release's version on npm and PyPI before the SDK is published.

## v0.5.3 (2026-11-20)

- README openings and package descriptions now say what signafAIde does: checks risky tool calls before they run, signs every call, verifies offline.
- They no longer name EU AI Act, ISO/IEC 42001 or SOC 2.
- The CLI's upgrade hints link to the pricing page instead of quoting prices.
- Python exports `TOOL_SOURCE_MAX_AGE_MS` and `TOOL_SOURCE_REFRESH_MS` in `__all__`; the Rust verifier names its Bitcoin header map type `BitcoinHeaders`.
- No protocol or record change.

## v0.5.2 (2026-11-18)

Spec stays 1.1; records do not change.

### Added

- Rule sets gain an optional `protect` map (`{"<tool>": {"fail": "closed" | "open"}}`), written by the console's Protect button.
- A tool protected from the console behaves as with `signafaide protect` or `protect: true`: a ruling before each call, all local checks On.
- Clients pick up console protection at start and on the 60 s rule fetch; a process's first call waits up to 300 ms for it.
- Strict decisions carry `meta.protected_by` (`code`, `checks_file`, `console`); `status`, `prove` and the verifiers say where protection comes from.

### Changed

- Console protection approves no field: `checks status` says which field to approve with `signafaide pull`.
- Breaking: a client before 0.5.2 refuses a rule set version with `protect` and protects nothing from the console. Upgrade before using Protect.

## v0.5.1 (2026-11-18)

### Changed

- `protect --yes` without a terminal saves a default Calibrating rule for every risky tool and lists each rule it saved.
- Breaking: a tool wrapped with `protect()` or `@signafaide.protect` runs every local check On and asks for a ruling, even without a checks file; with no key it is refused. `record()`-only tools are unchanged.
- Default rules from `protect --yes`: a tool that pays blocks above 1000 (with an amount field) or 5 calls a minute; delete, run, push or config tools above 5 calls a minute; send tools above 20.
- On a project an API key cannot save rules in, `protect --yes` keeps the rules locally, prints one console link per tool and exits 1.
- `protect` writes `declare_tools` / `declareTools` where it runs (before `__main__` or `main()`), and runs no git command.
- `https://signafaide.co.uk` and `https://api.signafaide.co.uk` are treated as the same hosted witness.

### Fixed

- When a proxy or network policy blocks the witness, errors and `flush` say which hosts to allow, and protected calls stop retrying.
- The TypeScript transport honours `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`.
- State files are written atomically, so concurrent first calls never read a half-written key.
- Secret check finds AWS keys joined to names with `_` or `-`; rate rules print as the console says them.

## v0.5.0 (2026-11-18)

Spec 1.1. The record envelope is unchanged.

### Added

- `signafaide protect` finds tools that pay, delete or send, writes the wrapping code and a checks file, and sets a rule for each.
- Rules have a state: On blocks, Calibrating only notes. New rules start Calibrating. Rules can list exceptions. Checks file format `signafaide-checks/2`.
- `signafaide prove` makes an auditor link or a pack; also `check`, `pull`, `start-fresh`, `rules publish`, and `login` / `logout` / `whoami`.
- `signafaide check --ci` fails when a risky tool is unprotected, with a GitHub Action in `action/` and example workflows.
- Wider checks: text normalisation, decoded hex/base64, secrets in results, more secret kinds, tool fingerprinting at every `tools/list`.
- Agent notes for AGENTS.md / CLAUDE.md, team-wide instruction files in `agents/team/`, and starter projects in `templates/`.

### Changed

- Breaking: a v0.4.0 verifier cannot check 1.1 records or packs, and a v0.4.0 SDK refuses 1.1 rule sets, so a project using 1.1 rules needs v0.5.0 on every machine. Records and packs from v0.4.0 and earlier still verify.
- A possible hidden instruction is a note (`possible_hidden_instruction`) and never blocks; callers get it through `onNote` / `on_note`, `notes(result)` and the gateway's `_meta`.
- A blocked protected call raises `SignafaideBlocked`.
- `langchain-signafaide` 0.1.2 accepts `signafaide>=0.4,<1` and checks tool descriptions and schemas.

### Fixed

- Security: sign-in, `rules publish` and `protect` never take the witness from `.env`; sign-in checks the verification address; the browser opens only a checked http(s) address, without a shell; sessions go only to their own witness and are kept in the credential store; seed phrases are matched as whole phrases with their checksum.

## v0.4.0 (2026-11-17)

Tool-call checks (spec sections 8, 10 and 11).

### Added

- Each tool call can be checked before it runs (secrets, data leaving, changed tools, known-harmful fingerprints, hidden instructions); results are signed.
- `init` and `agent setup` write a checks file in watch mode; strictness is chosen per tool, and a strict call waits for the witness's ruling.
- Signed rule sets with a shared rule language, fetched every 60 s, plus a signed shared list of harmful tool fingerprints.
- Argument values are sent only for fields listed under `disclose`; otherwise only hashes leave the machine.
- New commands: `checks status`, `checks approve`, `rules pull`, `rules show`, `rules test`; new MCP tools `signafaide_explain_ruling` and `signafaide_show_rules`.
- The gateway checks every `tools/call` and fingerprints `tools/list`; the OpenTelemetry processor writes checks in watch mode.

### Changed

- Breaking: records with `checks`, rulings or rule sets need a v0.4.0 verifier. `python-langchain` 0.1.1 needs `signafaide>=0.4.0,<0.5`.

### Fixed

- Security: witness public keys are pinned in the SDKs, and a strict call fails closed at a cold start.

## v0.3.5 (2026-11-16)

### Fixed

- OpenTelemetry: a span that arrives after its call ended (LangSmith) no longer gives a duplicate record when the tool is also wrapped.
- Python: the sampling note is also written when the first decision is written at span end.
- Tool arguments and results are also read from `gen_ai.prompt` and `gen_ai.completion` (LangSmith spans).

## v0.3.4 (2026-11-16)

Spec gains four reserved note names (§2.7).

### Added

- `SignafaideSpanProcessor` (Python `signafaide.otel`, TypeScript `signafaide/otel`) records tool-call spans as signed records with no tool wrapping.
- It reads the OpenTelemetry GenAI, OpenInference and OpenLLMetry conventions; OpenTelemetry stays an optional dependency.
- Records made from spans say so in signed data, including whether the decision was written before or after the tool ran.
- `signafaide verify` and `status` print `telemetry:` lines per agent (JSON `telemetry`), including sampling notes.
- A tool also wrapped by the SDK or behind a gateway still gives one decision and one outcome.

## v0.3.3 (2026-11-16)

### Added

- MCP tool `signafaide_records`: lists and searches local records by agent, time window or hash (metadata only).
- MCP tool `signafaide_flush`: sends waiting records now, as `signafaide flush` does.

### Changed

- Every MCP tool carries annotations (read-only, destructive, idempotent, open-world); tool descriptions are clearer.

## v0.3.2 (2026-11-15)

### Added

- `POST /v1/sandbox` and `GET /v1/project` return `expires_at` for unclaimed sandboxes (SPEC §6).
- `init`, `status`, `claim`, `verify` and the MCP tools say what claiming gives and how many days are left.
- `verify --json` includes a `sandbox` object for projects on a sandbox key.

### Changed

- After a sandbox expires, the commands say so and how to carry on; `signafaide claim` exits 1.

## v0.3.1 (2026-11-14)

- `signafaide-mcp` carries `mcpName` and `js/mcp/server.json` for the official MCP Registry.
- The Claude Code plugin gains an icon, project links and a README section on what it sends.

## v0.3.0 (2026-11-14)

Spec gains tool declarations (§2.6) and tool coverage (§7).

### Added

- `signafaide gateway`: an MCP stdio proxy that records every `tools/call`, with `--strict` / `--strict-tools` to forward only co-signed calls.
- `declare_tools` / `declareTools` declare an agent's full tool list; `wrap_tools` / `wrapTools` declare wrapped tools automatically.
- Verifiers report tool coverage per agent (JSON `coverage`); the Rust core has `signafaide_core::coverage`.

### Changed

- Automatic declarations add notes that count towards the quota; turn off with `SIGNAFAIDE_DECLARE_TOOLS=0`.

## v0.2.1 (2026-11-14)

- First release published to npm and PyPI.
- Package metadata added; no code or protocol change from v0.2.0.

## v0.2.0 (2026-11-14)

### Added

- Clean restarts: a signed stop note (`signafaide.instance_stop`) and `stop()` in both SDKs; verifiers no longer warn after one.
- `signafaide-verify --version` and `--help`.

### Changed

- Breaking: the default witness is now `https://api.signafaide.co.uk`; update the SDK if you relied on the old default.
- MCP `signafaide_init` creates nothing without `confirm_user_agreed: true` and `user_words`.
- The first refused strict call in a process prints one warning on stderr.

## v0.1.5 (2026-11-14)

- `signafaide keys create` makes a key for a secret store without writing a record.
- `SIGNAFAIDE_HEAD_FILE` and `onHead` / `on_head` keep signed heads outside ephemeral containers.
- A new instance continuing a chain it does not hold writes a signed `signafaide.instance_start` note.
- Fixed a spurious "no answer within 10 s" line at exit.

## v0.1.4 (2026-11-14)

- An empty `SIGNAFAIDE_HOME` with a known project continues after the witness's head.
- A new agent's chain starts at seq 1, so `signafaide flush` right after `init` ships.
- Verifiers use one word, pending, for co-signed records awaiting their public timestamp.

## v0.1.3 (2026-11-14)

- Pack format addition: packs name their project, signed in the export statement.
- Verify reports pending separately; refused chains show as BLOCKED, and `signafaide repair` continues them.
- Background sender keeps one request in flight with backoff; records keep monotonic time.
- The MCP server moved to its own package, `signafaide-mcp`.

## v0.1.2 (2026-11-13)

- Breaking record format: content hashes are salted; records from v0.1.0 and v0.1.1 do not verify with this version or later.
- The result line says how many of the 12 checks passed.

## v0.1.1 (2026-11-13)

- A key rotated while a process runs is registered without a restart.
- `init` shows the Terms and Privacy links; the docs say exactly what is sent.

## v0.1.0 (2026-11-13)

- First version: protocol spec with test vectors, Rust core and verifier (also WebAssembly), Python and TypeScript SDKs and CLI, MCP server, `agent setup`.
