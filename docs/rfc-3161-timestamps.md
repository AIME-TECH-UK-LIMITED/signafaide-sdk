---
title: RFC 3161 timestamps beside OpenTimestamps
description: How an anchor's RFC 3161 time-stamp token is checked: the TSA trust anchors an auditor gives with --tsa-roots, offline, beside the OpenTimestamps proof.
---
# RFC 3161 timestamps beside OpenTimestamps

Every hour the witness fixes the batches it co-signed in an anchor, and the anchor's "not after" time comes from a public timestamp: an OpenTimestamps proof, confirmed in Bitcoin. Some buyers and grant panels do not accept a Bitcoin anchor. From specification 1.4 an anchor can also carry an RFC 3161 time-stamp token from a time-stamping authority (TSA) the witness is set up with, for example a UK qualified trust service provider. OpenTimestamps stays: an anchor has its proof either way.

## What the token covers

The token is over `anchor_hash`, the same digest the OpenTimestamps proof covers. That digest fixes the anchor's Merkle root over its batches, its creation time, the previous anchor and the service key history, so the token fixes all of them at the TSA's `genTime`. The details, for implementers: spec §4.1.

## Checking it

The verifiers (`signafaide-verify` on npm and PyPI and as a binary, and `signafaide verify` in both SDKs) check a token offline. The auditor chooses which TSAs to trust and passes their root certificates:

```bash
npx signafaide-verify@<version> pack.json --agent-keys agent-keys.json --head head.json --tsa-roots tsa-roots.pem
```

`--tsa-roots` takes PEM certificates, or DER certificates one after another, usually the TSA's published root or the root of the trusted list it is on. **There is no default**: without `--tsa-roots` the token is not checked, never verified, and the OpenTimestamps proof decides as before.

The token is checked in this order, and the first that applies decides:

1. Its form: a DER CMS time-stamp token with one signer and the signed attributes RFC 3161 requires. Otherwise check 11 fails.
2. It is over this anchor's `anchor_hash` with SHA-256. Otherwise check 11 fails: the token is for another anchor.
3. Its algorithms are ones the verifier knows: RSA (PKCS#1 v1.5, 2,048 to 8,192 bits) or ECDSA (P-256, P-384) with SHA-256, SHA-384 or SHA-512. Otherwise the token is not checked.
4. Its signature, by the signer certificate it names, over its signed attributes. Otherwise check 11 fails. An RSA key whose public exponent is even, below 3 or above 2^33 − 1 is not used, so its signature fails here.
5. The signer certificate is a TSA's: its extended key usage is critical and is time stamping only. Otherwise check 11 fails.
6. `genTime` is not more than 5 minutes before the anchor was made. Otherwise check 11 fails.
7. The certificate chain leads, at `genTime`, to a trust anchor given with `--tsa-roots`: each issuer is a CA whose key usage, when given, allows signing certificates, and no certificate of the chain has a critical extension the verifier does not know. Otherwise the token is not checked.

A verified token fixes its anchor's "not after" time. When every anchor is fixed and one at least only by its token, check 11 passes with the value `rfc3161@<genTime>`, also with `--offline`, since nothing is looked up:

```text
11. OpenTimestamps               RFC3161@2026-12-15T21:13:03.000Z 1 proof; 1 of 1 anchors fixed by an RFC 3161 token (TSA Example TSA)
```

When every OpenTimestamps proof is confirmed, check 11 reads `confirmed@<block>` as before. A token that is not checked is a note on that line, and never makes the check pass.

## What it shows, and what it does not

- A verified token shows that the TSA, trusted by the auditor's own trust anchors, saw the anchor at `genTime`. It supports evidence for when the records existed; it says nothing about whether their content was right.
- Revocation is not checked: a verifier makes no network request for a token, so a TSA certificate revoked after the token was made still verifies. An auditor who needs that checks the TSA's revocation list separately.
- The TSA is the witness's setting. A pack from a witness without one has no tokens, and verifies as before.
- The witness keeps only a token a verifier could verify: one with an algorithm, a key or a certificate extension the verifiers do not take is refused when it arrives, and the anchor waits for another (at most until its oldest batch would leave the 2-hour anchor window), then is served without a token.
- A verifier before specification 1.4 refuses an anchor that holds a token, so the witness adds tokens only once verifiers that read them are released.
