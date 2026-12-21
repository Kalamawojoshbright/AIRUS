# AIRUS Immunity Network prototype

## Status and architecture

The Immunity Network is a **local SQLite prototype**, not a deployed network,
live threat feed, or evidence that real users are protected. The UI's three
nodes are isolated in-memory test installations. No external sharing or
arbitrary network communication is performed.

```text
Browser
  ├─ /api/immunity/analyze ──> deterministic feature extractor
  │                              ├─ local signature comparison
  │                              └─ unverified-report table (labels only)
  └─ /api/immunity/simulate ─> Node A ─ signed JSON ─> Node B / Node C
                                 three independent in-memory SQLite stores

Local persistent store (SQLite)
  ├─ signatures (no message content)
  ├─ unverified_reports (feature labels only)
  ├─ audit_log (action, signature ID, bounded reason)
  └─ detection_events (classification and timestamp)
```

Default persistent database: `data/immunity.sqlite3` (ignored by Git). Set
`AIRUS_DATA_DIR` to change the directory or `AIRUS_IMMUNITY_DB` to set the
specific database path. Three synthetic fixture signatures are inserted
idempotently at first use.

## Feature extraction and Scam DNA v3

Extraction is deterministic and reports these allowlisted structural features:

| Feature | Meaning |
| --- | --- |
| `urgency_pressure` | Urgent or time-limited action |
| `financial_impersonation` | Claim to represent a financial service |
| `payment_manipulation` | Payment, fee, or transfer instruction |
| `credential_seeking` | Request for PIN, OTP, password, or security code |
| `suspicious_http_link` | Non-HTTPS or malformed URL indicator |
| `shortened_link` | Known URL-shortener hostname |
| `account_threat` | Claim that an account or wallet is blocked/restricted |
| `reward_bait` | Prize, reward, or free-gift persuasion |
| `threat_coercion` | Legal, police, or coercive threat |
| `userinfo_link` | URL contains user information before its host |

The v3 `signature_id` is stable for the tuple `(schema_version, category,
sorted_features)` and is derived from a canonical SHA-256 digest. The
fingerprint JSON includes schema version, ID, category, feature labels, actual
serialized byte size, and `contains_message_content: false`. Existing Scam DNA
v1 and v2 output formats remain available; v3 is the database/network schema.
Feature labels are intentionally coarse: a match identifies overlapping
structure, not a person, campaign author, or verified attack.

## Similarity and evolution

Similarity uses Jaccard overlap `|A ∩ B| / |A ∪ B|`, not a hash of the
original message:

- Fewer than two known features: **insufficient evidence**.
- Equal non-empty normalized feature sets (at least two features): **exact
  match**.
- At least two shared features and Jaccard score ≥ 0.50: **similar pattern**.
- Otherwise: **new or unknown**.

Each comparison returns score, matching features, incoming-only features, and
signature-only features. The thresholds are deterministic prototype policy,
not trained or calibrated classifier thresholds. Similarity does not establish
common authorship.

## Stored signature schema and lifecycle

A stored record contains: `signature_id`, schema version, category, normalized
features, creation/update timestamps, evidence level, verification status,
source type, optional related IDs, expiry, revocation timestamp, and a bounded
change reason. Signatures are unique by stable ID. A local comparison excludes
expired and revoked entries.

Supported update/revocation reason codes are `false_positive`, `expired`,
`compromised_key`, `analyst_review`, `metadata_correction`, and
`operator_revocation`. Free-form audit reasons are rejected so a phone number
or private text cannot be accidentally written into the audit log.

- New synthetic test fixtures use `verified_test` and `synthetic_test`.
- Successfully HMAC-validated imports use `verified_signed`.
- Analyst-reviewed/trusted-feed values are schema options only; there is no
  analyst console or trusted feed integration in this milestone.
- Incoming unknown patterns are recorded in a separate `unverified_reports`
  table, containing only category and allowlisted feature labels.
- Revocation and metadata update actions are audited with timestamp, ID, and
  bounded reason. Raw message text is not part of audit logs.

The API supports `GET /api/immunity/overview`,
`POST /api/immunity/analyze`, `POST /api/immunity/export`,
`POST /api/immunity/import`, and `POST /api/immunity/revoke`. Export/import
uses the `airus-immunity-signature` JSON envelope (version 1) containing one
v3 signature and an HMAC-SHA256. The importer enforces an 8 KiB maximum,
strict allowlisted fields/features, exact schema version, ID/content
consistency, valid timestamps, non-expired/non-revoked status, and HMAC
integrity/authentication. Unknown fields (including executable content or PII)
are rejected. Imports are deduplicated and audited.

The envelope shape is:

```json
{
  "format": "airus-immunity-signature",
  "envelope_version": 1,
  "signature": {
    "signature_id": "dna3_<32 lowercase hex characters>",
    "schema_version": 3,
    "category": "financial_impersonation",
    "features": ["credential_seeking", "financial_impersonation"],
    "created_at": "<UTC timestamp>",
    "updated_at": "<UTC timestamp>",
    "evidence_level": "pattern_only",
    "verification_status": "verified_test",
    "source_type": "synthetic_test",
    "related_signatures": [],
    "expires_at": "<UTC timestamp>",
    "revoked": false,
    "contains_message_content": false
  },
  "hmac_sha256": "<64 lowercase hex characters>"
}
```

The signature ID is integrity-checked against normalized content; the HMAC
authenticates the envelope to holders of the shared key. The HMAC does not
prove that a threat report is factually true.

Configure a shared key only if you need to exercise import/export endpoints:

```sh
export AIRUS_IMMUNITY_SIGNING_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

The local three-node demonstration generates a fresh ephemeral key at runtime
and never exports or persists it. The environment-key API is a prototype HMAC
trust arrangement: all parties sharing the key can mint signatures, and
revocation does not reach disconnected stores. Production should use reviewed
public-key signing, key enrollment/rotation/revocation, authenticated
transport, abuse handling, and a separate security review.

## Network simulation

Start the app and open **Immunity Network** in the dashboard. Load the labeled
simulated mobile-money sample into the panel, then select **Run 3-node
simulation**. Node A derives and exports only a structured signature; Nodes B
and C independently import/validate it and compare a structurally related,
reworded message. The page shows receipt counts, measured sizes, matches, and
scores. All three stores are temporary in-memory test stores. No Internet,
remote installations, phone numbers, users, or original message are shared.

Equivalent CLI benchmark and simulation:

```sh
python -m airus.immunity
```

Synthetic dataset:
`tests/data/immunity_synthetic_v1.json`. It has ten fictional examples, four
related pairs, and four unrelated pairs. Re-run the command to reproduce
metrics for the current extractor/thresholds. These fixture results are not
field precision, recall, or production performance claims.

Recorded result from the current implementation (`python -m airus.immunity`):

| Measurement | Result |
| --- | ---: |
| Synthetic examples | 10 |
| Related pairs recognized | 4 / 4 (3 similar, 1 exact) |
| Related-pair recall on this fixture | 100% |
| Exact-match rate among related pairs | 25% (1 / 4) |
| Unrelated pairs falsely matched | 0 / 4 (0%) |
| Missed related pairs | 0 |
| Example v3 fingerprint | 231 bytes |
| Stored signature record | 600 bytes |
| Signed JSON export envelope | 701 bytes |
| Three-node import/propagation | 3 / 3 successful |
| Node A / B / C decision | exact / similar (0.8) / similar (0.8) |

These are deterministic measurements on ten hand-authored examples and one
local simulation. The zero false-match result is only 0/4 unrelated fixture
pairs, not a population false-positive rate. V1 retains its previous 161-byte
measurement on the existing three-feature sample; signature sizes vary with
features and serialized metadata.

## Privacy and known limitations

Only allowlisted categorical features are put in signatures. The code does not
store source messages in the signature database or share them in simulated
envelopes. The app still handles the submitted message in memory; when the AI
provider is configured, Milestone 2 may transmit it to that provider for
analysis. Local similarity is rule/feature based and limited to English
heuristics. It may miss paraphrases or find overlap in unrelated scams;
synthetic evaluation is small and hand-authored. No geographic, campaign
attribution, live threat-intelligence, or real-world protection claim is made.
