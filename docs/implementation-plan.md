# AIRUS implementation plan

## Repository inspection

The newly created repository initially contained only a starter README. There
was no application code, dependency manifest, test suite, workflow, or existing
Hugging Face demo to preserve. The initial prototype therefore uses only the
Python standard library to keep setup reproducible and avoid unneeded
dependencies.

## Architecture

The first slice is a small local web application:

- `web/`: responsive, static browser interface.
- `airus/engine.py`: deterministic detection, privacy-preserving pattern
  fingerprint, and evidence report logic.
- `server.py`: bounded JSON HTTP API and fixed static-file routes.
- `tests/`: standard-library regression tests.

The HTTP layer and engine are kept separate so later AI inference, threat
intelligence, device adapters, and evidence storage can be integrated behind
explicit interfaces without treating untrusted message text as instructions.

## Milestones

| Milestone | Scope | Exit criteria |
| --- | --- | --- |
| 1. Foundation and demo slice | Mobile-first dashboard; bounded local API; explainable text rules; controlled decoy simulation; Scam DNA; evidence export | Unit tests pass; demo can be repeated offline; UI labels rules and simulated content honestly |
| 2. AI, Unmask, and Link Guardian | Pluggable inference adapter; explicit provider/privacy settings; safe URL parsing; calibrated evaluation set | AI-vs-rule findings are identified separately; no provider credentials in source; model and limitations disclosed |
| 3. Decoy and Scam DNA | Session state, configurable personalities, tactic extraction, safe simulated counterpart | No real messaging integrations or arbitrary contact; conversation and extracted traits are reproducible |
| 4. Threat intelligence | Validated report ingestion, campaign aggregation, compact signatures, opt-in sharing | Signature size and matching performance measured on a documented corpus; no unsupported geographic claims |
| 5. Phone and family foundations | APK metadata/permission review, hash lookup interface, rescue guidance, consent-based family settings | No APK execution; device capabilities reflect Android permission boundaries; no fabricated live status |
| 6. Offline trust prototype | Public-key-signed payment-request format, key lifecycle and verification UX | Offline positive/negative/tampered/expired cases tested; revocation and compromise limitations documented |
| 7. Integration and competition demo | Security review, benchmark dashboard, accessible polish, deployment guide, repeatable demo | Full checks pass; all demo data and measured results labeled; no unapproved integrations implied |

Milestones are ordered for delivery but have dependencies only where a
feature needs an earlier interface. Each milestone should be tested and
documented before its scope expands.

## Current milestone status

Milestone 1 functionality remains available. Milestone 2 adds a provider
adapter for Hugging Face/OpenAI-compatible chat-completions APIs, independent
hybrid analysis, contextual Decoy sessions, and versioned Scam DNA comparison.
AI provider configuration is optional. With no credentials or provider,
AIRUS explicitly reports that AI is unavailable and rules remain active.

The Decoy is local and never sends messages externally. A provider-connected
Decoy is real AI inference but remains in a controlled demonstration. If a
provider fails or returns invalid JSON, the response is marked as an explicit
scripted fallback rather than mislabeled as AI. Sensitive-request messages may
trigger a local safety guard that refuses to handle PIN/OTP/password details.

Milestone 3 adds deterministic structural feature extraction, versioned v3
signatures, local SQLite storage, HMAC-validated JSON import/export, lifecycle
controls, explainable similarity, and a three-node in-memory simulation. The
network is simulated only; no external sharing or live feed is implemented.
See `docs/immunity-network.md` for the schema, trust model, measurable fixture
results, and limitations.

Milestone 4 adds bounded static APK inspection with in-memory ZIP reading,
plain/binary Android manifest extraction, permission and component findings,
local exact-hash lookups, and a downloadable report. APKs are never executed
or extracted. The dashboard's generated sample is intentionally synthetic and
not installable. See `docs/phone-guard.md` for parser and signature-validation
limits.

## Demo walkthrough

1. Select the labeled simulated mobile-money message and run Unmask.
2. Review the evidence labels and rule-based classification.
3. Start the local Decoy simulation and submit a follow-up response.
4. Inspect the Scam DNA and its measured serialized size.
5. Download the evidence report and verify that it includes a timestamp and
   digest. Nothing is transmitted or stored by the server.
6. Try the benign example to show that one simple phrase does not establish a
   scam.

The simulated scammer is a local scripted test fixture. It is not a real
scammer, AI conversation, or external contact.

## Measurement policy and limitations

No precision, recall, false-positive rate, latency benchmark, APK timing,
offline verification rate, or field protection claim is published yet. Future
benchmarks must include a versioned labeled dataset, split methodology,
baseline, hardware/runtime, and limitations; results must be generated from
test runs rather than hand-entered. The present unit tests are correctness
checks, not a representative detection benchmark.

The initial fingerprint hashes canonical feature labels and excludes message
contents. It is a prototype for comparing identical feature sets, not a
validated privacy-preserving learning protocol or a guarantee against
re-identification. Its serialized size is reported by the running app.

## Security boundaries

- Message input is length-limited and treated as untrusted text.
- Submitted URLs are extracted but never fetched; do not use the prototype to
  inspect a live site.
- The server binds to loopback by default and has no authentication. It is not
  safe to expose publicly.
- There is no persistent evidence store, user account, authorized reporting
  integration, Android monitoring, or malware execution.
- The evidence export includes the original message; users must review it
  before sharing.
- AI inference, external APIs, credential handling, and key management are
  intentionally not claimed as implemented in this milestone.
