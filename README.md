# AIRUS

The public demo is hosted on GitHub Pages. It is a browser-only demonstration;
the Python API can be run locally with `python server.py`. No hosted backend
is currently required for the public demo, and backend-only features are not
available on the Pages URL.

AIRUS is an AI phone-bodyguard research prototype by KalaX Technologies. It is
designed to help people identify, understand, contain, and report digital
fraud, with a focus on usable protection in low-connectivity settings.

## Run the prototype

Requires Python 3.10 or newer; there are no third-party dependencies.

```sh
python server.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The server binds to
localhost by default. Set `AIRUS_HOST` and `AIRUS_PORT` to override the bind
address and port.

## What works today

- **Unmask:** combines explainable deterministic indicators with configurable
  AI inference. Rule and AI findings are returned separately.
- **Trap:** `POST /api/trap/engage` analyses an incoming message, compares its
  pattern against local Immunity signatures, starts a contextual Decoy session,
  and returns a safe first reply. Follow-up messages use `/api/decoy/reply`,
  add newly detected indicators to the session report, and can be closed with
  `/api/decoy/end`. Expired sessions are pruned before new requests; active
  sessions are held in memory for up to 30 minutes. No sender is contacted and
  no real account/device is accessed. This is an intake API, not an SMS/WhatsApp
  connector: a separately authorized provider integration must deliver messages.
- **Fallback:** clearly labeled scripted replies are used only when AI is
  unavailable or the request triggers a local safety guard.
- **Scam DNA:** produces a compact fingerprint from detected pattern labels,
  not from the submitted message itself.
- **Immunity Network:** stores local structural signatures in SQLite, compares
  related patterns, and demonstrates safe signature exchange across three
  simulated nodes. It is not a real network or live threat feed.
- **Prosecute:** creates a downloadable JSON incident report with the original
  submitted text, UTC timestamp, SHA-256 digest, indicators, and Scam DNA.
- **Phone Bodyguard foundation:** checks pasted URLs as text only; it does not
  open or fetch them.
- **PHONE GUARD:** statically inspects APK ZIP/manifests, permissions,
  components, indicators, and SHA-256 without executing or saving APKs.
  Findings are triage evidence, not proof that an app is malicious or safe.

The hybrid scanner always has a rule-based security layer. AI is unavailable
until provider credentials are configured. The prototype has no verified
threat-intelligence feed, device permissions, real APK scanning, institutional
reporting, or offline public-key verification. The local demo uses simulated
data and must not be presented as a measured field detection rate.

See [the Immunity Network design](docs/immunity-network.md) and
[implementation plan](docs/implementation-plan.md) for schema, lifecycle,
benchmark methodology, milestones, and limitations.
See [PHONE GUARD documentation](docs/phone-guard.md) for APK format handling,
permission evidence, risk scoring, safe upload, and analysis limits.


## GitHub Pages browser demo

The `web/` directory is a separate static, browser-only demonstration and is
deployed through GitHub Actions. It does not run `server.py`, connect to an
AI provider, or use a live threat-intelligence service.

- **Unmask:** deterministic message-pattern rules.
- **Link Guard:** local URL-structure checks; it never opens or fetches a URL.
- **TRAP:** scripted decoy conversation; no real person is contacted.
- **Scam DNA / Immunity:** local feature fingerprints and browser-local pattern
  comparisons; the three-node exchange is simulated.
- **PREDICT:** synthetic district dashboard for Kamuli, Jinja, Mbale and
  Kampala. All displayed values are fictional demonstration data.
- **PROSECUTE:** downloadable JSON evidence with a SHA-256 integrity digest.
- **Phone Guard:** limited printable-string triage of APK bytes, not full
  Android binary manifest parsing. APKs are never executed.

URL and message scores are rule-based indicators, not calibrated fraud
probabilities. A clean result does not establish safety. The Pages edition is
for demonstrations and education, not device-wide protection or emergency
incident reporting. The Python server has additional capabilities described
above, but it is not hosted by GitHub Pages.

### Install the offline demo on Android

1. Open the GitHub Pages URL in Chrome while online and allow the page to finish loading.
2. Open Chrome's menu and choose **Install app** or **Add to Home screen** (wording varies).
3. After the first successful load, the service worker caches the static app shell.
4. Reopen AIRUS from the home screen; local message and link checks can run offline.

The offline cache contains only the public app shell. It does not cache submitted
messages, evidence reports, or API responses. Backend-only functions still need
a reachable Python server and are not made available by offline caching.

## Tests

```sh
python -m unittest discover -s tests -v
```

## Configure real AI

Copy variables into the process environment; do not add credentials to source:

```sh
export AIRUS_AI_PROVIDER=huggingface
export AIRUS_AI_MODEL="HuggingFaceH4/zephyr-7b-beta"
export AIRUS_AI_API_URL="https://router.huggingface.co/v1/chat/completions"
export HF_TOKEN="<your-hugging-face-token>"
export AIRUS_AI_TIMEOUT_SECONDS=12
export AIRUS_AI_MAX_TOKENS=300
python server.py
```

`huggingface` uses the Hugging Face Inference Router chat-completions API and
reads `HF_TOKEN` (or `HUGGINGFACE_API_TOKEN`). For OpenAI, set
`AIRUS_AI_PROVIDER=openai`, `AIRUS_AI_MODEL`, and `OPENAI_API_KEY`; the default
URL is `https://api.openai.com/v1/chat/completions`. For another
OpenAI-compatible endpoint, set `AIRUS_AI_PROVIDER=openai_compatible`,
`AIRUS_AI_API_URL`, `AIRUS_AI_MODEL`, and `AIRUS_AI_API_KEY`. For all providers,
`AIRUS_AI_TIMEOUT_SECONDS` accepts 1–60 seconds and `AIRUS_AI_MAX_TOKENS`
accepts 64–1000. `AIRUS_AI_PROVIDER=none` explicitly disables AI. Missing
credentials and provider failures produce a nonfatal, labeled unavailable or
scripted-fallback state.

Run the safe provider diagnostic with:

```sh
python -m airus.diagnose
```

It reports configured state, connection status, model, response validation,
and latency. It does not print credentials, request/response bodies, or
provider error payloads. A successful diagnostic checks one small JSON
response; it does not demonstrate scam analysis by itself.

To run the live integration test when credentials are configured:

```sh
python -m unittest discover -s tests -p test_live_ai.py -v
```

Or run it with the full suite:

```sh
python -m unittest discover -s tests -v
```

Without valid provider settings the live integration test is **skipped** with
an explicit reason. On success, it writes a safe, synthetic-only report to
`/tmp/airus-live-ai-report.json` (override with `AIRUS_LIVE_TEST_REPORT`).
The report contains model/provider, assessment summaries, rule and combined
results, a digest, and the synthetic Decoy reply—never credentials or private
user data.

When AI is configured, submitted analysis messages and the recent Decoy
conversation are sent to the configured provider for inference. Do not submit
private messages unless provider data handling is acceptable to you. Text is
length-limited and wrapped as untrusted content. AI output must be valid JSON
and is validated; Decoy responses requesting PINs, passwords, or OTPs are
blocked by a deterministic safety guard. Credentials are read only from
environment variables and are never included in API responses or evidence
exports.

## Safety and privacy

Submitted messages are processed in memory and are not written to disk by the
server. If AI is configured, message content is transmitted to that provider.
The demo has no authentication and is intended for local evaluation only; do
not expose it to the public internet. Incident exports contain the original
message, so review them before sharing.
