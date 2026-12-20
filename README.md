# AIRUS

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
- **Trap:** supports contextual AI Decoy conversations. It
  never contacts a phone number, account, or external service.
- **Fallback:** clearly labeled scripted replies are used only when AI is
  unavailable or the request triggers a local safety guard.
- **Scam DNA:** produces a compact fingerprint from detected pattern labels,
  not from the submitted message itself.
- **Prosecute:** creates a downloadable JSON incident report with the original
  submitted text, UTC timestamp, SHA-256 digest, indicators, and Scam DNA.
- **Phone Bodyguard foundation:** checks pasted URLs as text only; it does not
  open or fetch them.

The hybrid scanner always has a rule-based security layer. AI is unavailable
until provider credentials are configured. The prototype has no verified
threat-intelligence feed, device permissions, real APK scanning, institutional
reporting, or offline public-key verification. The local demo uses simulated
data and must not be presented as a measured field detection rate.

See [the implementation plan](docs/implementation-plan.md) for milestones,
acceptance criteria, benchmark methodology, and known limitations.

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

`huggingface` and `openai_compatible` use an OpenAI-compatible chat-completions
JSON API. Set `AIRUS_AI_PROVIDER=openai_compatible`,
`AIRUS_AI_API_URL`, `AIRUS_AI_MODEL`, and `AIRUS_AI_API_KEY` for another
provider. `AIRUS_AI_PROVIDER=none` explicitly disables AI. Missing credentials
and provider failures produce a nonfatal, labeled unavailable/fallback state.

The provider receives only bounded task instructions and recent Decoy text.
Submitted message text is wrapped as untrusted content and AI output must be
valid JSON matching the documented response shape. Credentials are read only
from environment variables and are never included in API responses or evidence
exports.

## Safety and privacy

Submitted messages are processed in memory and are not written to disk or sent
to an AI provider. The demo has no authentication and is intended for local
evaluation only; do not expose it to the public internet. Incident exports
contain the original message, so review them before sharing.
