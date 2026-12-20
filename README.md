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

- **Unmask:** analyzes pasted text with explainable deterministic indicators.
- **Trap:** continues a local, scripted simulated-scammer conversation. It
  never contacts a phone number, account, or external service.
- **Scam DNA:** produces a compact fingerprint from detected pattern labels,
  not from the submitted message itself.
- **Prosecute:** creates a downloadable JSON incident report with the original
  submitted text, UTC timestamp, SHA-256 digest, indicators, and Scam DNA.
- **Phone Bodyguard foundation:** checks pasted URLs as text only; it does not
  open or fetch them.

The current scanner is **rule-based, not an AI model**. It has no verified
threat-intelligence feed, device permissions, real APK scanning, institutional
reporting, or offline public-key verification. The local demo uses simulated
data and must not be presented as a measured field detection rate.

See [the implementation plan](docs/implementation-plan.md) for milestones,
acceptance criteria, benchmark methodology, and known limitations.

## Tests

```sh
python -m unittest discover -s tests -v
```

## Safety and privacy

Submitted messages are processed in memory and are not written to disk or sent
to an AI provider. The demo has no authentication and is intended for local
evaluation only; do not expose it to the public internet. Incident exports
contain the original message, so review them before sharing.
