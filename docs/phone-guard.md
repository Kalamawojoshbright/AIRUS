# PHONE GUARD — static APK inspection

## What this module does

PHONE GUARD inspects APK bytes as an untrusted ZIP archive. It does not install
or execute the APK and does not invoke `adb`, shell commands, or code from the
package. ZIP members are read in memory, never extracted to paths. The current
implementation has **no third-party mandatory APK library**: it uses Python's
`zipfile`, a bounded Android binary-XML string-pool/element parser, and the
standard XML parser for text fixtures. If `cryptography` is installed,
META-INF PKCS#7 certificate metadata is optionally decoded; otherwise only
signing filenames are reported and certificate/signature verification is
explicitly unavailable.

The HTTP route accepts raw `application/vnd.android.package-archive` or
`application/octet-stream` bytes at `POST /api/phone-guard/analyze`.
`X-APK-Filename` is metadata only. The 50 MiB upload cap, 16 MiB per-entry cap,
100 MiB total uncompressed cap, 2,000-entry cap, 200:1 ratio cap, duplicate
path check, encrypted/unsupported compression rejection, path traversal
check, ZIP validation, manifest size cap, DTD/entity rejection, and package
name validation are applied before analysis. Uploaded bytes are held in
memory and released after the request; no uploaded APK or report is persisted.

`GET /api/phone-guard/sample` serves a generated synthetic, non-installable
APK-like ZIP fixture for repeatable UI demonstrations. It is not a real
installable Android app. The browser labels the sample before and after the
inspection. Upload reports are labeled as actual file input and never inherit
the sample label from a request header.

## Analysis and explanation

The engine extracts manifest package/application label, version metadata,
SDK levels, requested permissions, components, intent actions, exported
status, file size, and SHA-256. It scans selected bounded XML/DEX/text entries
for embedded domain names; it does not fetch links. Static findings include:

- Sensitive permission declarations with capability, potential legitimate
  purpose, and evidence path.
- Accessibility and notification-listener service declarations.
- Exported components without declared permission guards, with intent actions.
- Boot/SMS/package-install intent indicators.
- Debuggable and cleartext network configuration.
- Selected high-impact permission combinations.
- System-like package namespace review heuristics.
- Exact SHA-256 lookup in a local JSON hash list.

Permission presence alone is not considered malware. It contributes capped,
explainable points. Static rules produce a score from 0 to 100 and label it
LOW RISK (0–19), REVIEW REQUIRED (20–59), or HIGH RISK (60+). These are
transparent triage thresholds, not a calibrated probability. The sample hash
database entry is an AIRUS synthetic test-only indicator, not a real malware
hash. Set `AIRUS_APK_HASH_DB` to a JSON file with this shape to change it:

```json
{
  "hashes": [
    {
      "sha256": "<64 lowercase hex characters>",
      "classification": "known_malicious_test",
      "source": "local test feed",
      "reason": "Synthetic controlled test indicator."
    }
  ]
}
```

Only exact SHA-256 matches are considered known. The uploaded APK is not
stored in the existing Scam DNA or Immunity Network database: APK hashes and
APK-specific findings stay in a separate PHONE GUARD report. This avoids
mixing app artifacts with message-pattern features.

## Report and dashboard

Open PHONE GUARD in the existing AIRUS dashboard, choose a local APK or the
clearly labeled synthetic sample, and download the generated JSON report. It
includes application metadata, permissions, components, SHA-256, findings,
evidence, score, recommendation, signing-parser status, and limitations. The
report does not include APK bytes.

## Tests and limitations

Run all tests with:

```sh
python -m unittest discover -s tests -v
```

The APK tests construct controlled ZIP fixtures, including both text and
binary-AXML manifests, corrupt archives, traversal paths, DTD/entity
manifests, oversized payloads, and compression bombs. These do not replace
testing with a broad corpus of real-world installable APKs.

This static parser is a research prototype. It does not validate APK v2/v3
signature blocks, fully resolve Android resource-table strings, disassemble
DEX code, follow dynamic loading, detect obfuscation, execute malware in a
sandbox, establish publisher identity, or provide device-wide/real-time
protection. Certificate metadata is descriptive only and does not establish
trust. A LOW RISK result cannot prove an APK is safe; verify source and
publisher independently.
