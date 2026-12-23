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

## Milestone 4.1 real-APK validation

The implementation was also inspected against the genuine open-source
[NewPipe v0.29.3 APK](https://github.com/TeamNewPipe/NewPipe/releases/tag/v0.29.3)
(`NewPipe_v0.29.3.apk`). The APK was downloaded from the project's release
assets and was not executed or installed.

- SHA-256:
  `0ab2b9b5103bd3173cb4540f9a2fe660d93a44ac17254e7d13b26d1d8f012192`
- Package: `org.schabi.newpipe`
- Application label: `NewPipe`
- Version: `0.29.3` (`1017`)
- SDK: minimum `23`, target `35`
- Requested permissions: 11
- Components: 13 activities, 12 services, 5 receivers, 4 providers
- Independent metadata cross-check: Androguard reported the same package,
  version, SDK, permission, and component totals.

The binary manifest parser successfully handled the real UTF-8 string pool,
namespaced typed attributes, integer and boolean values, start/end element
chunks, and component/permission declarations. A bounded `resources.arsc`
parser now resolves simple string resource references for application labels
and other manifest attributes. It is not a complete resource-table
implementation and does not implement complex resources or locale fallback
beyond selecting a supported string entry.

The APK contains a PKCS#7 `.RSA` signing file. Independent OpenSSL parsing
identified a self-issued certificate with subject/issuer
`C = DE, CN = Christian Schabesberger`, serial
`2c910744`, validity `2017-04-13` through `2042-04-07`. This is certificate
metadata extraction only. The project does not verify the APK v2/v3 signature
blocks, certificate-chain trust, APK signing-lineage integrity, or publisher
identity. The optional in-process certificate parser reports the same metadata
only when `cryptography` is available.

The repository preserves the real APK's binary manifest and independent
metadata in `tests/data/`; it does not preserve or commit the third-party APK
binary. The first genuine-manifest regression test extracts package, version,
SDK, permissions, and component counts from that structural fixture.

This static parser is a research prototype. It does not validate APK v2/v3
signature blocks, fully resolve Android resource-table strings, disassemble
DEX code, follow dynamic loading, detect obfuscation, execute malware in a
sandbox, establish publisher identity, or provide device-wide/real-time
protection. Certificate metadata is descriptive only and does not establish
trust. A LOW RISK result cannot prove an APK is safe; verify source and
publisher independently.
