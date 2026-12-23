from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from airus.phone_guard import (
    APKInspectionError,
    MAX_APK_BYTES,
    _parse_binary_axml,
    _typed_value,
    build_sample_apk,
    inspect_apk,
    is_synthetic_sample,
    load_local_hash_database,
)


ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _binary_manifest() -> bytes:
    strings = [
        "manifest", "package", "org.example.binary", ANDROID_NS, "uses-sdk", "minSdkVersion",
        "24", "targetSdkVersion", "34", "uses-permission", "name",
        "android.permission.RECEIVE_SMS", "application", "label", "Binary App",
        "activity", "MainActivity", "exported", "true", "intent-filter",
        "action", "android.intent.action.MAIN",
    ]
    indexes = {value: index for index, value in enumerate(strings)}
    string_data = bytearray()
    offsets = []
    for value in strings:
        encoded = value.encode("utf-8")
        offsets.append(len(string_data))
        string_data.extend((len(value), len(encoded)))
        string_data.extend(encoded)
        string_data.append(0)
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(string_data)
    pool = bytearray()
    pool.extend((0x0001).to_bytes(2, "little"))
    pool.extend((28).to_bytes(2, "little"))
    pool.extend(pool_size.to_bytes(4, "little"))
    pool.extend(len(strings).to_bytes(4, "little"))
    pool.extend((0).to_bytes(4, "little"))
    pool.extend((0x100).to_bytes(4, "little"))
    pool.extend(strings_start.to_bytes(4, "little"))
    pool.extend((0).to_bytes(4, "little"))
    for offset in offsets:
        pool.extend(offset.to_bytes(4, "little"))
    pool.extend(string_data)

    chunks = [bytes(pool)]

    def start(name: str, attributes: list[tuple[str, str]] = ()) -> None:
        chunk_size = 36 + 20 * len(attributes)
        chunk = bytearray()
        chunk.extend((0x0102).to_bytes(2, "little"))
        chunk.extend((16).to_bytes(2, "little"))
        chunk.extend(chunk_size.to_bytes(4, "little"))
        chunk.extend((1).to_bytes(4, "little"))
        chunk.extend((0xFFFFFFFF).to_bytes(4, "little"))
        chunk.extend((0xFFFFFFFF).to_bytes(4, "little"))
        chunk.extend(indexes[name].to_bytes(4, "little"))
        chunk.extend((20).to_bytes(2, "little"))
        chunk.extend((20).to_bytes(2, "little"))
        chunk.extend(len(attributes).to_bytes(2, "little"))
        chunk.extend((0).to_bytes(6, "little"))
        for attr_name, value in attributes:
            namespace = indexes[ANDROID_NS] if attr_name in {
                "minSdkVersion", "targetSdkVersion", "name", "label", "exported"
            } else 0xFFFFFFFF
            chunk.extend(namespace.to_bytes(4, "little"))
            chunk.extend(indexes[attr_name].to_bytes(4, "little"))
            chunk.extend(indexes[value].to_bytes(4, "little"))
            chunk.extend((8).to_bytes(2, "little"))
            chunk.append(0)
            chunk.append(0x03)
            chunk.extend(indexes[value].to_bytes(4, "little"))
        chunks.append(bytes(chunk))

    def end(name: str) -> None:
        chunks.append(
            (0x0103).to_bytes(2, "little")
            + (16).to_bytes(2, "little")
            + (24).to_bytes(4, "little")
            + (1).to_bytes(4, "little")
            + (0xFFFFFFFF).to_bytes(4, "little")
            + (0xFFFFFFFF).to_bytes(4, "little")
            + indexes[name].to_bytes(4, "little")
        )

    start("manifest", [("package", "org.example.binary")])
    start("uses-sdk", [("minSdkVersion", "24"), ("targetSdkVersion", "34")])
    end("uses-sdk")
    start("uses-permission", [("name", "android.permission.RECEIVE_SMS")])
    end("uses-permission")
    start("application", [("label", "Binary App")])
    start("activity", [("name", "MainActivity"), ("exported", "true")])
    start("intent-filter")
    start("action", [("name", "android.intent.action.MAIN")])
    end("action")
    end("intent-filter")
    end("activity")
    end("application")
    end("manifest")
    body = b"".join(chunks)
    return (0x0003).to_bytes(2, "little") + (8).to_bytes(2, "little") + (8 + len(body)).to_bytes(4, "little") + body


def apk_with_manifest(manifest: bytes, extras: dict[str, bytes] | None = None) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        for path, content in (extras or {}).items():
            archive.writestr(path, content)
    return output.getvalue()


class APKInspectionTests(unittest.TestCase):
    def test_genuine_newpipe_binary_manifest_regression(self):
        fixture_root = Path(__file__).parent / "data"
        metadata = json.loads(
            (fixture_root / "newpipe-v0.29.3.json").read_text(encoding="utf-8")
        )
        manifest = (fixture_root / "newpipe-v0.29.3-AndroidManifest.bin").read_bytes()
        report = inspect_apk(apk_with_manifest(manifest), "NewPipe_v0.29.3.apk")
        self.assertEqual(report["application"]["package_name"], metadata["package_name"])
        self.assertEqual(report["application"]["version_name"], metadata["version_name"])
        self.assertEqual(report["application"]["version_code"], metadata["version_code"])
        self.assertEqual(report["application"]["min_sdk"], metadata["min_sdk"])
        self.assertEqual(report["application"]["target_sdk"], metadata["target_sdk"])
        self.assertEqual(len(report["permissions"]), metadata["permission_count"])
        self.assertEqual(report["component_counts"], metadata["component_counts"])
        self.assertEqual(report["archive"]["entry_count"], 1)

    def test_malformed_binary_xml_and_typed_attributes_are_rejected_or_supported(self):
        with self.assertRaises(APKInspectionError):
            _parse_binary_axml(b"\x03\x00\x08\x00\x08\x00\x00\x00")
        with self.assertRaises(APKInspectionError):
            _parse_binary_axml(
                (0x0003).to_bytes(2, "little")
                + (8).to_bytes(2, "little")
                + (16).to_bytes(4, "little")
                + b"\x00" * 8
            )
        boolean_attribute = bytearray(20)
        boolean_attribute[8:12] = (-1).to_bytes(4, "little", signed=True)
        boolean_attribute[15] = 0x12
        boolean_attribute[16:20] = (1).to_bytes(4, "little")
        self.assertEqual(_typed_value(bytes(boolean_attribute), []), "true")
        reference_attribute = bytearray(20)
        reference_attribute[8:12] = (-1).to_bytes(4, "little", signed=True)
        reference_attribute[15] = 0x01
        reference_attribute[16:20] = (0x7F13003A).to_bytes(4, "little")
        self.assertEqual(
            _typed_value(bytes(reference_attribute), [], {0x7F13003A: "NewPipe"}),
            "NewPipe",
        )

    def test_synthetic_sample_metadata_permissions_components_and_findings(self):
        data = build_sample_apk()
        report = inspect_apk(data, "fixture.apk", sample_fixture=True)
        self.assertEqual(report["application"]["package_name"], "org.airus.fixture.wallet")
        self.assertEqual(report["application"]["application_name"], "AIRUS Synthetic Wallet Fixture")
        self.assertEqual(report["application"]["version_name"], "2.1-test")
        self.assertEqual(report["application"]["version_code"], "7")
        self.assertEqual(report["application"]["min_sdk"], "23")
        self.assertIn("android.permission.RECEIVE_SMS", report["permissions"])
        self.assertEqual(report["component_counts"]["activity"], 1)
        self.assertTrue(any(component["exported"] for component in report["components"]))
        finding_types = {finding["type"] for finding in report["risk_assessment"]["findings"]}
        self.assertIn("accessibility_service", finding_types)
        self.assertIn("debuggable_build", finding_types)
        self.assertIn("cleartext_traffic", finding_types)
        self.assertIn("sensitive_permission_combination", finding_types)
        self.assertEqual(report["execution"], "not_executed")
        self.assertTrue(report["sample_fixture"])
        self.assertEqual(len(report["file"]["sha256"]), 64)

    def test_compiled_binary_manifest_metadata_is_parsed(self):
        manifest = _binary_manifest()
        parsed = _parse_binary_axml(manifest)
        self.assertEqual(parsed.attrib["package"], "org.example.binary")
        report = inspect_apk(apk_with_manifest(manifest), "binary.apk")
        self.assertEqual(report["application"]["package_name"], "org.example.binary")
        self.assertEqual(report["application"]["application_name"], "Binary App")
        self.assertEqual(report["application"]["min_sdk"], "24")
        self.assertIn("android.permission.RECEIVE_SMS", report["permissions"])
        activity = next(item for item in report["components"] if item["type"] == "activity")
        self.assertEqual(activity["name"], "org.example.binary.MainActivity")
        self.assertTrue(activity["exported"])

    def test_sha256_known_hash_matching_is_local_and_exact(self):
        sample = build_sample_apk()
        import hashlib
        digest = hashlib.sha256(sample).hexdigest()
        report = inspect_apk(
            sample,
            known_hashes={
                digest: {
                    "classification": "known_malicious_test",
                    "source": "synthetic unit test",
                    "reason": "controlled hash-match test only",
                }
            },
        )
        self.assertEqual(report["risk_assessment"]["outcome"], "HIGH RISK")
        self.assertIn(
            "known_hash_match",
            {finding["type"] for finding in report["risk_assessment"]["findings"]},
        )
        self.assertEqual(report["file"]["sha256"], digest)
        default_hashes = load_local_hash_database("airus/known_apk_hashes.json")
        known_report = inspect_apk(sample, known_hashes=default_hashes, sample_fixture=is_synthetic_sample(sample))
        self.assertTrue(known_report["sample_fixture"])
        self.assertEqual(known_report["risk_assessment"]["outcome"], "HIGH RISK")

    def test_invalid_corrupt_oversized_and_zip_bomb_archives_rejected(self):
        with self.assertRaises(APKInspectionError):
            inspect_apk(b"not an apk")
        with self.assertRaises(APKInspectionError):
            inspect_apk(b"PK\x03\x04broken")
        with self.assertRaises(APKInspectionError):
            inspect_apk(b"PK" + b"\x00" * MAX_APK_BYTES)
        bomb = apk_with_manifest(
            b'<manifest package="org.example.safe"/>',
            {"assets/repetitive.txt": b"0" * 2_000_000},
        )
        with self.assertRaises(APKInspectionError):
            inspect_apk(bomb)

    def test_path_traversal_duplicate_entries_and_xml_entities_rejected(self):
        unsafe_path = apk_with_manifest(
            b'<manifest package="org.example.safe"/>',
            {"../outside.txt": b"unsafe"},
        )
        with self.assertRaises(APKInspectionError):
            inspect_apk(unsafe_path)
        entity_manifest = b'<!DOCTYPE manifest [<!ENTITY x "x">]><manifest package="org.example.safe"/>'
        with self.assertRaises(APKInspectionError):
            inspect_apk(apk_with_manifest(entity_manifest))
        utf16_entity_manifest = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE manifest [<!ENTITY x "x">]><manifest package="org.example.safe"/>'
        ).encode("utf-16")
        with self.assertRaises(APKInspectionError):
            inspect_apk(apk_with_manifest(utf16_entity_manifest))
        duplicate = io.BytesIO()
        with zipfile.ZipFile(duplicate, "w") as archive:
            archive.writestr("AndroidManifest.xml", b'<manifest package="org.example.safe"/>')
            archive.writestr("AndroidManifest.xml", b'<manifest package="org.example.other"/>')
        with self.assertRaises(APKInspectionError):
            inspect_apk(duplicate.getvalue())

    def test_archive_without_manifest_and_invalid_package_are_rejected(self):
        with self.assertRaises(APKInspectionError):
            inspect_apk(apk_with_manifest(b"not manifest", {"classes.dex": b"dex"}))
        invalid = b'<manifest package="not a package name"/>'
        with self.assertRaises(APKInspectionError):
            inspect_apk(apk_with_manifest(invalid))

    def test_local_hash_database_schema_validation(self):
        with self.assertRaises(ValueError):
            load_local_hash_database("/does/not/exist")
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as file:
            json.dump({
                "hashes": [{
                    "sha256": "0" * 64,
                    "classification": [],
                    "source": "fixture",
                    "reason": "invalid value type",
                }]
            }, file)
            file.flush()
            with self.assertRaises(ValueError):
                load_local_hash_database(file.name)

    def test_findings_are_explainable_and_risk_not_permission_only(self):
        benign_manifest = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="org.example.camera"><uses-sdk android:minSdkVersion="23" android:targetSdkVersion="34"/>
            <uses-permission android:name="android.permission.CAMERA"/>
            <application android:label="Camera"><activity android:name=".MainActivity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
            </activity></application></manifest>"""
        report = inspect_apk(apk_with_manifest(benign_manifest))
        permission_finding = next(
            finding for finding in report["risk_assessment"]["findings"]
            if finding["type"] == "sensitive_permission"
        )
        self.assertIn("may support", permission_finding["context"].lower())
        self.assertNotEqual(report["risk_assessment"]["outcome"], "HIGH RISK")

        cleartext_manifest = benign_manifest.replace(
            b'android:label="Camera"',
            b'android:label="Camera" android:usesCleartextTraffic="true"',
        )
        cleartext = inspect_apk(apk_with_manifest(cleartext_manifest))
        self.assertIn(
            "cleartext_traffic",
            {finding["type"] for finding in cleartext["risk_assessment"]["findings"]},
        )

    def test_many_sensitive_permissions_alone_do_not_create_high_risk(self):
        declarations = "".join(
            f'<uses-permission android:name="{permission}"/>'
            for permission in (
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_CONTACTS",
                "android.permission.RECORD_AUDIO",
                "android.permission.CAMERA",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.CALL_PHONE",
                "android.permission.READ_CALL_LOG",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.SYSTEM_ALERT_WINDOW",
            )
        )
        manifest = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="org.example.multi"><application label="Example"/></manifest>'
        ).replace("</manifest>", declarations + "</manifest>").encode()
        report = inspect_apk(apk_with_manifest(manifest))
        self.assertNotEqual(report["risk_assessment"]["outcome"], "HIGH RISK")


if __name__ == "__main__":
    unittest.main()
