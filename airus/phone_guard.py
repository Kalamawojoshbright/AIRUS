"""Bounded, non-executing static APK inspection."""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from pathlib import PurePosixPath
from typing import Any
import xml.etree.ElementTree as ET


MAX_APK_BYTES = 50 * 1024 * 1024
MAX_ENTRY_BYTES = 16 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 100 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2_000
MAX_COMPRESSION_RATIO = 200
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID = f"{{{ANDROID_NS}}}"

PERMISSION_INFO: dict[str, tuple[int, str, str]] = {
    "android.permission.READ_SMS": (8, "Reads SMS messages.", "May support messaging or fraud-screening features; unexpected in unrelated apps."),
    "android.permission.RECEIVE_SMS": (7, "Receives SMS broadcasts.", "May support OTP autofill; pairing with network or accessibility access deserves review."),
    "android.permission.SEND_SMS": (12, "Sends SMS messages.", "May support messaging; unexpected use can incur charges or send messages without the user's intent."),
    "android.permission.READ_CONTACTS": (5, "Reads contacts.", "May support social or calling features; check whether the app's purpose needs address-book access."),
    "android.permission.RECORD_AUDIO": (6, "Records microphone audio.", "May support calls, voice notes, or voice features; consider when access occurs."),
    "android.permission.CAMERA": (4, "Uses the camera.", "May support photos, scanning, or video; expected in camera-dependent apps."),
    "android.permission.ACCESS_FINE_LOCATION": (6, "Accesses precise location.", "May support navigation or nearby services; use only when the feature needs it."),
    "android.permission.ACCESS_COARSE_LOCATION": (3, "Accesses approximate location.", "May support local recommendations or weather; review background use."),
    "android.permission.READ_PHONE_STATE": (5, "Reads phone state or device identifiers.", "May support call-aware features; unnecessary collection can increase privacy risk."),
    "android.permission.CALL_PHONE": (9, "Places phone calls.", "May support a dialer; unexpected use could initiate calls."),
    "android.permission.READ_CALL_LOG": (9, "Reads call history.", "May support call-management features; sensitive personal activity data."),
    "android.permission.WRITE_CALL_LOG": (10, "Modifies call history.", "May support dialer functions; uncommon outside call-management apps."),
    "android.permission.REQUEST_INSTALL_PACKAGES": (8, "Can request installation of other packages.", "May support app stores or update tools; only install packages from trusted sources."),
    "android.permission.SYSTEM_ALERT_WINDOW": (8, "Can draw over other apps.", "May support accessibility or floating controls; overlays can imitate trusted screens."),
    "android.permission.FOREGROUND_SERVICE": (2, "Can run a foreground service.", "Common for active navigation, media, or calls; inspect the actual service purpose."),
    "android.permission.RECEIVE_BOOT_COMPLETED": (3, "Can start after device boot.", "May support alarms or background sync; unexpected persistence should be reviewed."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (8, "Declares an accessibility service binding.", "Legitimate assistive technology may need this; broad UI observation/control is sensitive."),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (6, "Declares a notification-listener service.", "May support notification management; this can expose message previews and alerts."),
    "android.permission.POST_NOTIFICATIONS": (1, "Can post notifications.", "Common user-facing behavior; does not by itself indicate risk."),
}
SENSITIVE_PREFIXES = (
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.READ_PHONE_STATE",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.FOREGROUND_SERVICE", "android.permission.RECEIVE_BOOT_COMPLETED",
)
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,512}", re.I)
DOMAIN_RE = re.compile(rb"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9.-])", re.I)
ACCESSIBILITY_BIND = "android.permission.BIND_ACCESSIBILITY_SERVICE"
DANGEROUS_ACTIONS = {
    "android.intent.action.BOOT_COMPLETED",
    "android.provider.Telephony.SMS_RECEIVED",
    "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.NEW_OUTGOING_CALL",
}


class APKInspectionError(ValueError):
    """APK input is unsupported, malformed, or exceeds safety limits."""


def _safe_xml(data: bytes) -> ET.Element:
    if len(data) > MAX_MANIFEST_BYTES:
        raise APKInspectionError("AndroidManifest.xml exceeds the 2 MiB limit")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        xml_text = data.decode("utf-16", errors="ignore")
    else:
        xml_text = data.decode("utf-8-sig", errors="ignore")
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise APKInspectionError("XML DTD and entities are not accepted")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise APKInspectionError("AndroidManifest.xml is malformed") from exc


def _read_len8(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise APKInspectionError("truncated binary XML string pool")
    first = data[pos]
    if first & 0x80:
        if pos + 1 >= len(data):
            raise APKInspectionError("truncated binary XML length")
        return ((first & 0x7F) << 8) | data[pos + 1], pos + 2
    return first, pos + 1


def _read_len16(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data):
        raise APKInspectionError("truncated binary XML string pool")
    first = int.from_bytes(data[pos:pos + 2], "little")
    if first & 0x8000:
        if pos + 4 > len(data):
            raise APKInspectionError("truncated binary XML length")
        second = int.from_bytes(data[pos + 2:pos + 4], "little")
        return ((first & 0x7FFF) << 16) | second, pos + 4
    return first, pos + 2


def _parse_string_pool(chunk: bytes) -> list[str]:
    if len(chunk) < 28:
        raise APKInspectionError("invalid binary XML string pool")
    string_count = int.from_bytes(chunk[8:12], "little")
    flags = int.from_bytes(chunk[16:20], "little")
    strings_start = int.from_bytes(chunk[20:24], "little")
    if string_count > 100_000 or strings_start > len(chunk):
        raise APKInspectionError("binary XML string pool exceeds limits")
    utf8 = bool(flags & 0x100)
    values: list[str] = []
    for index in range(string_count):
        offset_pos = 28 + index * 4
        if offset_pos + 4 > len(chunk):
            raise APKInspectionError("truncated binary XML string offsets")
        offset = int.from_bytes(chunk[offset_pos:offset_pos + 4], "little")
        pos = strings_start + offset
        if pos >= len(chunk):
            raise APKInspectionError("binary XML string offset is out of bounds")
        try:
            if utf8:
                _char_count, pos = _read_len8(chunk, pos)
                byte_count, pos = _read_len8(chunk, pos)
                raw = chunk[pos:pos + byte_count]
                if len(raw) != byte_count:
                    raise APKInspectionError("truncated binary XML UTF-8 string")
                values.append(raw.decode("utf-8"))
            else:
                char_count, pos = _read_len16(chunk, pos)
                byte_count = char_count * 2
                raw = chunk[pos:pos + byte_count]
                if len(raw) != byte_count:
                    raise APKInspectionError("truncated binary XML UTF-16 string")
                values.append(raw.decode("utf-16le"))
        except UnicodeDecodeError as exc:
            raise APKInspectionError("invalid binary XML string encoding") from exc
    return values


def _string(strings: list[str], index: int) -> str | None:
    return strings[index] if 0 <= index < len(strings) else None


def _typed_value(
    attribute: bytes,
    strings: list[str],
    resources: dict[int, str] | None = None,
) -> str | None:
    if len(attribute) < 20:
        return None
    raw_index = int.from_bytes(attribute[8:12], "little", signed=True)
    value_type = attribute[15]
    value = int.from_bytes(attribute[16:20], "little")
    if value_type == 0x01:
        if resources:
            resolved = resources.get(value)
            if resolved:
                return resolved
        return f"@0x{value:08x}"
    if value_type == 0x03:
        return _string(strings, value)
    if value_type == 0x12:
        return "true" if value else "false"
    if value_type in (0x10, 0x11):
        return str(value)
    if raw_index >= 0:
        return _string(strings, raw_index)
    return None


def _parse_resource_table(data: bytes) -> dict[int, str]:
    """Resolve simple string resource entries from an Android resource table."""
    if len(data) < 12:
        return {}
    if int.from_bytes(data[0:2], "little") != 0x0002:
        return {}
    file_size = int.from_bytes(data[4:8], "little")
    if file_size > len(data) or file_size < 12:
        return {}

    global_strings: list[str] = []
    packages: list[tuple[int, bytes]] = []
    pos = 12
    while pos + 8 <= file_size:
        chunk_type = int.from_bytes(data[pos:pos + 2], "little")
        header_size = int.from_bytes(data[pos + 2:pos + 4], "little")
        chunk_size = int.from_bytes(data[pos + 4:pos + 8], "little")
        if header_size < 8 or chunk_size < header_size or pos + chunk_size > file_size:
            return {}
        chunk = data[pos:pos + chunk_size]
        if chunk_type == 0x0001 and not global_strings:
            try:
                global_strings = _parse_string_pool(chunk)
            except APKInspectionError:
                global_strings = []
        elif chunk_type == 0x0200:
            package_id = int.from_bytes(chunk[8:12], "little") if len(chunk) >= 12 else 0
            if package_id:
                packages.append((package_id, chunk))
        pos += chunk_size

    resources: dict[int, str] = {}
    for package_id, package in packages:
        package_header_size = int.from_bytes(package[2:4], "little")
        pos = package_header_size
        while pos + 8 <= len(package):
            chunk_type = int.from_bytes(package[pos:pos + 2], "little")
            header_size = int.from_bytes(package[pos + 2:pos + 4], "little")
            chunk_size = int.from_bytes(package[pos + 4:pos + 8], "little")
            if header_size < 8 or chunk_size < header_size or pos + chunk_size > len(package):
                break
            chunk = package[pos:pos + chunk_size]
            if chunk_type == 0x0201:
                if len(chunk) < 20:
                    pos += chunk_size
                    continue
                type_id = chunk[8]
                type_flags = chunk[9]
                entry_count = int.from_bytes(chunk[12:16], "little")
                entries_start = int.from_bytes(chunk[16:20], "little")
                for entry_index in range(entry_count):
                    if type_flags & 0x01:
                        offset_table = header_size + entry_index * 4
                        if offset_table + 4 > len(chunk):
                            break
                        entry_index = int.from_bytes(chunk[offset_table:offset_table + 2], "little")
                        entry_offset = int.from_bytes(chunk[offset_table + 2:offset_table + 4], "little") * 4
                    elif type_flags & 0x02:
                        offset_table = header_size + entry_index * 2
                        if offset_table + 2 > len(chunk):
                            break
                        entry_offset = int.from_bytes(chunk[offset_table:offset_table + 2], "little") * 4
                        if entry_offset == 0xFFFF * 4:
                            continue
                    else:
                        offset_table = header_size + entry_index * 4
                        if offset_table + 4 > len(chunk):
                            break
                        entry_offset = int.from_bytes(chunk[offset_table:offset_table + 4], "little")
                    if entry_offset == 0xFFFFFFFF:
                        continue
                    entry_pos = entries_start + entry_offset
                    if entry_pos + 16 > len(chunk):
                        continue
                    entry_size = int.from_bytes(chunk[entry_pos:entry_pos + 2], "little")
                    if entry_size < 8 or entry_pos + entry_size > len(chunk):
                        continue
                    data_type = chunk[entry_pos + 11]
                    data = int.from_bytes(chunk[entry_pos + 12:entry_pos + 16], "little")
                    if data_type == 0x03:
                        value = _string(global_strings, data)
                        if value:
                            resources[(package_id << 24) | (type_id << 16) | entry_index] = value
            pos += chunk_size
    return resources


def _parse_binary_axml(
    data: bytes,
    resources: dict[int, str] | None = None,
) -> ET.Element:
    if len(data) < 8 or int.from_bytes(data[0:2], "little") != 0x0003:
        raise APKInspectionError("unsupported AndroidManifest.xml format")
    file_size = int.from_bytes(data[4:8], "little")
    if file_size > len(data) or file_size < 8:
        raise APKInspectionError("invalid binary XML file size")
    chunks: list[tuple[int, bytes]] = []
    pos = 8
    strings: list[str] = []
    while pos + 8 <= file_size:
        chunk_type = int.from_bytes(data[pos:pos + 2], "little")
        header_size = int.from_bytes(data[pos + 2:pos + 4], "little")
        chunk_size = int.from_bytes(data[pos + 4:pos + 8], "little")
        if header_size < 8 or chunk_size < header_size or pos + chunk_size > file_size:
            raise APKInspectionError("invalid binary XML chunk boundaries")
        chunk = data[pos:pos + chunk_size]
        if chunk_type == 0x0001:
            strings = _parse_string_pool(chunk)
        else:
            chunks.append((chunk_type, chunk))
        pos += chunk_size
    if pos != file_size or not strings:
        raise APKInspectionError("binary XML has no valid string pool")

    root = ET.Element("manifest")
    stack: list[ET.Element] = []
    for chunk_type, chunk in chunks:
        if chunk_type == 0x0102:
            if len(chunk) < 36:
                raise APKInspectionError("truncated binary XML start element")
            name_index = int.from_bytes(chunk[20:24], "little", signed=True)
            name = _string(strings, name_index)
            if not name:
                raise APKInspectionError("binary XML element has no name")
            element = ET.Element(name)
            attr_start = int.from_bytes(chunk[24:26], "little")
            attr_size = int.from_bytes(chunk[26:28], "little")
            attr_count = int.from_bytes(chunk[28:30], "little")
            attr_base = 16 + attr_start
            if attr_count > 1_000 or attr_size < 20 or attr_base + attr_count * attr_size > len(chunk):
                raise APKInspectionError("invalid binary XML attributes")
            for index in range(attr_count):
                attr = chunk[attr_base + index * attr_size:attr_base + (index + 1) * attr_size]
                namespace_index = int.from_bytes(attr[0:4], "little", signed=True)
                attr_name_index = int.from_bytes(attr[4:8], "little", signed=True)
                attr_name = _string(strings, attr_name_index)
                if not attr_name:
                    continue
                namespace = _string(strings, namespace_index) if namespace_index >= 0 else None
                if namespace:
                    attr_name = f"{{{namespace}}}{attr_name}"
                value = _typed_value(attr, strings, resources)
                element.set(attr_name, value or "")
            if stack:
                stack[-1].append(element)
            else:
                root = element
            stack.append(element)
        elif chunk_type == 0x0103:
            name_index = int.from_bytes(chunk[20:24], "little", signed=True) if len(chunk) >= 24 else -1
            name = _string(strings, name_index)
            if not stack or stack[-1].tag != name:
                raise APKInspectionError("unbalanced binary XML element")
            stack.pop()
    if stack:
        raise APKInspectionError("unterminated binary XML elements")
    return root


def _parse_manifest(
    data: bytes,
    resources: dict[int, str] | None = None,
) -> ET.Element:
    if data.startswith(b"\x03\x00"):
        return _parse_binary_axml(data, resources)
    return _safe_xml(data)


def _manifest_value(element: ET.Element, name: str) -> str | None:
    return element.attrib.get(ANDROID + name) or element.attrib.get(name)


def _component_name(raw: str | None, package: str) -> str | None:
    if not raw:
        return None
    if raw.startswith("."):
        return package + raw
    if "." not in raw:
        return f"{package}.{raw}"
    return raw


def _scan_archive(data: bytes) -> tuple[zipfile.ZipFile, list[zipfile.ZipInfo]]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        raise APKInspectionError("file is not a valid APK ZIP archive") from exc
    infos = archive.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        archive.close()
        raise APKInspectionError("APK contains too many archive entries")
    seen: set[str] = set()
    total = 0
    for info in infos:
        name = info.filename
        path = PurePosixPath(name)
        if name in seen:
            archive.close()
            raise APKInspectionError("APK contains duplicate archive paths")
        seen.add(name)
        if (
            name.startswith(("/", "\\"))
            or "\\" in name
            or "\x00" in name
            or re.match(r"^[A-Za-z]:", name)
            or ".." in path.parts
        ):
            archive.close()
            raise APKInspectionError("APK contains an unsafe archive path")
        if info.flag_bits & 0x1:
            archive.close()
            raise APKInspectionError("encrypted ZIP entries are not supported")
        if info.file_size < 0 or info.compress_size < 0 or info.file_size > MAX_ENTRY_BYTES:
            archive.close()
            raise APKInspectionError("APK archive entry exceeds size limits")
        total += info.file_size
        if total > MAX_TOTAL_UNCOMPRESSED:
            archive.close()
            raise APKInspectionError("APK uncompressed contents exceed 100 MiB")
        if info.file_size > 1_000_000 and info.compress_size == 0:
            archive.close()
            raise APKInspectionError("suspicious zero-size compressed entry")
        if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
            archive.close()
            raise APKInspectionError("APK compression ratio exceeds safety limit")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            archive.close()
            raise APKInspectionError("unsupported APK compression method")
    if "AndroidManifest.xml" not in seen:
        archive.close()
        raise APKInspectionError("APK is missing AndroidManifest.xml")
    return archive, infos


def _permission_analysis(permissions: list[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    scores: list[dict[str, Any]] = []
    for permission in permissions:
        if permission == ACCESSIBILITY_BIND or permission.endswith(".BIND_ACCESSIBILITY_SERVICE"):
            points, meaning, context = PERMISSION_INFO["android.permission.BIND_ACCESSIBILITY_SERVICE"]
        else:
            points, meaning, context = PERMISSION_INFO.get(
                permission,
                (0, "Requests an Android permission.", "No specific risk rule is defined for this permission."),
            )
        if points:
            findings.append({
                "type": "sensitive_permission",
                "permission": permission,
                "risk_points": points,
                "what_it_allows": meaning,
                "context": context,
                "evidence": f"AndroidManifest.xml declares {permission}",
            })
            scores.append({"permission": permission, "points": points})
    return findings, scores


def inspect_apk(
    data: bytes,
    filename: str = "upload.apk",
    known_hashes: dict[str, dict[str, str]] | None = None,
    sample_fixture: bool = False,
) -> dict[str, Any]:
    if not isinstance(data, bytes) or not data:
        raise APKInspectionError("APK file is empty")
    if len(data) > MAX_APK_BYTES:
        raise APKInspectionError("APK exceeds the 50 MiB upload limit")
    if not data.startswith(b"PK"):
        raise APKInspectionError("APK must be a ZIP-based Android package")
    if not isinstance(filename, str) or len(filename) > 160 or any(ord(char) < 32 for char in filename):
        raise APKInspectionError("invalid upload filename")

    file_hash = hashlib.sha256(data).hexdigest()
    archive, infos = _scan_archive(data)
    try:
        manifest_info = next(info for info in infos if info.filename == "AndroidManifest.xml")
        try:
            manifest_data = archive.read(manifest_info)
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            raise APKInspectionError("AndroidManifest.xml could not be safely decompressed") from exc
        resources: dict[int, str] = {}
        try:
            resource_info = next(info for info in infos if info.filename == "resources.arsc")
            resource_data = archive.read(resource_info)
            resources = _parse_resource_table(resource_data)
        except StopIteration:
            pass
        except (OSError, zipfile.BadZipFile, RuntimeError):
            resources = {}
        root = _parse_manifest(manifest_data, resources)
        if root.tag != "manifest":
            raise APKInspectionError("AndroidManifest.xml root element is not manifest")
        package_name = root.attrib.get("package", "")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package_name):
            raise APKInspectionError("APK manifest has an invalid package name")

        application = root.find("application")
        app_name = _manifest_value(application, "label") if application is not None else None
        permissions = sorted({
            _manifest_value(element, "name") or ""
            for element in root
            if element.tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}
            and _manifest_value(element, "name")
        })
        sdk = root.find("uses-sdk")
        components: list[dict[str, Any]] = []
        if application is not None:
            component_types = {"activity", "activity-alias", "service", "receiver", "provider"}
            for element in application:
                if element.tag not in component_types:
                    continue
                exported = _manifest_value(element, "exported")
                permission = _manifest_value(element, "permission")
                actions = sorted({
                    action.attrib.get(ANDROID + "name", "")
                    for action in element.findall(".//action")
                    if action.attrib.get(ANDROID + "name")
                })
                intent_filters = len(element.findall("intent-filter"))
                components.append({
                    "type": element.tag,
                    "name": _component_name(_manifest_value(element, "name"), package_name),
                    "exported": exported == "true" if exported is not None else (intent_filters > 0),
                    "exported_declared": exported is not None,
                    "permission": permission,
                    "intent_actions": actions,
                    "intent_filter_count": intent_filters,
                })

        findings, _permission_scores = _permission_analysis(permissions)
        # Permission declarations alone are weak context; cap their total contribution.
        score = min(sum(min(finding["risk_points"], 6) for finding in findings), 15)
        exported_findings = []
        for component in components:
            if component["exported"] and not component["permission"]:
                points = 6 if component["intent_filter_count"] else 3
                dangerous = sorted(set(component["intent_actions"]) & DANGEROUS_ACTIONS)
                if dangerous:
                    points += 6
                exported_findings.append({
                    "type": "exported_component",
                    "component": component["name"],
                    "component_type": component["type"],
                    "risk_points": points,
                    "evidence": {
                        "exported": True,
                        "permission_guard": None,
                        "intent_actions": component["intent_actions"],
                        "dangerous_actions": dangerous,
                    },
                    "reason": "Other apps may be able to invoke this component without a manifest permission; some exported entry points are expected.",
                })
                score += points
        findings.extend(exported_findings)

        accessibility_components = [
            item for item in components
            if item["type"] == "service"
            and item["permission"] == ACCESSIBILITY_BIND
        ]
        if accessibility_components:
            findings.append({
                "type": "accessibility_service",
                "risk_points": 12,
                "components": [item["name"] for item in accessibility_components],
                "evidence": "Manifest declares a service protected by BIND_ACCESSIBILITY_SERVICE.",
                "reason": "Accessibility services can observe or interact with UI; this is legitimate for assistive apps but sensitive.",
            })
            score += 12
        notification_listener_components = [
            item for item in components
            if item["type"] == "service"
            and item["permission"] == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
        ]
        if notification_listener_components:
            findings.append({
                "type": "notification_listener_service",
                "risk_points": 8,
                "components": [item["name"] for item in notification_listener_components],
                "evidence": "Manifest declares a service protected by BIND_NOTIFICATION_LISTENER_SERVICE.",
                "reason": "Notification access may expose message previews and alerts; it can be legitimate for notification-management apps.",
            })
            score += 8

        readable = []
        for info in infos:
            if info.is_dir():
                continue
            if info.filename == "AndroidManifest.xml":
                continue
            lowered = info.filename.lower()
            if lowered.endswith((".xml", ".dex", ".txt", ".json", ".html", ".js", ".properties")):
                if info.file_size <= MAX_ENTRY_BYTES:
                    readable.append(info)
        embedded_domains: set[str] = set()
        for info in readable:
            try:
                content = archive.read(info)
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                raise APKInspectionError(f"APK entry {info.filename} could not be safely decompressed") from exc
            if info.filename.endswith(".xml") and b"networkSecurityConfig" in content:
                pass
            if info.filename.endswith("res/xml/network_security_config.xml"):
                try:
                    network_root = _safe_xml(content)
                    for element in network_root.iter():
                        if element.attrib.get("cleartextTrafficPermitted", "").lower() == "true":
                            findings.append({
                                "type": "cleartext_traffic",
                                "risk_points": 12,
                                "evidence": f"{info.filename} permits cleartext traffic",
                                "reason": "Cleartext traffic can expose data on untrusted networks; some legacy integrations may require it.",
                            })
                            score += 12
                            break
                except APKInspectionError:
                    findings.append({
                        "type": "network_config_incomplete",
                        "risk_points": 0,
                        "evidence": f"{info.filename} could not be parsed",
                        "reason": "Network security configuration is present but could not be interpreted.",
                    })
            for match in DOMAIN_RE.findall(content):
                domain = match.decode("ascii", "ignore").lower().strip(".")
                if len(domain) <= 253 and not domain.endswith((".png", ".jpg", ".gif")):
                    embedded_domains.add(domain)

        if application is not None and _manifest_value(application, "debuggable") == "true":
            score += 15
            findings.append({
                "type": "debuggable_build",
                "risk_points": 15,
                "evidence": "application android:debuggable is true",
                "reason": "Debuggable release builds expose debugging surfaces; this may be intentional for development builds.",
            })
        if package_name.startswith(("com.android.", "com.google.android.")):
            score += 8
            findings.append({
                "type": "package_namespace_review",
                "risk_points": 8,
                "evidence": f"Third-party APK declares reserved-looking package namespace {package_name}",
                "reason": "System-like package names can be used for impersonation; this heuristic is not proof and legitimate system packages exist.",
            })
        if application is not None and _manifest_value(application, "usesCleartextTraffic") == "true":
            score += 12
            findings.append({
                "type": "cleartext_traffic",
                "risk_points": 12,
                "evidence": "application android:usesCleartextTraffic is true",
                "reason": "The app allows cleartext network traffic, which may expose data on untrusted networks.",
            })

        permission_set = set(permissions)
        if (
            "android.permission.RECEIVE_SMS" in permission_set
            and "android.permission.INTERNET" in permission_set
            and accessibility_components
        ):
            score += 15
            findings.append({
                "type": "sensitive_permission_combination",
                "risk_points": 15,
                "permissions": ["android.permission.RECEIVE_SMS", "android.permission.INTERNET", ACCESSIBILITY_BIND],
                "evidence": "SMS receipt, Internet access, and an accessibility service are declared together.",
                "reason": "This combination could support legitimate workflows but increases the impact of misuse; inspect app purpose and developer trust.",
            })

        known_hash = (known_hashes or {}).get(file_hash)
        if known_hash:
            findings.append({
                "type": "known_hash_match",
                "risk_points": 100 if known_hash.get("classification") == "known_malicious_test" else 0,
                "evidence": f"SHA-256 exactly matches local indicator {file_hash}",
                "indicator": known_hash,
            })
            score += 100 if known_hash.get("classification") == "known_malicious_test" else 0

        score = min(score, 100)
        risk = "HIGH RISK" if score >= 60 else "REVIEW REQUIRED" if score >= 20 else "LOW RISK"
        signer_entries = [
            info.filename for info in infos
            if info.filename.upper().startswith("META-INF/")
            and info.filename.upper().endswith((".RSA", ".DSA", ".EC"))
        ]
        certificate_metadata: dict[str, Any]
        try:
            from cryptography.hazmat.primitives.serialization.pkcs7 import load_der_pkcs7_certificates

            certificates = []
            for entry_name in signer_entries:
                raw_signature = archive.read(entry_name)
                for certificate in load_der_pkcs7_certificates(raw_signature):
                    cert = certificate
                    certificates.append({
                        "subject": cert.subject.rfc4514_string(),
                        "issuer": cert.issuer.rfc4514_string(),
                        "not_before": cert.not_valid_before_utc.isoformat(),
                        "not_after": cert.not_valid_after_utc.isoformat(),
                        "serial_number_hex": format(cert.serial_number, "x"),
                    })
            certificate_metadata = {
                "status": "parsed" if certificates else "no_v1_certificate_found",
                "signing_files": signer_entries,
                "certificates": certificates,
            }
        except ImportError:
            certificate_metadata = {
                "status": "metadata_parser_unavailable",
                "signing_files": signer_entries,
                "certificates": [],
                "note": "Optional cryptography package is not installed; APK signing blocks are not validated.",
            }
        except (ValueError, TypeError, OSError, zipfile.BadZipFile, RuntimeError, AttributeError):
            certificate_metadata = {
                "status": "certificate_parse_failed",
                "signing_files": signer_entries,
                "certificates": [],
            }

        recommendation = (
            "Do not install until you verify the source and resolve the high-risk findings."
            if risk == "HIGH RISK"
            else "Review the findings against the app's intended functionality and publisher."
            if risk == "REVIEW REQUIRED"
            else "No high-risk static indicators were found; this does not prove the APK is safe."
        )
        return {
            "report_version": 1,
            "analysis_type": "static_apk_inspection",
            "status": "complete",
            "sample_fixture": sample_fixture,
            "fixture_notice": (
                "Synthetic controlled test fixture; metadata is intentionally fabricated and the APK is not installable."
                if sample_fixture else None
            ),
            "file": {
                "name": filename,
                "size_bytes": len(data),
                "sha256": file_hash,
            },
            "application": {
                "package_name": package_name,
                "application_name": app_name,
                "version_name": _manifest_value(root, "versionName"),
                "version_code": _manifest_value(root, "versionCode"),
                "min_sdk": _manifest_value(sdk, "minSdkVersion") if sdk is not None else None,
                "target_sdk": _manifest_value(sdk, "targetSdkVersion") if sdk is not None else None,
            },
            "permissions": permissions,
            "permission_analysis": findings,
            "components": components,
            "component_counts": {
                kind: sum(component["type"] == kind for component in components)
                for kind in ("activity", "service", "receiver", "provider")
            },
            "signing_certificate": certificate_metadata,
            "embedded_domains": sorted(embedded_domains)[:100],
            "risk_assessment": {
                "score": score,
                "outcome": risk,
                "findings": findings,
                "reasons": [finding.get("reason", finding.get("context", "")) for finding in findings],
                "recommendation": recommendation,
                "limitations": [
                    "Static analysis cannot prove an APK is safe or detect all malware.",
                    "The APK was never executed; runtime behavior is not assessed.",
                    "Signing certificate metadata is descriptive and is not a full signature verification.",
                    "Sensitive permissions may be legitimate depending on app purpose.",
                    "Known-hash matching uses only the configured local indicator set.",
                ],
            },
            "archive": {
                "entry_count": len(infos),
                "uncompressed_bytes": sum(item.file_size for item in infos),
            },
            "execution": "not_executed",
        }
    finally:
        archive.close()


def build_sample_apk() -> bytes:
    """Create a deterministic, explicitly non-installable, synthetic APK fixture."""
    manifest = b"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
 package="org.airus.fixture.wallet" android:versionCode="7" android:versionName="2.1-test">
 <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="34"/>
 <uses-permission android:name="android.permission.INTERNET"/>
 <uses-permission android:name="android.permission.RECEIVE_SMS"/>
 <uses-permission android:name="android.permission.READ_CONTACTS"/>
 <application android:label="AIRUS Synthetic Wallet Fixture" android:debuggable="true"
  android:usesCleartextTraffic="true">
  <activity android:name=".MainActivity" android:exported="true">
   <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
  </activity>
  <service android:name=".AssistService" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"
   android:exported="true"/>
  <receiver android:name=".BootReceiver" android:exported="true">
   <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
  </receiver>
 </application>
</manifest>"""
    files = {
        "AndroidManifest.xml": manifest,
        "classes.dex": b"dex\n035\x00AIRUS synthetic test fixture only\x00https://example.test/fixture",
        "res/xml/network_security_config.xml": (
            b'<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>'
        ),
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, content)
    return output.getvalue()


def is_synthetic_sample(data: bytes) -> bool:
    return hashlib.sha256(data).hexdigest() == "89878a16a4e747075735ea70962ce51913875e8d16be09281ad7c2869b4071c2"


def load_local_hash_database(path: str | None = None) -> dict[str, dict[str, str]]:
    if path is None:
        return {}
    try:
        with open(path, encoding="utf-8") as file:
            value = json.load(file)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("could not read local APK hash database") from exc
    if not isinstance(value, dict) or set(value) != {"hashes"} or not isinstance(value["hashes"], list):
        raise ValueError("invalid local APK hash database")
    result: dict[str, dict[str, str]] = {}
    for item in value["hashes"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"sha256", "classification", "source", "reason"}
            or not isinstance(item["sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
            or not isinstance(item["classification"], str)
            or item["classification"] not in {"known_malicious_test", "benign_test"}
            or any(not isinstance(item[field], str) or len(item[field]) > 120 for field in ("source", "reason"))
        ):
            raise ValueError("invalid local APK hash database entry")
        result[item["sha256"]] = {
            "classification": item["classification"],
            "source": item["source"],
            "reason": item["reason"],
        }
    return result
