"""
Checks on what is actually shipped: the built Android App Bundle, the iOS
build (an .ipa or an exported Xcode project), and the Expo OTA configuration
that decides which builds an update reaches.

Source checks (agents.android_release) say what a build should be; these read
the build itself. The bundle's manifest is the merged one — every library's
permissions and components are in it — so a permission an SDK added, a
component it forgot to mark exported, or a debuggable flag shows up here and
nowhere else.

Offline and dependency-free: an .aab's manifest is aapt2's protobuf XML, read
with a small decoder below; Info.plist with plistlib.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import zipfile
import zlib
from typing import Any, Dict, Iterable, List, Optional, Tuple

from agents.android_release import (
    DEFAULT_MIN_TARGET_SDK,
    SEVERITY_ORDER,
    _finding,
)

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# What reading a damaged, encrypted or oddly compressed zip entry can raise.
READ_ERRORS = (
    zipfile.BadZipFile,
    OSError,
    EOFError,
    RuntimeError,  # encrypted entry
    NotImplementedError,  # unsupported compression method
    zlib.error,
)

# The bundle's zip sizes aren't Play's download sizes (Play generates the
# split APKs and states the limits in Console), so size is a heads-up only.
BASE_MODULE_WATCH = 150 * 1024 * 1024

# Permissions Play asks about in its permission declarations or that need a
# Data safety answer.
SENSITIVE_PERMISSIONS = {
    "android.permission.ACCESS_FINE_LOCATION": "precise location",
    "android.permission.ACCESS_COARSE_LOCATION": "approximate location",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "background location",
    "android.permission.CAMERA": "camera",
    "android.permission.RECORD_AUDIO": "microphone",
    "android.permission.READ_CONTACTS": "contacts",
    "android.permission.READ_PHONE_STATE": "phone state",
    "android.permission.READ_EXTERNAL_STORAGE": "files",
    "android.permission.READ_MEDIA_IMAGES": "photos",
    "android.permission.READ_MEDIA_VIDEO": "videos",
    "android.permission.QUERY_ALL_PACKAGES": "installed apps (needs a Play declaration)",
    "android.permission.SYSTEM_ALERT_WINDOW": "draw over other apps",
    "android.permission.REQUEST_INSTALL_PACKAGES": "install packages (needs a Play declaration)",
    "com.google.android.gms.permission.AD_ID": "advertising id",
}


# ── aapt2 protobuf XML (Resources.proto: XmlNode / XmlElement / XmlAttribute) ──


def _varint(b: bytes, i: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        if i >= len(b):
            raise ValueError("truncated varint")
        c = b[i]
        i += 1
        result |= (c & 0x7F) << shift
        shift += 7
        if not c & 0x80:
            return result, i
        if shift > 63:
            raise ValueError("varint too long")


def _fields(b: bytes) -> List[Tuple[int, int, Any]]:
    out, i = [], 0
    while i < len(b):
        key, i = _varint(b, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, i = _varint(b, i)
        elif wire == 2:
            n, i = _varint(b, i)
            if i + n > len(b):
                raise ValueError("truncated field")
            value = b[i : i + n]
            i += n
        elif wire == 5:
            value, i = b[i : i + 4], i + 4
        elif wire == 1:
            value, i = b[i : i + 8], i + 8
        else:
            raise ValueError(f"unsupported wire type {wire}")
        out.append((field, wire, value))
    return out


def _primitive(item: bytes) -> Optional[str]:
    """The text of a compiled Item's Primitive (field 7): ints as decimal,
    booleans as true/false. None when the item isn't a primitive."""
    for f, w, v in _fields(item):
        if f == 7 and w == 2:
            for pf, pw, pv in _fields(v):
                if pw != 0:
                    continue
                if pf == 8:  # boolean_value
                    return "true" if pv else "false"
                if pf == 6:  # int_decimal_value (int32)
                    return str(pv - (1 << 64) if pv >= 1 << 63 else pv)
                if pf == 7:  # int_hexadecimal_value
                    return str(pv)
    return None


def _text(v: Any) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else ""


def _element(b: bytes, depth: int = 0) -> Dict[str, Any]:
    if depth > 200:
        raise ValueError("manifest nested too deeply")
    el: Dict[str, Any] = {"name": "", "attrs": {}, "children": []}
    for f, w, v in _fields(b):
        if w != 2:
            continue
        if f == 3:
            el["name"] = _text(v)
        elif f == 4:
            ns = name = value = ""
            prim = None
            for af, aw, av in _fields(v):
                if aw != 2:
                    continue
                if af == 1:
                    ns = _text(av)
                elif af == 2:
                    name = _text(av)
                elif af == 3:
                    value = _text(av)
                elif af == 6:
                    prim = _primitive(av)
            # Attributes in other namespaces (tools:, app:) keep their URI so
            # they can't shadow the real attribute of the same name.
            if ns == ANDROID_NS:
                key = "android:" + name
            elif ns:
                key = "{" + ns + "}" + name
            else:
                key = name
            # The compiled value is what the platform reads; the raw string is
            # only what the author typed ("TRUE", "007").
            el["attrs"][key] = prim if prim is not None else value
        elif f == 5:
            for nf, nw, nv in _fields(v):
                if nf == 1 and nw == 2:
                    el["children"].append(_element(nv, depth + 1))
    return el


def parse_proto_manifest(data: bytes) -> Dict[str, Any]:
    """The bundle's AndroidManifest.xml (aapt2 proto) as nested dicts."""
    for f, w, v in _fields(data):
        if f == 1 and w == 2:
            return _element(v)
    raise ValueError("no root element")


def _iter(el: Dict[str, Any], name: str) -> Iterable[Dict[str, Any]]:
    if el["name"] == name:
        yield el
    for child in el["children"]:
        yield from _iter(child, name)


def _int(value: str) -> Optional[int]:
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        return None


# ── Android App Bundle ─────────────────────────────────────────────────────


_HASHES = {
    "SHA-512": "sha512",
    "SHA-384": "sha384",
    "SHA-256": "sha256",
    "SHA1": "sha1",
    "SHA-1": "sha1",
}


def _b64digest(algo: str, data_iter: Iterable[bytes]) -> str:
    import base64
    import hashlib

    h = hashlib.new(_HASHES[algo.upper()])
    for chunk in data_iter:
        h.update(chunk)
    return base64.b64encode(h.digest()).decode()


def _manifest_sections(text: str) -> List[Dict[str, str]]:
    """MANIFEST.MF as sections of {header: value}, continuation lines joined."""
    text = text.replace("\r\n", "\n").replace("\n ", "")
    sections = []
    for block in text.split("\n\n"):
        entry: Dict[str, str] = {}
        for line in block.split("\n"):
            if ":" in line:
                key, value = line.split(":", 1)
                entry[key.strip()] = value.strip()
        if entry:
            sections.append(entry)
    return sections


def _raw_sections(mf_bytes: bytes) -> List[bytes]:
    """MANIFEST.MF split into raw sections, each with its trailing blank line,
    as the .SF per-section digests are computed over."""
    parts = re.split(rb"(\r\n\r\n|\n\n|\r\r)", mf_bytes)
    out = []
    for i in range(0, len(parts) - 1, 2):
        out.append(parts[i] + parts[i + 1])
    if len(parts) % 2 == 1 and parts[-1]:
        out.append(parts[-1])
    return out


def _block_signs(block: bytes, sf: bytes) -> Optional[bool]:
    """Whether a PKCS#7/CMS block is a valid signature over the .SF, checked
    with openssl (certificate chain not checked: Play checks the upload key).
    None when it can't be checked (no openssl, no writable temp directory)."""
    import shutil
    import subprocess
    import tempfile

    openssl = shutil.which("openssl")
    if not openssl:
        return None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            bp, sp = os.path.join(tmp, "b"), os.path.join(tmp, "s")
            with open(bp, "wb") as fh:
                fh.write(block)
            with open(sp, "wb") as fh:
                fh.write(sf)
            done = subprocess.run(
                [
                    openssl,
                    "cms",
                    "-verify",
                    "-noverify",
                    "-binary",
                    "-inform",
                    "DER",
                    "-in",
                    bp,
                    "-content",
                    sp,
                    "-out",
                    os.devnull,
                ],
                capture_output=True,
                timeout=60,
            )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.returncode == 0


def bundle_config_problem(data: bytes) -> str:
    """Why BundleConfig.pb isn't a usable bundle config, or "" when it is:
    it must parse as protobuf and name the bundletool version that built it
    (Bundletool.version: field 1, then field 2)."""
    try:
        top = _fields(data)
        tool = [v for f, w, v in top if f == 1 and w == 2]
        if not tool:
            return "it names no bundletool version"
        version = [v for f, w, v in _fields(tool[0]) if f == 2 and w == 2]
        if not version or not re.fullmatch(
            rb"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", version[0]
        ):
            return "its bundletool version is missing or malformed"
    except ValueError as exc:
        return f"it doesn't parse ({exc})"
    return ""


def _signature_status(z: zipfile.ZipFile, names: List[str]) -> Tuple[bool, str, bool]:
    """Whether the JAR signature holds, like `jarsigner -verify` minus the
    certificate chain: a signer X whose non-empty X.RSA/.EC/.DSA block signs
    X.SF (checked with openssl when available), X.SF matching MANIFEST.MF
    (whole-file digest, or per section when signed -sectionsonly), and every
    file listed in MANIFEST.MF with a matching digest. Returns
    (ok, problem, block_checked)."""
    info = {i.filename: i for i in z.infolist()}
    if "META-INF/MANIFEST.MF" not in info:
        return False, "no META-INF/MANIFEST.MF", False
    try:
        mf_bytes = z.read("META-INF/MANIFEST.MF")
    except READ_ERRORS as exc:
        return False, f"MANIFEST.MF unreadable ({exc})", False
    mf_sections = {}
    for raw in _raw_sections(mf_bytes)[1:]:
        text = raw.decode("utf-8", "replace").replace("\r\n ", "").replace("\n ", "")
        m = re.search(r"^Name:\s*(.+?)\s*$", text, re.MULTILINE)
        if m:
            mf_sections[m.group(1)] = raw

    problem = "no signer whose .SF matches MANIFEST.MF"
    # Every verified signer, with what it covers (None: the whole manifest).
    # An entry is signed when at least one verified signer covers it, so the
    # order of signers in the zip doesn't matter.
    signers: List[Tuple[Optional[set], bool]] = []
    for name in names:
        m = re.match(r"META-INF/([^/]+)\.(RSA|EC|DSA)$", name, re.IGNORECASE)
        if not m or info[name].file_size == 0:
            continue
        sf = next(
            (n for n in names if n.upper() == f"META-INF/{m.group(1)}.SF".upper()), None
        )
        if not sf:
            continue
        try:
            sf_bytes, block = z.read(sf), z.read(name)
        except READ_ERRORS:
            continue
        sf_text = (
            sf_bytes.decode("utf-8", "replace").replace("\r\n ", "").replace("\n ", "")
        )
        whole = [
            (a, v)
            for a, v in re.findall(
                r"^([A-Z0-9-]+)-Digest-Manifest:\s*(\S+)", sf_text, re.MULTILINE
            )
            if a.upper() in _HASHES
        ]
        section_names: set = set()
        if whole:
            matches = any(_b64digest(a, [mf_bytes]) == v for a, v in whole)
        else:
            # -sectionsonly: each .SF section digests its MANIFEST.MF section.
            matches, seen = True, 0
            for section in sf_text.replace("\r\n", "\n").split("\n\n")[1:]:
                nm = re.search(r"^Name:\s*(.+?)\s*$", section, re.MULTILINE)
                dg = re.search(r"^([A-Z0-9-]+)-Digest:\s*(\S+)", section, re.MULTILINE)
                if not nm or not dg or dg.group(1).upper() not in _HASHES:
                    continue
                seen += 1
                section_names.add(nm.group(1))
                raw = mf_sections.get(nm.group(1))
                if raw is None or _b64digest(dg.group(1), [raw]) != dg.group(2):
                    matches = False
            matches = matches and seen > 0
        if not matches:
            continue
        signs = _block_signs(block, sf_bytes)
        if signs is False:
            problem = f"{name} doesn't sign {sf}"
            continue
        signers.append((None if whole else section_names, signs is True))
    if not signers:
        return False, problem, False
    block_checked = all(checked for _, checked in signers)

    listed: Dict[str, Tuple[str, str]] = {}
    for section in _manifest_sections(mf_bytes.decode("utf-8", "replace"))[1:]:
        entry = section.get("Name")
        for key, value in section.items():
            if (
                entry
                and key.endswith("-Digest")
                and key[: -len("-Digest")].upper() in _HASHES
            ):
                listed[entry] = (key[: -len("-Digest")], value)
    for name, item in info.items():
        if name.endswith("/") or name.upper().startswith("META-INF/"):
            continue
        if name not in listed or not any(
            cov is None or name in cov for cov, _ in signers
        ):
            return False, f"{name} isn't covered by the signature", block_checked
        algo, value = listed[name]
        try:
            with z.open(item) as fh:
                actual = _b64digest(algo, iter(lambda: fh.read(1 << 20), b""))
        except READ_ERRORS as exc:
            return False, f"{name} unreadable ({exc})", block_checked
        if actual != value:
            return (
                False,
                f"{name} changed after signing (digest mismatch)",
                block_checked,
            )
    return True, "", block_checked


def audit_aab(
    path: str,
    expected_package: str = "",
    expected_version_code: Optional[int] = None,
    play_version_codes: Optional[Iterable[int]] = None,
    min_target_sdk: int = DEFAULT_MIN_TARGET_SDK,
) -> Dict[str, Any]:
    where = path
    findings: List[Dict[str, str]] = []
    info: Dict[str, Any] = {"kind": "aab"}
    try:
        z = zipfile.ZipFile(path)
    except READ_ERRORS as exc:
        return _report(
            [
                _finding(
                    "HIGH",
                    "aab_unreadable",
                    where,
                    f"Not a readable zip: {exc}",
                    "Rebuild the bundle",
                )
            ],
            info,
        )
    with z:
        names = z.namelist()
        config_problem = ""
        if "BundleConfig.pb" not in names:
            config_problem = "it is missing"
        else:
            try:
                config_problem = bundle_config_problem(z.read("BundleConfig.pb"))
            except READ_ERRORS as exc:
                config_problem = f"it can't be read ({exc})"
        if "base/manifest/AndroidManifest.xml" not in names:
            return _report(
                [
                    _finding(
                        "HIGH",
                        "aab_no_base_manifest",
                        where,
                        "No base/manifest/AndroidManifest.xml: this isn't an Android App Bundle",
                        "Build an .aab (Build App Bundle), not an .apk or a zip",
                    )
                ],
                info,
            )
        try:
            manifest = parse_proto_manifest(z.read("base/manifest/AndroidManifest.xml"))
        except (ValueError,) + READ_ERRORS as exc:
            return _report(
                [
                    _finding(
                        "HIGH",
                        "aab_manifest_unreadable",
                        where,
                        f"The bundle's manifest can't be decoded ({exc})",
                        "Rebuild the bundle",
                    )
                ],
                info,
            )
        base_size = sum(
            i.compress_size for i in z.infolist() if i.filename.startswith("base/")
        )
        libs = {
            n.split("/")[2]
            for n in names
            if n.startswith("base/lib/") and n.count("/") >= 3
        }
        signed, signature_problem, block_checked = _signature_status(z, names)

    attrs = manifest["attrs"]
    package = attrs.get("package", "")
    version_code = _int(attrs.get("android:versionCode", ""))
    sdk = next(_iter(manifest, "uses-sdk"), {"attrs": {}})["attrs"]
    target = _int(sdk.get("android:targetSdkVersion", ""))
    permissions = sorted(
        p["attrs"].get("android:name", "") for p in _iter(manifest, "uses-permission")
    )
    info.update(
        {
            "package": package,
            "versionCode": version_code,
            "versionName": attrs.get("android:versionName", ""),
            "minSdk": _int(sdk.get("android:minSdkVersion", "")),
            "targetSdk": target,
            "permissions": permissions,
            "abis": sorted(libs),
            "base_module_bytes": base_size,
            "signed": signed,
            "signature_block_checked": block_checked,
        }
    )

    if expected_package and package != expected_package:
        findings.append(
            _finding(
                "HIGH",
                "aab_wrong_package",
                where,
                f"The bundle's package is {package or '(none)'}, not {expected_package}",
                "Build with the right package name; Play only accepts the app's own package",
            )
        )
    if version_code is None:
        findings.append(
            _finding(
                "HIGH",
                "aab_no_version_code",
                where,
                "The manifest has no versionCode",
                "Rebuild the bundle",
            )
        )
    else:
        if expected_version_code is not None and version_code != expected_version_code:
            findings.append(
                _finding(
                    "HIGH",
                    "aab_version_code_differs",
                    where,
                    f"The bundle's versionCode is {version_code} but its stamp says {expected_version_code}",
                    "Rebuild with the project's build script so the stamp describes the bundle",
                )
            )
        codes = [int(c) for c in (play_version_codes or [])]
        if codes and version_code <= max(codes):
            findings.append(
                _finding(
                    "HIGH",
                    "aab_version_code_not_new",
                    where,
                    f"versionCode {version_code} isn't above the highest on Play ({max(codes)}); Play refuses it",
                    "Rebuild with the next versionCode",
                )
            )
    if target is None:
        findings.append(
            _finding(
                "HIGH",
                "aab_no_target_sdk",
                where,
                "The manifest has no targetSdkVersion",
                "Set the target API and rebuild",
            )
        )
    elif target < min_target_sdk:
        findings.append(
            _finding(
                "HIGH",
                "aab_target_sdk_too_low",
                where,
                f"The built bundle targets API {target}, below Play's floor of {min_target_sdk}",
                f"Raise the target API to {min_target_sdk} or higher and rebuild",
            )
        )

    application = next(_iter(manifest, "application"), {"attrs": {}, "children": []})
    if str(application["attrs"].get("android:debuggable", "")).lower() in ("true", "1"):
        findings.append(
            _finding(
                "CRITICAL",
                "aab_debuggable",
                where,
                "The bundle is debuggable; Play refuses it, and anyone could attach a debugger",
                "Build a release (non-development) build",
            )
        )
    if str(application["attrs"].get("android:usesCleartextTraffic", "")).lower() in (
        "true",
        "1",
    ):
        findings.append(
            _finding(
                "MEDIUM",
                "aab_cleartext_traffic",
                where,
                "The app allows unencrypted HTTP traffic",
                "Remove usesCleartextTraffic, or limit it with a network security config",
            )
        )
    for kind in ("activity", "activity-alias", "service", "receiver"):
        for comp in _iter(manifest, kind):
            has_filter = any(c["name"] == "intent-filter" for c in comp["children"])
            if has_filter and "android:exported" not in comp["attrs"]:
                findings.append(
                    _finding(
                        "HIGH",
                        "aab_component_exported_missing",
                        where,
                        f"<{kind}> {comp['attrs'].get('android:name', '(unnamed)')} in the merged manifest has an intent filter but no android:exported (it came from the game or a library); Android 12+ refuses to install the app",
                        'Add android:exported in the custom manifest (tools:node="merge" on that component if a library declares it)',
                    )
                )

    for perm in permissions:
        if perm in SENSITIVE_PERMISSIONS:
            findings.append(
                _finding(
                    (
                        "MEDIUM"
                        if perm != "com.google.android.gms.permission.AD_ID"
                        else "INFO"
                    ),
                    "aab_sensitive_permission",
                    where,
                    f"The merged manifest requests {perm} ({SENSITIVE_PERMISSIONS[perm]}), possibly added by a library",
                    'Declare it in Play\'s Data safety / permission declarations, or remove it with tools:node="remove"',
                )
            )

    for abi32, abi64 in (("armeabi-v7a", "arm64-v8a"), ("x86", "x86_64")):
        if abi32 in libs and abi64 not in libs:
            findings.append(
                _finding(
                    "HIGH",
                    "aab_missing_64bit",
                    where,
                    f"The bundle has {abi32} native code but no {abi64}; Play requires the 64-bit counterpart",
                    f"Build with {abi64} enabled",
                )
            )
    if not signed:
        findings.append(
            _finding(
                "HIGH",
                "aab_unsigned",
                where,
                f"The bundle's signature doesn't hold ({signature_problem}); Play refuses it",
                "Sign with the upload key (the build script's keystore settings)",
            )
        )
    if config_problem:
        findings.append(
            _finding(
                "HIGH",
                "aab_no_bundle_config",
                where,
                f"The bundle's BundleConfig.pb is unusable: {config_problem}; bundletool and Play reject the bundle",
                "Build the .aab with Unity, Gradle or bundletool, not by zipping files",
            )
        )
    if signed and not block_checked:
        findings.append(
            _finding(
                "INFO",
                "aab_signature_block_unchecked",
                where,
                "The signature's digests match, but the signature block itself wasn't verified (openssl isn't available)",
                "Install openssl, or run `jarsigner -verify` on the bundle",
            )
        )
    if base_size > BASE_MODULE_WATCH:
        findings.append(
            _finding(
                "LOW",
                "aab_base_large",
                where,
                f"The base module's files are {base_size // (1024 * 1024)} MB compressed in the bundle; Play's limit applies to the generated download, so check the size report in Play Console",
                "Consider asset packs (Play Asset Delivery) before the next content update",
            )
        )
    return _report(findings, info)


# ── iOS: .ipa or exported Xcode project ────────────────────────────────────


def _ios_plist(z: zipfile.ZipFile) -> Tuple[str, Optional[dict], List[str]]:
    names = z.namelist()
    app_plists = [
        n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)
    ]
    candidates = app_plists or [
        n for n in names if re.fullmatch(r"(?:[^/]+/)?Info\.plist", n)
    ]
    if not candidates:
        return "", None, names
    name = sorted(candidates, key=len)[0]
    try:
        data = plistlib.loads(z.read(name))
        return name, data if isinstance(data, dict) else None, names
    except Exception:  # plistlib and zipfile raise several types on bad input
        return name, None, names


_PLACEHOLDER = re.compile(r"\$[({]([A-Z_][A-Z0-9_]*)(?::[^)}]*)?[)}]")


def _expand(value: str, pbxproj: str) -> str:
    """Resolve $(VAR) / ${VAR} from the Xcode project's build settings when
    every configuration agrees on one value; otherwise leave it as is."""

    def sub(m: "re.Match[str]") -> str:
        found = set(
            v.strip().strip('"')
            for v in re.findall(rf"\b{m.group(1)}\s*=\s*([^;]+);", pbxproj)
        )
        # Unity's export has the app, UnityFramework and a test target: the
        # framework and test targets keep Unity's own ids or placeholders.
        app = {v for v in found if "$" not in v and not v.startswith("com.unity3d.")}
        if len(found) == 1:
            return found.pop()
        return app.pop() if len(app) == 1 else m.group(0)

    return _PLACEHOLDER.sub(sub, value) if pbxproj else value


def _unresolved(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value))


def audit_ios_build(
    path: str,
    expected_bundle_id: str = "",
    expected_version: str = "",
    expected_build: str = "",
) -> Dict[str, Any]:
    where = path
    findings: List[Dict[str, str]] = []
    info: Dict[str, Any] = {"kind": "ios"}
    try:
        z = zipfile.ZipFile(path)
    except READ_ERRORS as exc:
        return _report(
            [
                _finding(
                    "HIGH",
                    "ios_unreadable",
                    where,
                    f"Not a readable zip: {exc}",
                    "Rebuild or re-export",
                )
            ],
            info,
        )
    with z:
        plist_name, plist, names = _ios_plist(z)
        corrupt: List[str] = []
        pbx = ""
        for n in names:
            if n.endswith(".xcodeproj/project.pbxproj"):
                try:
                    pbx += z.read(n).decode("utf-8", "replace")
                except READ_ERRORS as exc:
                    corrupt.append(f"{n} ({exc})")
        entitlements = ""
        for n in names:
            if n.endswith(("archived-expanded-entitlements.xcent", ".entitlements")):
                try:
                    entitlements += z.read(n).decode("utf-8", "replace")
                except (KeyError,) + READ_ERRORS as exc:
                    corrupt.append(f"{n} ({exc})")
    if plist is None:
        return _report(
            [
                _finding(
                    "HIGH",
                    "ios_no_info_plist",
                    where,
                    "No readable app Info.plist in the archive",
                    "Pass an .ipa or the zipped Xcode export",
                )
            ],
            info,
        )
    for entry in corrupt:
        findings.append(
            _finding(
                "HIGH",
                "ios_archive_corrupt",
                where,
                f"An entry in the archive is corrupt: {entry}",
                "Re-export or rebuild; don't upload a damaged archive",
            )
        )
    is_ipa = plist_name.startswith("Payload/")
    bundle_id = _expand(str(plist.get("CFBundleIdentifier", "")), pbx)
    version = _expand(str(plist.get("CFBundleShortVersionString", "")), pbx)
    build = _expand(str(plist.get("CFBundleVersion", "")), pbx)
    info.update(
        {
            "archive": "ipa" if is_ipa else "xcode-export",
            "bundle_id": bundle_id,
            "version": version,
            "build": build,
            "minimum_os": plist.get("MinimumOSVersion", ""),
        }
    )
    # An export's Info.plist can still hold build-setting placeholders.
    for key, label in (
        ("CFBundleIdentifier", "bundle id"),
        ("CFBundleShortVersionString", "version"),
        ("CFBundleVersion", "build number"),
    ):
        value = plist.get(key)
        if not isinstance(value, str) or not value.strip():
            findings.append(
                _finding(
                    "HIGH",
                    "ios_missing_identity",
                    where,
                    f"Info.plist has no {key} ({label}); App Store Connect refuses the upload",
                    "Rebuild from a project with the identity set",
                )
            )
    for expected_value, actual, label in (
        (expected_version, version, "version"),
        (expected_build, build, "build number"),
    ):
        if expected_value and _unresolved(actual):
            findings.append(
                _finding(
                    "HIGH",
                    "ios_identity_unverified",
                    where,
                    f"The {label} is the unresolved placeholder {actual}, so it can't be checked against {expected_value}",
                    "Pass the .ipa, or an export whose Xcode project sets it for the app target",
                )
            )
    if expected_bundle_id and _unresolved(bundle_id):
        findings.append(
            _finding(
                "HIGH",
                "ios_bundle_id_unverified",
                where,
                f"The bundle id is the unresolved placeholder {bundle_id}, so it can't be checked against {expected_bundle_id}",
                "Pass the .ipa, or an export whose Xcode project sets PRODUCT_BUNDLE_IDENTIFIER for the app target",
            )
        )
    if (
        expected_bundle_id
        and bundle_id != expected_bundle_id
        and not _unresolved(bundle_id)
    ):
        findings.append(
            _finding(
                "HIGH",
                "ios_wrong_bundle_id",
                where,
                f"The bundle id is {bundle_id}, not {expected_bundle_id}",
                "Fix the bundle identifier and rebuild",
            )
        )
    if expected_version and version != expected_version and not _unresolved(version):
        findings.append(
            _finding(
                "HIGH",
                "ios_wrong_version",
                where,
                f"The version is {version}, not {expected_version}; App Store Connect files it under another version",
                "Set the marketing version and rebuild",
            )
        )
    if expected_build and build != expected_build and not _unresolved(build):
        findings.append(
            _finding(
                "MEDIUM",
                "ios_build_number_differs",
                where,
                f"The build number is {build}, not {expected_build}",
                "Check which build this is before uploading",
            )
        )
    if "ITSAppUsesNonExemptEncryption" not in plist:
        findings.append(
            _finding(
                "MEDIUM",
                "ios_export_compliance_missing",
                where,
                "ITSAppUsesNonExemptEncryption isn't set, so every TestFlight build waits on the export-compliance question",
                "Set it (false when the app only uses standard HTTPS)",
            )
        )
    for key, value in plist.items():
        if key.startswith("NS") and key.endswith("UsageDescription"):
            if not str(value).strip():
                findings.append(
                    _finding(
                        "HIGH",
                        "ios_empty_usage_description",
                        where,
                        f"{key} is empty; App Review rejects a permission prompt with no purpose string",
                        "Write a specific sentence saying what the app uses it for",
                    )
                )
    uses_admob = any("GoogleMobileAds" in n for n in names)
    uses_ads = uses_admob or any("UnityAds" in n for n in names)
    if uses_admob and not plist.get("GADApplicationIdentifier"):
        findings.append(
            _finding(
                "HIGH",
                "ios_admob_app_id_missing",
                where,
                "The Google Mobile Ads SDK is in the build but GADApplicationIdentifier isn't set; the app crashes at launch",
                "Set the AdMob app id in the ads plugin's settings and rebuild",
            )
        )
    if uses_ads and not plist.get("SKAdNetworkItems"):
        findings.append(
            _finding(
                "LOW",
                "ios_skadnetwork_missing",
                where,
                "Ads are in the build but SKAdNetworkItems is empty, so ad networks can't attribute installs",
                "Add the ad networks' SKAdNetwork ids",
            )
        )
    if re.search(
        r"<key>aps-environment</key>\s*<string>development</string>", entitlements
    ):
        findings.append(
            _finding(
                "HIGH",
                "ios_push_development_entitlement",
                where,
                "The aps-environment entitlement is 'development' in a build meant for the store; push won't reach store users",
                "Sign with the distribution profile (aps-environment production)",
            )
        )
    return _report(findings, info)


# ── Expo OTA updates ───────────────────────────────────────────────────────


def resolve_eas_profile(eas: Dict[str, Any], profile: str) -> Dict[str, Any]:
    """An eas.json build profile with its `extends` chain applied."""
    builds = eas.get("build") if isinstance(eas, dict) else {}
    builds = builds if isinstance(builds, dict) else {}
    seen: List[str] = []
    chain: List[Dict[str, Any]] = []
    name = profile
    while name and name in builds and name not in seen:
        seen.append(name)
        layer = builds[name] if isinstance(builds[name], dict) else {}
        chain.append(layer)
        parent = layer.get("extends", "")
        name = parent if isinstance(parent, str) else ""
    resolved: Dict[str, Any] = {}
    for layer in reversed(chain):
        for key, value in layer.items():
            if key == "extends":
                continue
            if isinstance(value, dict) and isinstance(resolved.get(key), dict):
                merged = dict(resolved[key])
                merged.update(value)
                resolved[key] = merged
            else:
                resolved[key] = value
    return resolved


def audit_expo_updates(
    app_json: str, eas_json: str = "", package_json: str = ""
) -> Dict[str, Any]:
    """Whether OTA updates can reach the right builds, and only those."""
    findings: List[Dict[str, str]] = []
    info: Dict[str, Any] = {"kind": "expo-updates"}
    try:
        app = json.loads(app_json)
    except json.JSONDecodeError:
        return _report(
            [
                _finding(
                    "MEDIUM",
                    "expo_app_json_unreadable",
                    "app.json",
                    "app.json isn't valid JSON",
                    "Fix it",
                )
            ],
            info,
        )
    expo = app.get("expo", app) if isinstance(app, dict) else {}
    if not isinstance(expo, dict):
        expo = {}
    deps: Dict[str, Any] = {}
    if package_json:
        try:
            pkg = json.loads(package_json)
            if isinstance(pkg, dict):
                for key in ("dependencies", "devDependencies"):
                    if isinstance(pkg.get(key), dict):
                        deps.update(pkg[key])
        except json.JSONDecodeError:
            pass
    uses_updates = "expo-updates" in deps or bool(expo.get("updates"))
    info["uses_updates"] = uses_updates
    if not uses_updates:
        return _report(findings, info)

    base_runtime = expo.get("runtimeVersion")
    for platform in ("ios", "android"):
        section = expo.get(platform) if isinstance(expo.get(platform), dict) else {}
        runtime = section.get("runtimeVersion", base_runtime)
        if runtime is None:
            findings.append(
                _finding(
                    "HIGH",
                    "expo_runtime_version_missing",
                    "app.json",
                    f"expo-updates is used but {platform} has no runtimeVersion; an update can't be matched to the {platform} builds it is compatible with",
                    'Set runtimeVersion, preferably {"policy": "fingerprint"} or {"policy": "appVersion"}',
                )
            )
        elif isinstance(runtime, str):
            findings.append(
                _finding(
                    "MEDIUM",
                    "expo_runtime_version_fixed",
                    "app.json",
                    f"{platform} runtimeVersion is the fixed string {runtime!r}: after a native change, updates still reach older builds and can crash them",
                    'Use {"policy": "fingerprint"} (or bump the string with every native change)',
                )
            )
    updates = expo.get("updates") if isinstance(expo.get("updates"), dict) else {}
    if updates.get("enabled") is False:
        findings.append(
            _finding(
                "HIGH",
                "expo_updates_disabled",
                "app.json",
                "expo-updates is installed but updates.enabled is false, so no build will apply OTA updates",
                "Remove updates.enabled: false, or remove expo-updates if OTA isn't used",
            )
        )
    if not updates.get("url"):
        findings.append(
            _finding(
                "MEDIUM",
                "expo_updates_url_missing",
                "app.json",
                "updates.url isn't set, so builds don't know where to fetch updates",
                "Run `eas update:configure`",
            )
        )

    if eas_json:
        try:
            eas = json.loads(eas_json)
        except json.JSONDecodeError:
            eas = {}
        if not isinstance(eas, dict) or not isinstance(eas.get("build"), dict):
            eas = {"build": {}}
        channels: Dict[str, str] = {}
        for name in eas.get("build") or {}:
            profile = resolve_eas_profile(eas, name)
            channel = profile.get("channel", "")
            if not isinstance(channel, str):
                findings.append(
                    _finding(
                        "MEDIUM",
                        "expo_channel_invalid",
                        "eas.json",
                        f"Build profile '{name}' has a channel that isn't a string",
                        "Set the channel to a name",
                    )
                )
                channel = ""
            channels[name] = channel
            if (
                not channel
                and profile.get("distribution", "store") != "internal"
                and not profile.get("developmentClient")
            ):
                findings.append(
                    _finding(
                        "MEDIUM",
                        "expo_profile_without_channel",
                        "eas.json",
                        f"Build profile '{name}' has no update channel (after applying `extends`), so its builds get no OTA updates",
                        f'Give it a channel (for example "channel": "{name}")',
                    )
                )
        info["channels"] = channels
        by_channel: Dict[str, List[str]] = {}
        for name, channel in channels.items():
            if channel:
                by_channel.setdefault(channel, []).append(name)
        for channel, profiles in by_channel.items():
            if "production" in profiles and len(profiles) > 1:
                findings.append(
                    _finding(
                        "HIGH",
                        "expo_channel_shared_with_production",
                        "eas.json",
                        f"Profiles {sorted(profiles)} share the channel '{channel}' with production: a test update would reach store users",
                        "Give production its own channel",
                    )
                )
    return _report(findings, info)


def _report(findings: List[Dict[str, str]], info: Dict[str, Any]) -> Dict[str, Any]:
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        **info,
        "findings": findings,
        "by_severity": counts,
        "total_issues": len(findings),
        "ready": not any(
            SEVERITY_ORDER[f["severity"]] <= SEVERITY_ORDER["HIGH"] for f in findings
        ),
    }


def audit_artifact(path: str, **expected: Any) -> Dict[str, Any]:
    """Dispatch on what the file is: an App Bundle, or an iOS build."""
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
    except READ_ERRORS:
        names = set()
    if "base/manifest/AndroidManifest.xml" in names or path.endswith(".aab"):
        keys = (
            "expected_package",
            "expected_version_code",
            "play_version_codes",
            "min_target_sdk",
        )
        return audit_aab(path, **{k: v for k, v in expected.items() if k in keys})
    keys = ("expected_bundle_id", "expected_version", "expected_build")
    return audit_ios_build(path, **{k: v for k, v in expected.items() if k in keys})
