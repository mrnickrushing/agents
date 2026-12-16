"""What a built artifact contains (agents.artifact_audit) and the CLI gate."""

import json
import os
import plistlib
import subprocess
import sys
import zipfile

from agents.artifact_audit import (
    audit_aab,
    audit_artifact,
    audit_expo_updates,
    parse_proto_manifest,
    resolve_eas_profile,
)
from agents.mobile_deploy import MobileDeployAgent
from tests.aab_fixture import element, manifest, write_aab


def _rules(report):
    return {f["rule"] for f in report["findings"]}


def _real(report):
    """Findings, minus the note that the signature block couldn't be
    cryptographically checked (no openssl on this machine)."""
    return [
        f for f in report["findings"] if f["rule"] != "aab_signature_block_unchecked"
    ]


def test_proto_manifest_round_trip():
    parsed = parse_proto_manifest(manifest(package="com.x.y", version_code=7))
    assert parsed["name"] == "manifest"
    assert parsed["attrs"]["package"] == "com.x.y"
    assert parsed["attrs"]["android:versionCode"] == "7"


def test_clean_bundle(tmp_path):
    path = tmp_path / "g.aab"
    write_aab(path)
    report = audit_aab(
        str(path),
        expected_package="com.example.game",
        expected_version_code=12,
        play_version_codes=[11],
    )
    assert _real(report) == [] and report["ready"]
    assert report["abis"] == ["arm64-v8a"] and report["signed"]


def test_bundle_failures(tmp_path):
    exported_missing = element(
        "activity", {"android:name": ".Main"}, [element("intent-filter")]
    )
    m = manifest(
        package="com.other",
        version_code=11,
        target=34,
        permissions=[
            "android.permission.CAMERA",
            "com.google.android.gms.permission.AD_ID",
        ],
        application_attrs={
            "android:debuggable": "true",
            "android:usesCleartextTraffic": "true",
        },
        components=[exported_missing],
    )
    path = tmp_path / "bad.aab"
    write_aab(path, manifest_bytes=m, abis=("armeabi-v7a",), signed=False)
    rules = _rules(
        audit_aab(
            str(path),
            expected_package="com.example.game",
            expected_version_code=12,
            play_version_codes=[11],
        )
    )
    assert {
        "aab_wrong_package",
        "aab_version_code_differs",
        "aab_version_code_not_new",
        "aab_target_sdk_too_low",
        "aab_debuggable",
        "aab_cleartext_traffic",
        "aab_component_exported_missing",
        "aab_sensitive_permission",
        "aab_missing_64bit",
        "aab_unsigned",
    } <= rules


def test_not_a_bundle(tmp_path):
    path = tmp_path / "x.aab"
    path.write_bytes(b"plain")
    assert "aab_unreadable" in _rules(audit_aab(str(path)))
    with zipfile.ZipFile(tmp_path / "y.aab", "w") as z:
        z.writestr("base/manifest/AndroidManifest.xml", b"\xff\xff")
    assert "aab_manifest_unreadable" in _rules(audit_aab(str(tmp_path / "y.aab")))


def _ipa(path, plist, extra=()):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "Payload/Game.app/Info.plist",
            plistlib.dumps(plist, fmt=plistlib.FMT_BINARY),
        )
        for name, data in extra:
            z.writestr(name, data)


def test_ipa_checks(tmp_path):
    good = {
        "CFBundleIdentifier": "com.example.game",
        "CFBundleShortVersionString": "1.2",
        "CFBundleVersion": "40",
        "ITSAppUsesNonExemptEncryption": False,
    }
    _ipa(tmp_path / "ok.ipa", good)
    ok = audit_artifact(
        str(tmp_path / "ok.ipa"),
        expected_bundle_id="com.example.game",
        expected_version="1.2",
    )
    assert ok["findings"] == [] and ok["archive"] == "ipa"

    bad = dict(good, CFBundleIdentifier="com.other", NSCameraUsageDescription="")
    del bad["ITSAppUsesNonExemptEncryption"]
    _ipa(
        tmp_path / "bad.ipa",
        bad,
        extra=[
            ("Payload/Game.app/Frameworks/GoogleMobileAds.framework/x", b""),
            (
                "Payload/Game.app/archived-expanded-entitlements.xcent",
                b"<plist><dict><key>aps-environment</key><string>development</string></dict></plist>",
            ),
        ],
    )
    rules = _rules(
        audit_artifact(str(tmp_path / "bad.ipa"), expected_bundle_id="com.example.game")
    )
    assert {
        "ios_wrong_bundle_id",
        "ios_export_compliance_missing",
        "ios_empty_usage_description",
        "ios_admob_app_id_missing",
        "ios_push_development_entitlement",
    } <= rules


def test_xcode_export_placeholders_resolve_to_the_app_target(tmp_path):
    plist = {
        "CFBundleIdentifier": "${PRODUCT_BUNDLE_IDENTIFIER}",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "0",
        "ITSAppUsesNonExemptEncryption": False,
    }
    pbx = (
        'PRODUCT_BUNDLE_IDENTIFIER = "com.unity3d.${PRODUCT_NAME:rfc1034identifier}";\n'
        "PRODUCT_BUNDLE_IDENTIFIER = com.example.game;\n"
        "PRODUCT_BUNDLE_IDENTIFIER = com.unity3d.framework;\n"
    )
    with zipfile.ZipFile(tmp_path / "x.zip", "w") as z:
        z.writestr("ios/Info.plist", plistlib.dumps(plist))
        z.writestr("ios/Unity-iPhone.xcodeproj/project.pbxproj", pbx)
    report = audit_artifact(
        str(tmp_path / "x.zip"), expected_bundle_id="com.example.game"
    )
    assert report["bundle_id"] == "com.example.game" and report["findings"] == []
    wrong = audit_artifact(
        str(tmp_path / "x.zip"), expected_bundle_id="com.example.other"
    )
    assert "ios_wrong_bundle_id" in _rules(wrong)


def test_expo_updates():
    app = {
        "expo": {
            "updates": {"url": "https://u.expo.dev/x"},
            "runtimeVersion": {"policy": "fingerprint"},
        }
    }
    eas = {
        "build": {
            "base": {"channel": "production"},
            "production": {"extends": "base", "autoIncrement": True},
            "preview": {"extends": "base", "distribution": "internal"},
        }
    }
    pkg = {"dependencies": {"expo-updates": "1.0.0"}}
    report = audit_expo_updates(json.dumps(app), json.dumps(eas), json.dumps(pkg))
    assert "expo_channel_shared_with_production" in _rules(report)
    assert resolve_eas_profile(eas, "production")["channel"] == "production"

    fixed = {"expo": {"runtimeVersion": "1.0.0", "updates": {}}}
    rules = _rules(audit_expo_updates(json.dumps(fixed), "", json.dumps(pkg)))
    assert {"expo_runtime_version_fixed", "expo_updates_url_missing"} <= rules
    none = {"expo": {}}
    assert "expo_runtime_version_missing" in _rules(
        audit_expo_updates(json.dumps(none), "", json.dumps(pkg))
    )
    assert (
        audit_expo_updates(json.dumps({"expo": {}}))["findings"] == []
    )  # no expo-updates


def test_eas_review_uses_the_effective_production_profile():
    eas = {
        "build": {"base": {"autoIncrement": True}, "production": {"extends": "base"}},
        "submit": {},
    }
    issues = MobileDeployAgent()._review_eas_config(json.dumps(eas))["findings"]
    assert not any(i["setting"] == "build.production.autoIncrement" for i in issues)


def test_agent_tools(tmp_path):
    write_aab(tmp_path / "g.aab")
    handlers = MobileDeployAgent()._bind_tool_handlers()
    assert handlers["audit_built_artifact"](path=str(tmp_path / "g.aab"))["ready"]
    assert handlers["audit_expo_updates"](app_json="{}")["findings"] == []


def _cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "agents.cli", *args],
        capture_output=True,
        text=True,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )


def test_artifact_cli(tmp_path):
    write_aab(tmp_path / "g.aab")
    ok = _cli(
        "artifact-audit", str(tmp_path / "g.aab"), "--package", "com.example.game"
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    stale = _cli(
        "artifact-audit",
        str(tmp_path / "g.aab"),
        "--play-version-codes",
        "12",
        "--json",
    )
    assert stale.returncode == 1 and json.loads(stale.stdout)["ready"] is False
    assert _cli("artifact-audit", str(tmp_path / "missing.aab")).returncode == 2


# ── Review round 1 (PR #77) ────────────────────────────────────────────────

from tests.aab_fixture import _attr, _field  # noqa: E402


def _root(attrs_raw, children=()):
    return _field(1, element("manifest", None, children, raw_attrs=attrs_raw))


def test_compiled_values_win_and_namespaces_stay_apart(tmp_path):
    tools = "http://schemas.android.com/tools"
    app = element(
        "application",
        None,
        raw_attrs=[_attr("android:debuggable", "TRUE", compiled_value=True)],
    )
    sdk = element("uses-sdk", {"android:targetSdkVersion": 36})
    m = _root(
        [
            _attr("package", "com.example.game"),
            _attr("package", "com.wrong", ns_uri=tools),
            _attr("android:versionCode", "007", compiled_value=7),
        ],
        [sdk, app],
    )
    write_aab(tmp_path / "g.aab", manifest_bytes=m)
    report = audit_aab(
        str(tmp_path / "g.aab"),
        expected_package="com.example.game",
        expected_version_code=7,
    )
    assert report["package"] == "com.example.game"
    assert report["versionCode"] == 7
    assert "aab_debuggable" in _rules(report)
    assert "aab_wrong_package" not in _rules(report)


def test_signature_must_be_complete(tmp_path):
    path = tmp_path / "g.aab"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("base/manifest/AndroidManifest.xml", manifest())
        z.writestr("META-INF/FAKE.RSA", b"")
    assert "aab_unsigned" in _rules(audit_aab(str(path)))


def test_malformed_inputs_do_not_crash(tmp_path):
    bad_root = tmp_path / "root.aab"
    with zipfile.ZipFile(bad_root, "w") as z:
        z.writestr("base/manifest/AndroidManifest.xml", b"\x08\x01")  # field 1, varint
    assert "aab_manifest_unreadable" in _rules(audit_aab(str(bad_root)))

    crc = tmp_path / "crc.aab"
    write_aab(crc)
    data = bytearray(crc.read_bytes())
    i = data.find(b"base/manifest/AndroidManifest.xml") + len(
        "base/manifest/AndroidManifest.xml"
    )
    data[i + 2] ^= 0xFF  # corrupt the stored manifest bytes
    crc.write_bytes(bytes(data))
    audit_aab(str(crc))  # must not raise

    arr = tmp_path / "arr.ipa"
    with zipfile.ZipFile(arr, "w") as z:
        z.writestr("Payload/G.app/Info.plist", plistlib.dumps(["not", "a", "dict"]))
    assert "ios_no_info_plist" in _rules(audit_artifact(str(arr)))
    assert audit_expo_updates(json.dumps({"expo": None}))["findings"] == []


def test_64bit_counterparts(tmp_path):
    write_aab(tmp_path / "x64.aab", abis=("x86_64",))
    assert _real(audit_aab(str(tmp_path / "x64.aab"))) == []
    write_aab(tmp_path / "mixed.aab", abis=("arm64-v8a", "x86"))
    assert "aab_missing_64bit" in _rules(audit_aab(str(tmp_path / "mixed.aab")))


def test_ios_identity_and_ads(tmp_path):
    _ipa(tmp_path / "empty.ipa", {})
    rules = _rules(audit_artifact(str(tmp_path / "empty.ipa")))
    assert "ios_missing_identity" in rules

    with zipfile.ZipFile(tmp_path / "ph.zip", "w") as z:
        z.writestr(
            "ios/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "$(PRODUCT_BUNDLE_IDENTIFIER)",
                    "CFBundleShortVersionString": "1",
                    "CFBundleVersion": "1",
                    "ITSAppUsesNonExemptEncryption": False,
                }
            ),
        )
    assert "ios_bundle_id_unverified" in _rules(
        audit_artifact(str(tmp_path / "ph.zip"), expected_bundle_id="com.example.game")
    )

    good = {
        "CFBundleIdentifier": "a.b",
        "CFBundleShortVersionString": "1",
        "CFBundleVersion": "1",
        "ITSAppUsesNonExemptEncryption": False,
    }
    _ipa(
        tmp_path / "unity.ipa",
        good,
        extra=[("Payload/G.app/Frameworks/UnityAds.framework/x", b"")],
    )
    assert "ios_admob_app_id_missing" not in _rules(
        audit_artifact(str(tmp_path / "unity.ipa"))
    )


def test_expo_per_platform_runtime_and_disabled_updates():
    pkg = json.dumps({"dependencies": {"expo-updates": "1"}})
    android_only = {
        "expo": {
            "android": {"runtimeVersion": {"policy": "fingerprint"}},
            "updates": {"url": "u"},
        }
    }
    report = audit_expo_updates(json.dumps(android_only), "", pkg)
    missing = [
        f for f in report["findings"] if f["rule"] == "expo_runtime_version_missing"
    ]
    assert len(missing) == 1 and "ios" in missing[0]["issue"]
    off = {
        "expo": {
            "runtimeVersion": {"policy": "fingerprint"},
            "updates": {"url": "u", "enabled": False},
        }
    }
    assert "expo_updates_disabled" in _rules(
        audit_expo_updates(json.dumps(off), "", pkg)
    )


# ── Review round 2 (PR #77) ────────────────────────────────────────────────


def test_signature_needs_matching_sf_digest(tmp_path):
    import base64
    import hashlib

    write_aab(tmp_path / "ok.aab")
    assert audit_aab(str(tmp_path / "ok.aab"))["signed"]

    def rewrite(src, dst, change):
        with zipfile.ZipFile(src) as a, zipfile.ZipFile(dst, "w") as b:
            for item in a.infolist():
                data = a.read(item.filename)
                name, data = change(item.filename, data)
                if name:
                    b.writestr(name, data)

    rewrite(
        tmp_path / "ok.aab",
        tmp_path / "empty.aab",
        lambda n, d: (n, b"" if n.endswith(".SF") else d),
    )
    assert not audit_aab(str(tmp_path / "empty.aab"))["signed"]
    rewrite(
        tmp_path / "ok.aab",
        tmp_path / "pair.aab",
        lambda n, d: (n.replace("UPLOAD.RSA", "CERT.RSA"), d),
    )
    assert not audit_aab(str(tmp_path / "pair.aab"))["signed"]
    rewrite(
        tmp_path / "ok.aab",
        tmp_path / "asset.aab",
        lambda n, d: (n, b"swapped" if n.endswith(".dex") else d),
    )
    report = audit_aab(str(tmp_path / "asset.aab"))
    assert (
        not report["signed"]
        and "changed after signing" in report["findings"][0]["issue"]
    )

    def add_file(n, d):
        return n, d

    with (
        zipfile.ZipFile(tmp_path / "ok.aab") as a,
        zipfile.ZipFile(tmp_path / "extra.aab", "w") as b,
    ):
        for item in a.infolist():
            b.writestr(item.filename, a.read(item.filename))
        b.writestr("base/assets/injected.bin", b"x")
    assert not audit_aab(str(tmp_path / "extra.aab"))["signed"]
    assert base64 and hashlib


def test_ios_identity_types_and_unresolved_version(tmp_path):
    _ipa(
        tmp_path / "types.ipa",
        {
            "CFBundleIdentifier": ["a"],
            "CFBundleShortVersionString": True,
            "CFBundleVersion": {},
        },
    )
    rules = [f["rule"] for f in audit_artifact(str(tmp_path / "types.ipa"))["findings"]]
    assert rules.count("ios_missing_identity") == 3
    with zipfile.ZipFile(tmp_path / "ph.zip", "w") as z:
        z.writestr(
            "ios/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "a.b",
                    "CFBundleShortVersionString": "$(MARKETING_VERSION)",
                    "CFBundleVersion": "$(CURRENT_PROJECT_VERSION)",
                    "ITSAppUsesNonExemptEncryption": False,
                }
            ),
        )
    report = audit_artifact(
        str(tmp_path / "ph.zip"), expected_version="1.0", expected_build="5"
    )
    assert [f["rule"] for f in report["findings"]].count("ios_identity_unverified") == 2


def test_more_malformed_inputs(tmp_path):
    assert audit_expo_updates(json.dumps({"expo": {}}), "[]", "[]")["findings"] == []
    eas = {"build": {"production": {"channel": {"x": 1}}}}
    pkg = json.dumps({"dependencies": {"expo-updates": "1"}})
    app = json.dumps(
        {"expo": {"runtimeVersion": {"policy": "fingerprint"}, "updates": {"url": "u"}}}
    )
    assert "expo_channel_invalid" in _rules(
        audit_expo_updates(app, json.dumps(eas), pkg)
    )
    off = json.dumps(
        {
            "expo": {
                "runtimeVersion": {"policy": "fingerprint"},
                "updates": {"url": "u", "enabled": False},
            }
        }
    )
    assert audit_expo_updates(off, "", pkg)["ready"] is False


def test_corrupt_ios_entries_are_findings(tmp_path):
    path = tmp_path / "x.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "ios/Info.plist",
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "a.b",
                    "CFBundleShortVersionString": "1",
                    "CFBundleVersion": "1",
                    "ITSAppUsesNonExemptEncryption": False,
                }
            ),
        )
        z.writestr(
            "ios/Unity-iPhone.xcodeproj/project.pbxproj",
            b"PRODUCT_BUNDLE_IDENTIFIER = a.b;" * 50,
        )
    data = bytearray(path.read_bytes())
    i = data.find(b"PRODUCT_BUNDLE_IDENTIFIER")
    data[i + 5] ^= 0xFF
    path.write_bytes(bytes(data))
    assert "ios_archive_corrupt" in _rules(audit_artifact(str(path)))


def test_garbage_signature_block_is_rejected(tmp_path):
    import shutil

    write_aab(tmp_path / "ok.aab")
    with (
        zipfile.ZipFile(tmp_path / "ok.aab") as a,
        zipfile.ZipFile(tmp_path / "junk.aab", "w") as b,
    ):
        for item in a.infolist():
            data = a.read(item.filename)
            b.writestr(
                item.filename,
                os.urandom(300) if item.filename.endswith(".RSA") else data,
            )
    report = audit_aab(str(tmp_path / "junk.aab"))
    if shutil.which("openssl"):
        assert not report["signed"]
    else:
        assert "aab_signature_block_unchecked" in _rules(report)


def test_wrapped_sf_lines_and_sections_only(tmp_path):
    import base64
    import hashlib

    from tests.aab_fixture import sign

    files = {
        "base/manifest/AndroidManifest.xml": manifest(),
        "base/lib/arm64-v8a/libmain.so": b"so",
    }
    mf = b"Manifest-Version: 1.0\r\n\r\n"
    for name, data in files.items():
        mf += (
            b"Name: "
            + name.encode()
            + b"\r\nSHA-512-Digest: "
            + base64.b64encode(hashlib.sha512(data).digest())
            + b"\r\n\r\n"
        )
    digest = base64.b64encode(hashlib.sha512(mf).digest())
    wrapped = (
        b"Signature-Version: 1.0\r\nSHA-512-Digest-Manifest: "
        + digest[:40]
        + b"\r\n "
        + digest[40:]
        + b"\r\n"
    )
    sections = b"Signature-Version: 1.0\r\n\r\n"
    raw = mf.split(b"\r\n\r\n")
    for part in raw[1:]:
        if not part:
            continue
        sec = part + b"\r\n\r\n"
        name = part.split(b"\r\n")[0][len(b"Name: ") :]
        sections += (
            b"Name: "
            + name
            + b"\r\nSHA-256-Digest: "
            + base64.b64encode(hashlib.sha256(sec).digest())
            + b"\r\n\r\n"
        )
    for label, sf in (("wrapped", wrapped), ("sections", sections)):
        path = tmp_path / f"{label}.aab"
        with zipfile.ZipFile(path, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
            z.writestr("META-INF/MANIFEST.MF", mf)
            z.writestr("META-INF/UP.SF", sf)
            z.writestr("META-INF/UP.RSA", sign(sf))
        assert audit_aab(str(path))["signed"], label


def test_sections_only_must_cover_every_entry(tmp_path):
    import base64
    import hashlib

    from tests.aab_fixture import sign

    files = {
        "base/manifest/AndroidManifest.xml": manifest(),
        "base/lib/arm64-v8a/libmain.so": b"so",
    }
    mf = b"Manifest-Version: 1.0\r\n\r\n"
    for name, data in files.items():
        mf += (
            b"Name: "
            + name.encode()
            + b"\r\nSHA-256-Digest: "
            + base64.b64encode(hashlib.sha256(data).digest())
            + b"\r\n\r\n"
        )
    first = (
        mf.split(b"\r\n\r\n")[1] + b"\r\n\r\n"
    )  # only the manifest's section is signed
    sf = (
        b"Signature-Version: 1.0\r\n\r\nName: base/manifest/AndroidManifest.xml\r\nSHA-256-Digest: "
        + base64.b64encode(hashlib.sha256(first).digest())
        + b"\r\n\r\n"
    )
    path = tmp_path / "partial.aab"
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr("META-INF/MANIFEST.MF", mf)
        z.writestr("META-INF/UP.SF", sf)
        z.writestr("META-INF/UP.RSA", sign(sf))
    report = audit_aab(str(path))
    assert not report["signed"]


def test_no_temp_dir_does_not_crash(tmp_path, monkeypatch):
    import tempfile

    write_aab(tmp_path / "ok.aab")

    def boom(*a, **k):
        raise OSError("read-only")

    monkeypatch.setattr(tempfile, "TemporaryDirectory", boom)
    report = audit_aab(str(tmp_path / "ok.aab"))
    assert report["signed"] and "aab_signature_block_unchecked" in _rules(report)


def test_signer_order_does_not_matter(tmp_path):
    import base64
    import hashlib

    from tests.aab_fixture import sign

    files = {
        "base/manifest/AndroidManifest.xml": manifest(),
        "base/lib/arm64-v8a/libmain.so": b"so",
    }
    mf = b"Manifest-Version: 1.0\r\n\r\n"
    for name, data in files.items():
        mf += (
            b"Name: "
            + name.encode()
            + b"\r\nSHA-256-Digest: "
            + base64.b64encode(hashlib.sha256(data).digest())
            + b"\r\n\r\n"
        )
    full = (
        b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: "
        + base64.b64encode(hashlib.sha256(mf).digest())
        + b"\r\n"
    )
    first = mf.split(b"\r\n\r\n")[1] + b"\r\n\r\n"
    partial = (
        b"Signature-Version: 1.0\r\n\r\nName: base/manifest/AndroidManifest.xml\r\nSHA-256-Digest: "
        + base64.b64encode(hashlib.sha256(first).digest())
        + b"\r\n\r\n"
    )
    for order in (("A", "B"), ("B", "A")):
        path = tmp_path / f"{''.join(order)}.aab"
        with zipfile.ZipFile(path, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
            z.writestr("META-INF/MANIFEST.MF", mf)
            for signer in order:
                sf = full if signer == "A" else partial
                z.writestr(f"META-INF/{signer}.SF", sf)
                z.writestr(f"META-INF/{signer}.RSA", sign(sf))
        assert audit_aab(str(path))["signed"], order


def test_bundle_config_required_and_odd_zips(tmp_path, monkeypatch):
    write_aab(tmp_path / "ok.aab")
    with (
        zipfile.ZipFile(tmp_path / "ok.aab") as a,
        zipfile.ZipFile(tmp_path / "nocfg.aab", "w") as b,
    ):
        for item in a.infolist():
            if item.filename != "BundleConfig.pb":
                b.writestr(item.filename, a.read(item.filename))
    assert "aab_no_bundle_config" in _rules(audit_aab(str(tmp_path / "nocfg.aab")))

    real_read = zipfile.ZipFile.read

    for error in (RuntimeError("encrypted"), NotImplementedError("compression")):

        def read(self, name, pwd=None, _e=error):
            if name == "base/manifest/AndroidManifest.xml":
                raise _e
            return real_read(self, name, pwd)

        monkeypatch.setattr(zipfile.ZipFile, "read", read)
        assert "aab_manifest_unreadable" in _rules(audit_aab(str(tmp_path / "ok.aab")))
    monkeypatch.setattr(zipfile.ZipFile, "read", real_read)


def test_bundle_config_must_parse(tmp_path):
    from agents.artifact_audit import bundle_config_problem
    from tests.aab_fixture import _field as f

    assert bundle_config_problem(f(1, f(2, b"1.18.3"))) == ""
    assert bundle_config_problem(b"\xff\xff\xff") != ""
    assert bundle_config_problem(f(3, b"x")) != ""
    for bad in (b"latest", b"1.18", b"1.18.3/", b"1.18.3garbage"):
        assert bundle_config_problem(f(1, f(2, bad))) != "", bad
    assert bundle_config_problem(f(1, f(2, b"1.18.3-alpha01"))) == ""

    write_aab(tmp_path / "ok.aab")
    with (
        zipfile.ZipFile(tmp_path / "ok.aab") as a,
        zipfile.ZipFile(tmp_path / "bad.aab", "w") as b,
    ):
        for item in a.infolist():
            data = a.read(item.filename)
            b.writestr(
                item.filename,
                b"\xff\xff\xff" if item.filename == "BundleConfig.pb" else data,
            )
    assert "aab_no_bundle_config" in _rules(audit_aab(str(tmp_path / "bad.aab")))
