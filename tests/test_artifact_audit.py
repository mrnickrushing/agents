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
    assert report["findings"] == [] and report["ready"]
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
        "aab_no_arm64",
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
