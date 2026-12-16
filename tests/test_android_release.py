"""Android release readiness (agents.android_release) and the android-audit CLI."""

import json
import os
import subprocess
import sys

from agents.android_release import audit_android_release, collect_unity_project
from agents.mobile_deploy import MobileDeployAgent

GOOD_SETTINGS = """PlayerSettings:
  androidPredictiveBackSupport: 0
  bundleVersion: 1.0.2
  applicationIdentifier:
    Android: com.example.game
    iPhone: com.example.game
  AndroidBundleVersionCode: 1
  AndroidMinSdkVersion: 24
  AndroidTargetSdkVersion: 36
  AndroidTargetArchitectures: 2
  AndroidKeystoreName:
  AndroidKeyaliasName:
  scriptingBackend:
    Android: 1
"""

GOOD_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools">
  <uses-permission android:name="com.google.android.gms.permission.AD_ID" tools:node="remove" />
  <application>
    <activity android:name="com.unity3d.player.UnityPlayerGameActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter>
    </activity>
  </application>
</manifest>
"""

IDS_XML = '<resources><string name="game_services_project_id">1234</string></resources>'
GAMES = json.dumps(
    {
        "project": "1234",
        "leaderboards": {"board.best": "CgkIabcdefghEAIQAQ"},
        "achievements": {"ach.first": "CgkIabcdefghEAIQAg"},
    }
)
SOURCE = 'Post("CgkIabcdefghEAIQAQ"); Unlock("CgkIabcdefghEAIQAg");'


def _rules(report):
    return {f["rule"] for f in report["findings"]}


def test_a_ready_project_has_no_findings():
    report = audit_android_release(
        GOOD_SETTINGS,
        android_manifest=GOOD_MANIFEST,
        games_ids_xml=IDS_XML,
        games_json=GAMES,
        source_code=SOURCE,
    )
    assert report["findings"] == []
    assert report["ready"] is True
    assert report["package"] == "com.example.game"


def test_mono_backend_and_missing_arm64_block_the_release():
    settings = GOOD_SETTINGS.replace("    Android: 1\n", "    Android: 0\n").replace(
        "AndroidTargetArchitectures: 2", "AndroidTargetArchitectures: 1"
    )
    report = audit_android_release(settings)
    assert {"android_not_il2cpp", "android_no_arm64"} <= _rules(report)
    assert report["ready"] is False


def test_target_sdk_floor_and_automatic():
    low = audit_android_release(
        GOOD_SETTINGS.replace(
            "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 33"
        )
    )
    assert "android_target_sdk_too_low" in _rules(low)
    auto = audit_android_release(
        GOOD_SETTINGS.replace(
            "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 0"
        )
    )
    assert "android_target_sdk_automatic" in _rules(auto)
    assert auto["ready"] is True  # a warning, not a blocker
    raised = audit_android_release(GOOD_SETTINGS, min_target_sdk=37)
    assert "android_target_sdk_too_low" in _rules(raised)


def test_build_script_overrides_count():
    settings = GOOD_SETTINGS.replace(
        "Android: com.example.game",
        "Android: com.UnityTechnologies.com.unity.template.urpblank",
    ).replace("AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 0")
    bare = audit_android_release(settings)
    assert {"android_package_template", "android_target_sdk_automatic"} <= _rules(bare)

    script = (
        'public const string Package = "com.example.real";\n'
        "PlayerSettings.SetApplicationIdentifier(android, Package);\n"
        "PlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)TargetApi;\n"
    )
    built = audit_android_release(settings, source_code=script)
    assert built["findings"] == []
    assert built["package"] == "com.example.real"


def test_predictive_back_and_committed_passwords():
    settings = (
        GOOD_SETTINGS.replace(
            "androidPredictiveBackSupport: 0", "androidPredictiveBackSupport: 1"
        )
        + "  AndroidKeystorePass: hunter2\n"
    )
    report = audit_android_release(settings)
    assert {
        "android_predictive_back_on",
        "android_signing_password_committed",
    } <= _rules(report)
    assert report["findings"][0]["severity"] == "CRITICAL"


def test_manifest_namespace_exported_and_ad_id():
    manifest = (
        GOOD_MANIFEST.replace('    xmlns:tools="http://schemas.android.com/tools"', "")
        .replace(' android:exported="true"', "")
        .replace(' tools:node="remove"', "")
    )
    rules = _rules(audit_android_release(GOOD_SETTINGS, android_manifest=manifest))
    assert {
        "android_activity_exported_missing",
        "android_ad_id_kept",
    } <= rules
    no_ns = GOOD_MANIFEST.replace(
        '    xmlns:tools="http://schemas.android.com/tools"', ""
    )
    assert "android_manifest_tools_namespace" in _rules(
        audit_android_release(GOOD_SETTINGS, android_manifest=no_ns)
    )


def test_play_games_project_and_ids():
    other_xml = IDS_XML.replace("1234", "9999")
    rules = _rules(
        audit_android_release(
            GOOD_SETTINGS,
            games_ids_xml=other_xml,
            games_json=GAMES,
            source_code='Post("CgkIabcdefghEAIQAQ"); Post("CgkIzzzzzzzzEAIQBw");',
        )
    )
    assert {
        "play_games_project_mismatch",
        "play_games_unknown_id",
        "play_games_id_never_posted",
    } <= rules
    bad = audit_android_release(
        GOOD_SETTINGS, games_ids_xml='<string name="app_id">REPLACE_ME</string>'
    )
    assert "play_games_project_id_invalid" in _rules(bad)


def test_bundle_version_code_and_commit():
    stamp = json.dumps({"commit": "abc123def456", "versionCode": 158})
    report = audit_android_release(
        GOOD_SETTINGS,
        bundle_meta=stamp,
        play_version_codes=[104, 158],
        expected_commit="fff000",
    )
    assert {"bundle_version_code_not_new", "bundle_wrong_commit"} <= _rules(report)
    fine = audit_android_release(
        GOOD_SETTINGS,
        bundle_meta=stamp,
        play_version_codes=[104, 157],
        expected_commit="abc123",
    )
    assert fine["findings"] == []
    assert "bundle_stamp_unreadable" in _rules(
        audit_android_release(GOOD_SETTINGS, bundle_meta="not json")
    )


def test_mobile_deploy_agent_exposes_the_tool():
    agent = MobileDeployAgent()
    names = [t["name"] for t in agent._define_tools()]
    assert "audit_android_release" in names
    report = agent._bind_tool_handlers()["audit_android_release"](
        project_settings=GOOD_SETTINGS
    )
    assert report["ready"] is True


def _project(tmp_path, settings=GOOD_SETTINGS):
    (tmp_path / "ProjectSettings").mkdir()
    (tmp_path / "ProjectSettings" / "ProjectSettings.asset").write_text(settings)
    plugins = tmp_path / "Assets" / "Plugins" / "Android"
    (plugins / "Games.androidlib" / "res" / "values").mkdir(parents=True)
    (plugins / "AndroidManifest.xml").write_text(GOOD_MANIFEST)
    (plugins / "Games.androidlib" / "res" / "values" / "games-ids.xml").write_text(
        IDS_XML
    )
    (tmp_path / "Assets" / "Scripts").mkdir()
    (tmp_path / "Assets" / "Scripts" / "Boards.cs").write_text(SOURCE)
    (tmp_path / "docs" / "play").mkdir(parents=True)
    (tmp_path / "docs" / "play" / "games.json").write_text(GAMES)
    (tmp_path / "android").mkdir()
    (tmp_path / "android" / "game.aab.json").write_text(
        json.dumps({"commit": "abc123", "versionCode": 12})
    )
    return tmp_path


def test_collect_reads_a_unity_project(tmp_path):
    inputs = collect_unity_project(str(_project(tmp_path)))
    assert inputs["_settings_found"]
    assert "AD_ID" in inputs["android_manifest"]
    assert "1234" in inputs["games_ids_xml"]
    assert "CgkIabcdefghEAIQAg" in inputs["source_code"]
    assert inputs["_bundle_path"].endswith("game.aab.json")


def _cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "agents.cli", "android-audit", *args],
        capture_output=True,
        text=True,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )


def test_cli_passes_a_ready_project_and_fails_a_stale_bundle(tmp_path):
    root = str(_project(tmp_path))
    ok = _cli(root)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "READY" in ok.stdout

    stale = _cli(root, "--check-bundle", "--play-version-codes", "10,12", "--json")
    assert stale.returncode == 1
    report = json.loads(stale.stdout)
    assert "bundle_version_code_not_new" in _rules(report)

    never = _cli(
        root, "--check-bundle", "--play-version-codes", "12", "--fail-on", "never"
    )
    assert never.returncode == 0


def test_cli_refuses_a_folder_that_is_not_unity(tmp_path):
    result = _cli(str(tmp_path))
    assert result.returncode == 2
    assert "not a Unity project" in result.stdout
