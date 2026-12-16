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
        "const int TargetApi = 36;\n"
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
        "android_component_exported_missing",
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
    assert "not a Unity project" in result.stderr


# ── Cases from review (PR #76) ──────────────────────────────────────────────


def test_default_floor_is_api_36():
    report = audit_android_release(
        GOOD_SETTINGS.replace(
            "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 35"
        )
    )
    assert "android_target_sdk_too_low" in _rules(report)


def test_commented_or_compared_overrides_do_not_count():
    settings = GOOD_SETTINGS.replace(
        "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 33"
    ).replace("Android: com.example.game", "Android: com.DefaultCompany.thing")
    code = (
        "// PlayerSettings.Android.targetSdkVersion = old;\n"
        "/* PlayerSettings.SetApplicationIdentifier(android, x); */\n"
        'if (PlayerSettings.applicationIdentifier == "com.example.game") {}\n'
    )
    rules = _rules(audit_android_release(settings, source_code=code))
    assert {"android_target_sdk_too_low", "android_package_template"} <= rules


def test_build_script_target_value_is_judged():
    low = "const int TargetApi = 33;\nPlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)TargetApi;\n"
    assert "android_target_sdk_too_low" in _rules(
        audit_android_release(GOOD_SETTINGS, source_code=low)
    )
    named = "PlayerSettings.Android.targetSdkVersion = AndroidSdkVersions.AndroidApiLevel36;\n"
    assert audit_android_release(GOOD_SETTINGS, source_code=named)["findings"] == []


def test_crlf_settings_and_empty_settings():
    crlf = GOOD_SETTINGS.replace("\n", "\r\n").replace(
        "    Android: 1", "    Android: 0"
    )
    assert "android_not_il2cpp" in _rules(audit_android_release(crlf))
    empty = audit_android_release("")
    assert "project_settings_missing" in _rules(empty)
    assert empty["ready"] is False


def test_manifest_components_parsed_not_pattern_matched():
    service = GOOD_MANIFEST.replace(
        "</application>",
        '<service android:name=".Sync"><intent-filter><action android:name="x" /></intent-filter></service></application>',
    )
    assert "android_component_exported_missing" in _rules(
        audit_android_release(GOOD_SETTINGS, android_manifest=service)
    )
    self_closing = GOOD_MANIFEST.replace(
        "<application>", '<application><activity android:name=".Other"/>'
    )
    assert "android_component_exported_missing" not in _rules(
        audit_android_release(GOOD_SETTINGS, android_manifest=self_closing)
    )
    aliased = (
        GOOD_MANIFEST.replace(
            'xmlns:android="http://schemas.android.com/apk/res/android"',
            'xmlns:a="http://schemas.android.com/apk/res/android"',
        )
        .replace("android:", "a:")
        .replace('a:name="com.google', 'a:name="com.google')
    )
    assert "android_component_exported_missing" not in _rules(
        audit_android_release(GOOD_SETTINGS, android_manifest=aliased)
    )
    broken = audit_android_release(GOOD_SETTINGS, android_manifest=GOOD_MANIFEST[:-30])
    assert "android_manifest_invalid" in _rules(broken)


def test_predictive_back_is_a_warning():
    settings = GOOD_SETTINGS.replace(
        "androidPredictiveBackSupport: 0", "androidPredictiveBackSupport: 1"
    )
    report = audit_android_release(settings)
    assert "android_predictive_back_on" in _rules(report)
    assert report["ready"] is True


def test_bundle_stamp_shapes_and_sha():
    assert "bundle_stamp_unreadable" in _rules(
        audit_android_release(GOOD_SETTINGS, bundle_meta="[]")
    )
    as_text = json.dumps({"commit": "abc", "versionCode": "42", "sha256": "aa"})
    rules = _rules(
        audit_android_release(
            GOOD_SETTINGS,
            bundle_meta=as_text,
            play_version_codes=[42],
            bundle_sha256="bb",
        )
    )
    assert {"bundle_version_code_not_new", "bundle_sha256_mismatch"} <= rules
    empty = audit_android_release(
        GOOD_SETTINGS, bundle_meta="{}", expected_commit="abc"
    )
    assert {"bundle_commit_missing", "bundle_version_code_missing"} <= _rules(empty)
    assert empty["ready"] is False
    assert "bundle_stamp_missing" in _rules(
        audit_android_release(GOOD_SETTINGS, check_bundle=True)
    )
    assert "[]" and audit_android_release(GOOD_SETTINGS, games_json="[]")["findings"]


def _aab(path, payload=b"dex"):
    import zipfile

    with zipfile.ZipFile(path, "w") as z:
        z.writestr("base/manifest/AndroidManifest.xml", b"manifest")
        z.writestr("base/dex/classes.dex", payload)


def test_cli_bundle_flag_input_errors_and_verdict(tmp_path):
    import hashlib

    root = _project(tmp_path)
    stamp = root / "android" / "game.aab.json"
    aab = root / "android" / "game.aab"
    _aab(aab)
    stamp.write_text(
        json.dumps(
            {
                "commit": "abc123",
                "versionCode": 12,
                "sha256": hashlib.sha256(aab.read_bytes()).hexdigest(),
            }
        )
    )
    ok = _cli(str(root), "--bundle", str(stamp), "--play-version-codes", "11")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    _aab(aab, b"replaced")
    swapped = _cli(
        str(root), "--bundle", str(stamp), "--play-version-codes", "11", "--json"
    )
    assert swapped.returncode == 1
    assert "bundle_sha256_mismatch" in _rules(json.loads(swapped.stdout))

    aab.write_bytes(b"plain text")
    stamp.write_text(
        json.dumps(
            {
                "commit": "abc123",
                "versionCode": 12,
                "sha256": hashlib.sha256(b"plain text").hexdigest(),
            }
        )
    )
    fake = _cli(str(root), "--bundle", str(stamp), "--json")
    assert fake.returncode == 1
    assert "bundle_not_aab" in _rules(json.loads(fake.stdout))

    assert _cli(str(root), "--play-version-codes", "42,nope").returncode == 2
    assert _cli(str(root), "--bundle", str(root / "missing.json")).returncode == 2

    (root / "ProjectSettings" / "ProjectSettings.asset").write_text(
        GOOD_SETTINGS.replace(
            "androidPredictiveBackSupport: 0", "androidPredictiveBackSupport: 1"
        )
    )
    strict = _cli(str(root), "--fail-on", "MEDIUM")
    assert strict.returncode == 1 and "NOT READY" in strict.stdout


def test_base_agent_keeps_an_instance_prompt():
    class Custom(MobileDeployAgent):
        def __init__(self):
            self.system_prompt = "custom prompt"
            super().__init__()

    agent = Custom()
    assert agent.system_prompt.startswith("custom prompt")
    assert "FIELD NOTES" in agent.system_prompt
    assert "FIELD NOTES" not in MobileDeployAgent.system_prompt


# ── Second review round (PR #76) ────────────────────────────────────────────


def test_unreadable_or_ios_overrides_leave_the_committed_value_in_force():
    settings = GOOD_SETTINGS.replace(
        "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 33"
    ).replace("Android: com.example.game", "Android: com.DefaultCompany.thing")
    code = (
        "PlayerSettings.Android.targetSdkVersion = ComputeSdk();\n"
        "PlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)(36 - 3);\n"
        'PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.iOS, "com.example.ios");\n'
    )
    report = audit_android_release(settings, source_code=code)
    rules = _rules(report)
    assert {"android_target_sdk_too_low", "android_package_template"} <= rules
    assert "android_target_sdk_unresolved" in rules
    assert report["package"] != "com.example.ios"


def test_arm64_override_must_really_include_arm64():
    excluded = "PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARMv7 & ~AndroidArchitecture.ARM64;"
    no_arm = GOOD_SETTINGS.replace(
        "AndroidTargetArchitectures: 2", "AndroidTargetArchitectures: 1"
    )
    assert "android_no_arm64" in _rules(
        audit_android_release(no_arm, source_code=excluded)
    )
    v7_only = "PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARMv7;"
    assert "android_no_arm64" in _rules(
        audit_android_release(GOOD_SETTINGS, source_code=v7_only)
    )
    both = "PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARMv7 | AndroidArchitecture.ARM64;"
    assert "android_no_arm64" not in _rules(
        audit_android_release(no_arm, source_code=both)
    )


def test_version_code_types_and_manifest_edges():
    for bad in (True, 42.9, "1e1000", None):
        stamp = json.dumps({"commit": "abc", "versionCode": bad, "sha256": "x"})
        assert "bundle_version_code_missing" in _rules(
            audit_android_release(GOOD_SETTINGS, bundle_meta=stamp)
        ), bad
    commented = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><!-- tools:node example --><application/></manifest>'
    rules = _rules(audit_android_release(GOOD_SETTINGS, android_manifest=commented))
    assert "android_manifest_tools_namespace" not in rules
    assert "android_manifest_invalid" in _rules(
        audit_android_release(GOOD_SETTINGS, android_manifest="<html/>")
    )


def test_strict_bundle_gate_needs_the_file_and_digest():
    stamp = json.dumps({"commit": "abc", "versionCode": 5, "sha256": "aa"})
    orphan = audit_android_release(
        GOOD_SETTINGS, bundle_meta=stamp, check_bundle=True, bundle_file_found=False
    )
    assert "bundle_file_missing" in _rules(orphan)
    undigested = json.dumps({"commit": "abc", "versionCode": 5})
    report = audit_android_release(
        GOOD_SETTINGS,
        bundle_meta=undigested,
        check_bundle=True,
        bundle_file_found=True,
        bundle_sha256="aa",
    )
    assert "bundle_sha256_missing" in _rules(report) and report["ready"] is False


def test_cli_orphan_stamp_and_single_json_gate(tmp_path):
    root = _project(tmp_path)
    stamp = root / "android" / "game.aab.json"
    orphan = _cli(str(root), "--bundle", str(stamp), "--json")
    assert orphan.returncode == 1
    assert "bundle_file_missing" in _rules(json.loads(orphan.stdout))

    (root / "ProjectSettings" / "ProjectSettings.asset").write_text(
        GOOD_SETTINGS.replace(
            "androidPredictiveBackSupport: 0", "androidPredictiveBackSupport: 1"
        )
    )
    strict = _cli(str(root), "--fail-on", "MEDIUM", "--json")
    report = json.loads(strict.stdout)
    assert strict.returncode == 1 and report["ready"] is False
    lenient = _cli(str(root), "--json")
    assert lenient.returncode == 0 and json.loads(lenient.stdout)["ready"] is True


def test_multi_declarator_constants_resolve():
    code = (
        "public const int AndroidTargetApi = 36, AndroidMinApi = 24;\n"
        "PlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)AndroidTargetApi;\n"
    )
    auto = GOOD_SETTINGS.replace(
        "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 0"
    )
    assert audit_android_release(auto, source_code=code)["findings"] == []
    low = code.replace("= 36", "= 34")
    assert "android_target_sdk_too_low" in _rules(
        audit_android_release(auto, source_code=low)
    )
    second = "const int MinApi = 24, TargetApi = 36;\nPlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)TargetApi;\n"
    assert audit_android_release(auto, source_code=second)["findings"] == []


def test_third_review_round():
    template = 'PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "com.DefaultCompany.Game");'
    assert "android_package_template" in _rules(
        audit_android_release(GOOD_SETTINGS, source_code=template)
    )
    dead = (
        "class B {\n  static void Unused() {\n"
        "    PlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)36;\n  }\n}\n"
    )
    low = GOOD_SETTINGS.replace(
        "AndroidTargetSdkVersion: 36", "AndroidTargetSdkVersion: 33"
    )
    assert "android_target_sdk_too_low" in _rules(
        audit_android_release(low, source_code=dead)
    )
    called = dead + "class C { static void Go() { B.Unused(); } }"
    assert "android_target_sdk_too_low" not in _rules(
        audit_android_release(low, source_code=called)
    )
    sneaky = "PlayerSettings.Android.targetArchitectures = PlayerSettings.Android.targetArchitectures & ~AndroidArchitecture.ARM64;"
    assert "android_arch_unresolved" in _rules(
        audit_android_release(GOOD_SETTINGS, source_code=sneaky)
    )
    for bad in (0, -1, "\u00b2", 2100000001):
        stamp = json.dumps({"commit": "abc", "versionCode": bad, "sha256": "x"})
        assert "bundle_version_code_missing" in _rules(
            audit_android_release(GOOD_SETTINGS, bundle_meta=stamp)
        ), bad


def test_fourth_review_round():
    entry = (
        "class Build {\n  static void Release() {\n"
        "    PlayerSettings.Android.targetSdkVersion = (AndroidSdkVersions)33;\n"
        "    PlayerSettings.Android.targetArchitectures = AndroidArchitecture.ARMv7;\n  }\n}\n"
    )
    hidden = audit_android_release(GOOD_SETTINGS, source_code=entry)
    assert "android_target_sdk_too_low" not in _rules(hidden)  # looks unused alone
    run = audit_android_release(
        GOOD_SETTINGS, source_code=entry + "-executeMethod Build.Release"
    )
    assert {"android_target_sdk_too_low", "android_no_arm64"} <= _rules(run)

    template = GOOD_SETTINGS.replace(
        "Android: com.example.game", "Android: com.DefaultCompany.thing"
    )
    unreadable = "class B { public static void Go() { PlayerSettings.SetApplicationIdentifier(NamedBuildTarget.Android, PackageFromEnv()); } }\n-executeMethod B.Go"
    assert "android_package_template" in _rules(
        audit_android_release(template, source_code=unreadable)
    )
    uncalled = 'class B { private static void Old() { PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "com.example.real"); } }'
    assert "android_package_template" in _rules(
        audit_android_release(template, source_code=uncalled)
    )
    live = uncalled + "\n-executeMethod B.Old"
    report = audit_android_release(template, source_code=live)
    assert "android_package_template" not in _rules(report)
    assert report["package"] == "com.example.real"


def test_collect_reads_execute_method_entry_points(tmp_path):
    root = _project(tmp_path)
    (root / "Tools").mkdir()
    (root / "Tools" / "android-build.sh").write_text(
        "unity -batchmode -executeMethod Shipyard.BuildPlayBundle\n"
    )
    assert (
        "-executeMethod Shipyard.BuildPlayBundle"
        in collect_unity_project(str(root))["source_code"]
    )


def test_fifth_review_round(tmp_path):
    root = _project(tmp_path)
    (root / "Tools").mkdir()
    (root / "Tools" / "a.sh").write_text('unity -executeMethod "Build.Release"\n')
    (root / "Tools" / "b.sh").write_text("unity -executeMethod 'Build.Other'\n")
    src = collect_unity_project(str(root))["source_code"]
    assert "-executeMethod Build.Release" in src and "-executeMethod Build.Other" in src

    template = GOOD_SETTINGS.replace(
        "Android: com.example.game", "Android: com.DefaultCompany.thing"
    )
    code = (
        'class B { static void Old() { PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "com.example.staging"); }\n'
        '  static void Go() { PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "com.example.production"); } }\n'
        "-executeMethod B.Go"
    )
    assert (
        audit_android_release(template, source_code=code)["package"]
        == "com.example.production"
    )


def test_build_package_wins_over_a_valid_committed_one():
    code = 'class B { static void Go() { PlayerSettings.SetApplicationIdentifier(BuildTargetGroup.Android, "com.example.production"); } }\n-executeMethod B.Go'
    staging = GOOD_SETTINGS.replace(
        "Android: com.example.game", "Android: com.example.staging"
    )
    assert (
        audit_android_release(staging, source_code=code)["package"]
        == "com.example.production"
    )
