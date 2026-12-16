"""
Android release readiness for Unity games, checked before a Play upload.

Deterministic and offline: it reads the project's own files (ProjectSettings,
the custom AndroidManifest, the Play Games ids and the bundle's stamp) and
reports what would get a build refused by Play, rejected by a reviewer, or
shipped wrong. No provider, no key, no network: `agents android-audit` runs it
from a release script, and MobileDeployAgent exposes it as a tool.

What it checks, and why each matters:

- IL2CPP and ARM64: Play refuses 64-bit-less bundles; Mono builds can't target ARM64.
- Target API: Play refuses updates below its current target-API floor. `0` means
  "highest SDK installed", so the shipped target depends on the build machine.
- Predictive back: with it on, Android 13+ closes the app at the root screen
  before the game ever sees Back (no "leave?" prompt, lost progress).
- Signing passwords in ProjectSettings: that file is committed.
- Manifest: `tools:node` needs the tools namespace (the merge fails without
  it); an activity with an intent filter needs `android:exported` (API 31+
  refuses to install it); AD_ID left in means the Data safety form must
  declare the advertising id.
- Play Games: the project id the app is built with must be the one the
  leaderboards and achievements were created in, and every id the code posts
  to must exist there (a wrong id fails silently on the device).
- The bundle stamp: its versionCode must be above everything Play already has
  (Play refuses a reused code), and its commit must be the one being released.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Play's target-API floor for updates to existing apps. Override with
# `min_target_sdk` when Google raises it.
DEFAULT_MIN_TARGET_SDK = 35

_PLAY_ID = re.compile(r"\bCgkI[A-Za-z0-9_-]{8,}\b")


def _setting(text: str, key: str) -> Optional[str]:
    """A top-level `  key: value` line of a Unity .asset file."""
    m = re.search(rf"^  {re.escape(key)}:[ \t]*(.*)$", text, re.MULTILINE)
    return m.group(1).strip() if m else None


def _platform_value(text: str, block: str, platform: str = "Android") -> Optional[str]:
    """`  block:\n    Android: value` — Unity's per-platform maps."""
    m = re.search(
        rf"^  {re.escape(block)}:[ \t]*\n((?:    .*\n?)*)", text, re.MULTILINE
    )
    if not m:
        return None
    for line in m.group(1).splitlines():
        line = line.strip()
        if line.startswith(platform + ":"):
            return line.split(":", 1)[1].strip()
    return None


def _finding(
    severity: str, rule: str, where: str, issue: str, fix: str
) -> Dict[str, str]:
    return {
        "severity": severity,
        "rule": rule,
        "file": where,
        "issue": issue,
        "fix": fix,
    }


_TEMPLATE_PACKAGE = re.compile(
    r"unity\.template|^com\.Unity-?Technologies|^com\.DefaultCompany", re.IGNORECASE
)
# A build script (Assets/Editor) that sets these at build time wins over the
# committed ProjectSettings value, so the committed value isn't what ships.
_SETS_PACKAGE = re.compile(
    r"SetApplicationIdentifier\s*\([^;]*Android[^;]*\)|applicationIdentifier\s*=",
    re.IGNORECASE,
)
_SETS_TARGET_SDK = re.compile(r"Android\.targetSdkVersion\s*=")


def _check_project_settings(
    text: str, min_target_sdk: int, source_code: str = ""
) -> List[Dict[str, str]]:
    where = "ProjectSettings/ProjectSettings.asset"
    out: List[Dict[str, str]] = []
    package_set_at_build = bool(_SETS_PACKAGE.search(source_code))
    target_set_at_build = bool(_SETS_TARGET_SDK.search(source_code))

    package = _platform_value(text, "applicationIdentifier")
    if package and _TEMPLATE_PACKAGE.search(package) and not package_set_at_build:
        out.append(
            _finding(
                "HIGH",
                "android_package_template",
                where,
                f"The Android package is Unity's template id ({package}), and no build script sets the real one",
                "Set Player Settings > Android > Package Name to the package registered in Play Console",
            )
        )
    if not package and not package_set_at_build:
        out.append(
            _finding(
                "HIGH",
                "android_package_missing",
                where,
                "No Android application identifier is set, so the bundle gets Unity's template id",
                "Set Player Settings > Android > Package Name to the package registered in Play Console",
            )
        )

    backend = _platform_value(text, "scriptingBackend")
    if backend is not None and backend != "1":
        out.append(
            _finding(
                "HIGH",
                "android_not_il2cpp",
                where,
                f"Android scripting backend is {backend} (Mono); Mono can't build ARM64, which Play requires",
                "Set Player Settings > Android > Scripting Backend to IL2CPP (scriptingBackend Android: 1)",
            )
        )

    arch = _setting(text, "AndroidTargetArchitectures")
    if arch is not None:
        try:
            if not int(arch) & 2:
                out.append(
                    _finding(
                        "HIGH",
                        "android_no_arm64",
                        where,
                        f"AndroidTargetArchitectures is {arch}, which leaves out ARM64; Play refuses bundles without 64-bit code",
                        "Tick ARM64 under Player Settings > Android > Target Architectures (bit value 2)",
                    )
                )
        except ValueError:
            pass

    target = _setting(text, "AndroidTargetSdkVersion")
    if target is not None:
        try:
            level = int(target)
        except ValueError:
            level = None
        if level == 0 and not target_set_at_build:
            out.append(
                _finding(
                    "MEDIUM",
                    "android_target_sdk_automatic",
                    where,
                    "Target API is 'Automatic (highest installed)', so the shipped target depends on which SDK the build machine has",
                    f"Pin AndroidTargetSdkVersion to an explicit level (at least {min_target_sdk})",
                )
            )
        elif (
            level is not None and 0 < level < min_target_sdk and not target_set_at_build
        ):
            out.append(
                _finding(
                    "HIGH",
                    "android_target_sdk_too_low",
                    where,
                    f"Target API {level} is below Play's floor of {min_target_sdk}; Play refuses the upload",
                    f"Raise AndroidTargetSdkVersion to {min_target_sdk} or higher and retest",
                )
            )

    if _setting(text, "androidPredictiveBackSupport") == "1":
        out.append(
            _finding(
                "HIGH",
                "android_predictive_back_on",
                where,
                "Predictive back is on: Android 13+ closes the app at its root screen without the game ever seeing Back",
                "Set androidPredictiveBackSupport to 0 and handle Back (Escape) in the game",
            )
        )

    for key in ("AndroidKeystorePass", "AndroidKeyaliasPass"):
        value = _setting(text, key)
        if value:
            out.append(
                _finding(
                    "CRITICAL",
                    "android_signing_password_committed",
                    where,
                    f"{key} holds a value in ProjectSettings, a committed file",
                    "Clear it, rotate the upload key password, and pass passwords to the build from outside the repo",
                )
            )
    return out


def _check_manifest(text: str, where: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if "tools:" in text and "xmlns:tools" not in text:
        out.append(
            _finding(
                "HIGH",
                "android_manifest_tools_namespace",
                where,
                "The manifest uses tools: attributes without declaring xmlns:tools, so the manifest merge fails",
                'Add xmlns:tools="http://schemas.android.com/tools" to the <manifest> element',
            )
        )

    for m in re.finditer(r"<activity\b([^>]*)>(.*?)</activity>", text, re.DOTALL):
        attrs, body = m.group(1), m.group(2)
        if "<intent-filter" in body and "android:exported" not in attrs:
            name = re.search(r'android:name="([^"]+)"', attrs)
            out.append(
                _finding(
                    "HIGH",
                    "android_activity_exported_missing",
                    where,
                    f"Activity {name.group(1) if name else '(unnamed)'} has an intent filter but no android:exported; Android 12+ refuses to install the app",
                    'Add android:exported="true" (or "false" if nothing outside the app may start it)',
                )
            )

    ad_id = re.search(
        r"<uses-permission[^>]*com\.google\.android\.gms\.permission\.AD_ID[^>]*>",
        text,
    )
    if ad_id is None or 'tools:node="remove"' not in ad_id.group(0):
        out.append(
            _finding(
                "INFO",
                "android_ad_id_kept",
                where,
                "The advertising id permission isn't removed; if an ads or analytics SDK merges it in, the app ships with AD_ID",
                'Either declare "Device or other IDs" in Play\'s Data safety form, or remove it with tools:node="remove"',
            )
        )
    return out


def _check_play_games(
    games_ids_xml: str, games_json: str, source_code: str
) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    where_xml = "res/values/games-ids.xml"
    built_project = None
    if games_ids_xml:
        m = re.search(
            r'name="(?:game_services_project_id|app_id)"[^>]*>\s*([^<\s]+)\s*<',
            games_ids_xml,
        )
        built_project = m.group(1) if m else None
        if not built_project or not built_project.isdigit():
            out.append(
                _finding(
                    "HIGH",
                    "play_games_project_id_invalid",
                    where_xml,
                    f"Play Games project id is {built_project!r}; sign-in fails without the numeric id from Play Console",
                    "Copy the project id from Play Console > Play Games Services > Configuration",
                )
            )
            built_project = None

    if not games_json:
        return out
    try:
        config = json.loads(games_json)
    except json.JSONDecodeError:
        return out + [
            _finding(
                "MEDIUM",
                "play_games_config_unreadable",
                "games.json",
                "The Play Games id map isn't valid JSON",
                "Regenerate it from the Play Games configuration",
            )
        ]

    configured = str(config.get("project", "") or "")
    if built_project and configured and built_project != configured:
        out.append(
            _finding(
                "HIGH",
                "play_games_project_mismatch",
                where_xml,
                f"The app is built against Play Games project {built_project} but the leaderboards and achievements live in {configured}",
                "Use one project id in games-ids.xml and games.json",
            )
        )

    known: Dict[str, str] = {}
    for kind in ("leaderboards", "achievements"):
        for name, play_id in (config.get(kind) or {}).items():
            known[str(play_id)] = f"{kind[:-1]} {name}"

    if source_code and known:
        used = set(_PLAY_ID.findall(source_code))
        for play_id in sorted(used - set(known)):
            out.append(
                _finding(
                    "HIGH",
                    "play_games_unknown_id",
                    "Assets/Scripts",
                    f"The code posts to {play_id}, which isn't in the Play Games configuration; the call fails silently",
                    "Fix the id, or create the item in Play Console and add it to games.json",
                )
            )
        for play_id in sorted(set(known) - used):
            out.append(
                _finding(
                    "MEDIUM",
                    "play_games_id_never_posted",
                    "Assets/Scripts",
                    f"{known[play_id]} ({play_id}) exists in Play Games but nothing in the code posts to it",
                    "Wire it up, or hide/remove it in Play Console before Play Games is published",
                )
            )
    return out


def _check_bundle(
    bundle_meta: str,
    play_version_codes: Iterable[int],
    expected_commit: str,
    where: str,
) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    try:
        meta = json.loads(bundle_meta)
    except json.JSONDecodeError:
        return [
            _finding(
                "HIGH",
                "bundle_stamp_unreadable",
                where,
                "The bundle's stamp isn't valid JSON, so there's no record of which commit it is",
                "Rebuild with the project's android-build script",
            )
        ]

    code = meta.get("versionCode")
    on_play = [int(c) for c in play_version_codes]
    if isinstance(code, int) and on_play and code <= max(on_play):
        out.append(
            _finding(
                "HIGH",
                "bundle_version_code_not_new",
                where,
                f"Bundle versionCode {code} isn't above the highest already on Play ({max(on_play)}); Play refuses it",
                "Rebuild: the build script must take the next versionCode",
            )
        )

    commit = str(meta.get("commit") or "")
    if expected_commit and commit and not commit.startswith(expected_commit):
        out.append(
            _finding(
                "HIGH",
                "bundle_wrong_commit",
                where,
                f"The bundle was built from {commit[:12]}, not the release commit {expected_commit[:12]}",
                "Check out the release commit in the Android worktree (discard build-generated edits first) and rebuild",
            )
        )
    if not commit:
        out.append(
            _finding(
                "MEDIUM",
                "bundle_commit_missing",
                where,
                "The bundle's stamp names no commit, so what it contains can't be checked",
                "Build with the project's android-build script, which stamps the commit",
            )
        )
    return out


def audit_android_release(
    project_settings: str,
    android_manifest: str = "",
    games_ids_xml: str = "",
    games_json: str = "",
    source_code: str = "",
    bundle_meta: str = "",
    play_version_codes: Optional[Iterable[int]] = None,
    expected_commit: str = "",
    min_target_sdk: int = DEFAULT_MIN_TARGET_SDK,
) -> Dict[str, Any]:
    """Check a Unity game's Android release inputs. Every argument but the
    project settings is optional: a check runs only when its input is given."""
    findings: List[Dict[str, str]] = []
    if project_settings:
        findings += _check_project_settings(
            project_settings, int(min_target_sdk), source_code
        )
    if android_manifest:
        findings += _check_manifest(
            android_manifest, "Assets/Plugins/Android/AndroidManifest.xml"
        )
    if games_ids_xml or games_json:
        findings += _check_play_games(games_ids_xml, games_json, source_code)
    if bundle_meta:
        findings += _check_bundle(
            bundle_meta, play_version_codes or [], expected_commit, "bundle stamp"
        )

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    package = _platform_value(project_settings or "", "applicationIdentifier")
    if package is None or _TEMPLATE_PACKAGE.search(package):
        named = re.search(
            r'SetApplicationIdentifier\s*\([^,;]+,\s*"([A-Za-z][\w.]+)"'
            r'|const\s+string\s+\w*Package\w*\s*=\s*"([A-Za-z][\w.]+)"',
            source_code or "",
        )
        if named:
            package = named.group(1) or named.group(2)
    return {
        "package": package,
        "findings": findings,
        "by_severity": counts,
        "total_issues": len(findings),
        "ready": not any(
            SEVERITY_ORDER[f["severity"]] <= SEVERITY_ORDER["HIGH"] for f in findings
        ),
    }


# ── Reading a Unity project from disk (the CLI) ─────────────────────────────


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _find_first(root: str, names: Iterable[str]) -> str:
    for name in names:
        path = os.path.join(root, name)
        if os.path.isfile(path):
            return path
    return ""


def collect_unity_project(root: str) -> Dict[str, Any]:
    """The audit's inputs, read from a Unity project checkout."""
    settings_path = os.path.join(root, "ProjectSettings", "ProjectSettings.asset")
    plugins = os.path.join(root, "Assets", "Plugins", "Android")

    ids_xml = ""
    if os.path.isdir(plugins):
        for dirpath, _, files in os.walk(plugins):
            if "games-ids.xml" in files:
                ids_xml = _read(os.path.join(dirpath, "games-ids.xml"))
                break

    games_json_path = _find_first(
        root, ("docs/play/games.json", "store/play/games.json", "play/games.json")
    )

    sources: List[str] = []
    scripts = os.path.join(root, "Assets")
    for dirpath, dirs, files in os.walk(scripts):
        dirs[:] = [d for d in dirs if d not in ("Plugins",) or dirpath != scripts]
        for name in files:
            if name.endswith((".cs", ".java", ".kt")):
                sources.append(_read(os.path.join(dirpath, name)))
    if os.path.isdir(plugins):
        for dirpath, _, files in os.walk(plugins):
            for name in files:
                if name.endswith((".java", ".kt")):
                    sources.append(_read(os.path.join(dirpath, name)))

    stamp = ""
    android_dir = os.path.join(root, "android")
    if os.path.isdir(android_dir):
        for name in sorted(os.listdir(android_dir)):
            if name.endswith(".aab.json"):
                stamp = os.path.join(android_dir, name)
                break

    return {
        "project_settings": _read(settings_path),
        "android_manifest": _read(os.path.join(plugins, "AndroidManifest.xml")),
        "games_ids_xml": ids_xml,
        "games_json": _read(games_json_path) if games_json_path else "",
        "source_code": "\n".join(sources),
        "bundle_meta": _read(stamp) if stamp else "",
        "_bundle_path": stamp,
        "_settings_found": os.path.isfile(settings_path),
    }
