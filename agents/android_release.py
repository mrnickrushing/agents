"""
Android release readiness for Unity games, checked before a Play upload.

Deterministic and offline: it reads the project's own files (ProjectSettings,
the custom AndroidManifest, the Play Games ids and the bundle's stamp) and
reports what would get a build refused by Play, rejected by a reviewer, or
shipped wrong. No provider, no key, no network: `agents android-audit` runs it
from a release script, and MobileDeployAgent exposes it as a tool.

What it checks, and why each matters:

- IL2CPP and ARM64: Play refuses bundles without 64-bit code; Mono can't build ARM64.
- Target API: Play refuses new apps and updates below its target-API floor.
  `0` means "highest SDK installed", so the shipped target depends on the
  build machine. A build script that assigns the target at build time counts,
  and its value is checked too when it can be read.
- Predictive back: with it on, Android 13+ can close a Unity game at its root
  screen before the game sees Back, unless the app registers its own
  back callback.
- Signing passwords in ProjectSettings: that file is committed.
- The custom manifest (Assets/Plugins/Android): `tools:` attributes need the
  tools namespace; activities, aliases, services and receivers with an intent
  filter need `android:exported` (API 31+ refuses to install otherwise).
  Libraries merge in more, so these findings cover the custom manifest only;
  check the merged manifest of a build for the rest.
- Play Games: the project id the app is built with must be the one the
  leaderboards and achievements live in, and every id the code posts to must
  exist there (a wrong id fails silently on the device).
- The bundle and its stamp: the stamp's versionCode must be above everything
  Play already has, its commit must be the release commit, and the bundle's
  sha256 must be the one the stamp recorded.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Play's target-API floor: API 36 for new apps and updates since 31 Aug 2026.
# Pass `min_target_sdk` when Google raises it again.
DEFAULT_MIN_TARGET_SDK = 36

ANDROID_NS = "http://schemas.android.com/apk/res/android"
TOOLS_NS = "http://schemas.android.com/tools"

_PLAY_ID = re.compile(r"\bCgkI[A-Za-z0-9_-]{8,}\b")


def _normalise(text: str) -> str:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n")


def _strip_comments(code: str) -> str:
    """C#/Java source without // and /* */ comments (string contents kept)."""
    out, i, n = [], 0, len(code)
    while i < n:
        c = code[i]
        if c == '"':
            j = i + 1
            while j < n and code[j] != '"':
                j += 2 if code[j] == "\\" else 1
            out.append(code[i : j + 1])
            i = j + 1
        elif code.startswith("//", i):
            j = code.find("\n", i)
            i = n if j < 0 else j
        elif code.startswith("/*", i):
            j = code.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _setting(text: str, key: str) -> Optional[str]:
    """A top-level `  key: value` line of a Unity .asset file."""
    m = re.search(rf"^  {re.escape(key)}:[ \t]*(.*)$", text, re.MULTILINE)
    return m.group(1).strip() if m else None


def _platform_value(text: str, block: str, platform: str = "Android") -> Optional[str]:
    """`  block:\\n    Android: value` — Unity's per-platform maps."""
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
# Build-script assignments (Assets/Editor) that win over the committed value.
# Only assignments tied to Android count: an iOS-only identifier setter says
# nothing about the Android package.
_SETS_PACKAGE = re.compile(
    r"\bSetApplicationIdentifier\s*\(\s*(?:BuildTargetGroup\.Android|NamedBuildTarget\.Android|\w*android\w*)\s*,",
    re.IGNORECASE,
)
_SETS_TARGET_SDK = re.compile(r"\bAndroid\.targetSdkVersion\s*=(?!=)\s*([^;]+);")
_SETS_ARCH = re.compile(r"\bAndroid\.targetArchitectures\s*=(?!=)\s*([^;]+);")
# A right-hand side simple enough to read: an optional cast around one literal,
# one AndroidSdkVersions member, or one int constant's name.
_SIMPLE_RHS = re.compile(
    r"^\s*(?:\(\s*AndroidSdkVersions\s*\)\s*)?\(?\s*"
    r"(?:(?P<lit>\d+)|AndroidSdkVersions\.AndroidApiLevel(?P<enum>\d+|Auto)|(?P<name>[A-Za-z_]\w*))"
    r"\s*\)?\s*$"
)


def _resolve_int(expr: str, code: str) -> Optional[int]:
    """The API level an assignment's right-hand side names, or None when it
    can't be read for certain (arithmetic, method calls, several names)."""
    m = _SIMPLE_RHS.match(expr)
    if not m:
        return None
    if m.group("lit"):
        return int(m.group("lit"))
    if m.group("enum"):
        return 0 if m.group("enum") == "Auto" else int(m.group("enum"))
    name = m.group("name")
    # `int Name = 36;` or one of several declarators: `const int A = 36, B = 24;`
    c = re.findall(
        rf"\bint\s+(?:[A-Za-z_]\w*\s*=\s*\d+\s*,\s*)*{re.escape(name)}\s*=\s*(\d+)\s*[,;]",
        code,
    )
    return int(c[0]) if len(set(c)) == 1 else None


def _arch_includes_arm64(expr: str) -> Optional[bool]:
    """Whether a targetArchitectures assignment keeps ARM64; None if unclear."""
    if "~" in expr or "&" in expr or "^" in expr:
        return None
    parts = [p.strip() for p in expr.split("|")]
    names = [p.rsplit(".", 1)[-1] for p in parts]
    if not all(re.fullmatch(r"ARMv7|ARM64|X86|X86_64|All", n) for n in names):
        return None
    return "ARM64" in names or "All" in names


def _built_package(code: str) -> Optional[str]:
    """The Android package a build script sets, when it can be read: a string
    literal in the setter, or a string constant the setter names, and only if
    the setter sits in a method that runs (called, or a build entry point)."""
    for m in re.finditer(
        r"\bSetApplicationIdentifier\s*\(\s*(?:BuildTargetGroup\.Android|NamedBuildTarget\.Android|\w*android\w*)\s*,\s*(?:\"([^\"]+)\"|([A-Za-z_]\w*))\s*\)",
        code,
        re.IGNORECASE,
    ):
        if not _called(code, m.start()):
            continue
        if m.group(1):
            return m.group(1)
        c = re.findall(rf'\bstring\s+{re.escape(m.group(2))}\s*=\s*"([^"]+)"', code)
        if len(set(c)) == 1:
            return c[0]
    return None


def _called(code: str, index: int) -> bool:
    """Whether the method enclosing `index` is called (or is a Unity build
    entry point). Build scripts passed in with the sources (shell, CI YAML)
    name `-executeMethod Class.Method` entry points, which count as calls. Unknown methods count as called, so this only removes
    assignments in methods that are plainly dead."""
    head = code[:index]
    sigs = list(
        re.finditer(
            r"(?:\[[^\]]*\]\s*)*(?:(?:public|private|internal|protected|static)\s+)+[\w<>\[\],\s]+?\s+(\w+)\s*\([^;{)]*\)\s*\{",
            head,
        )
    )
    if not sigs:
        return True
    sig = sigs[-1]
    name = sig.group(1)
    if re.search(
        r"\[(?:MenuItem|PostProcessBuild|InitializeOnLoad|RuntimeInitializeOnLoad)",
        sig.group(0),
    ):
        return True
    elsewhere = code[: sig.start()] + code[sig.end() :]
    return bool(re.search(rf"\b{re.escape(name)}\b", elsewhere))


def _check_project_settings(
    text: str, min_target_sdk: int, source_code: str = ""
) -> List[Dict[str, str]]:
    where = "ProjectSettings/ProjectSettings.asset"
    out: List[Dict[str, str]] = []
    code = _strip_comments(source_code)
    built_package = _built_package(code)
    package_set_at_build = built_package is not None
    if built_package and _TEMPLATE_PACKAGE.search(built_package):
        out.append(
            _finding(
                "HIGH",
                "android_package_template",
                "build script",
                f"The build script sets the Android package to Unity's template id ({built_package})",
                "Set the package registered in Play Console in the build script",
            )
        )

    package = _platform_value(text, "applicationIdentifier")
    if package and _TEMPLATE_PACKAGE.search(package) and not package_set_at_build:
        out.append(
            _finding(
                "HIGH",
                "android_package_template",
                where,
                f"The Android package is Unity's template id ({package}), and no build script sets the Android one",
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

    # Architectures: a readable build-script assignment decides; an unreadable
    # one leaves the committed value in force (and says so).
    arch_overrides = [
        _arch_includes_arm64(m.group(1))
        for m in _SETS_ARCH.finditer(code)
        if _called(code, m.start())
    ]
    if any(v is None for v in arch_overrides):
        out.append(
            _finding(
                "MEDIUM",
                "android_arch_unresolved",
                "build script",
                "A build script assigns target architectures with an expression this audit can't read; it may drop ARM64",
                "Assign a plain combination such as AndroidArchitecture.ARMv7 | AndroidArchitecture.ARM64",
            )
        )
    if any(v is False for v in arch_overrides):
        out.append(
            _finding(
                "HIGH",
                "android_no_arm64",
                "build script",
                "The build script sets target architectures without ARM64; Play refuses bundles without 64-bit code",
                "Include AndroidArchitecture.ARM64 in the build script's targetArchitectures",
            )
        )
    elif not any(v is True for v in arch_overrides):
        arch = _setting(text, "AndroidTargetArchitectures")
        try:
            if arch is not None and not int(arch) & 2:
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

    # Target API: only readable build-script values replace the committed one.
    levels = [
        _resolve_int(m.group(1), code)
        for m in _SETS_TARGET_SDK.finditer(code)
        if _called(code, m.start())
    ]
    readable = [lv for lv in levels if lv is not None]
    if any(lv is None for lv in levels):
        out.append(
            _finding(
                "INFO",
                "android_target_sdk_unresolved",
                "build script",
                "A build script assigns the target API with an expression this audit can't read; the committed value is checked instead",
                "Assign a literal, an AndroidSdkVersions member or a single int constant",
            )
        )
    if readable:
        candidates = [("build script", lv) for lv in readable]
    else:
        target = _setting(text, "AndroidTargetSdkVersion")
        try:
            candidates = [(where, int(target))] if target is not None else []
        except ValueError:
            candidates = []
    for source, level in candidates:
        if level == 0:
            out.append(
                _finding(
                    "MEDIUM",
                    "android_target_sdk_automatic",
                    source,
                    "Target API is 'automatic (highest installed)', so the shipped target depends on which SDK the build machine has",
                    f"Set an explicit target API (at least {min_target_sdk})",
                )
            )
        elif level < min_target_sdk:
            out.append(
                _finding(
                    "HIGH",
                    "android_target_sdk_too_low",
                    source,
                    f"Target API {level} is below Play's floor of {min_target_sdk}; Play refuses the upload",
                    f"Raise the target API to {min_target_sdk} or higher and retest",
                )
            )

    if _setting(text, "androidPredictiveBackSupport") == "1":
        out.append(
            _finding(
                "MEDIUM",
                "android_predictive_back_on",
                where,
                "Predictive back is on: on Android 13+ the root screen can close the game before it sees Back, unless the app registers its own back callback",
                "Set androidPredictiveBackSupport to 0 and handle Back (Escape) in the game, or register an OnBackInvokedCallback",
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
    bare = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    if re.search(r"\stools:\w+\s*=", bare) and "xmlns:tools" not in bare:
        return [
            _finding(
                "HIGH",
                "android_manifest_tools_namespace",
                where,
                "The manifest uses tools: attributes without declaring xmlns:tools, so the manifest merge fails",
                'Add xmlns:tools="http://schemas.android.com/tools" to the <manifest> element',
            )
        ]
    try:
        root = ET.fromstring(text)
        if root.tag != "manifest":
            raise ET.ParseError(f"root element is <{root.tag}>, not <manifest>")
    except ET.ParseError as exc:
        return [
            _finding(
                "HIGH",
                "android_manifest_invalid",
                where,
                f"The custom manifest isn't valid XML ({exc}); the build fails at the manifest merge",
                "Fix the XML",
            )
        ]

    a = "{%s}" % ANDROID_NS
    for kind in ("activity", "activity-alias", "service", "receiver"):
        for el in root.iter(kind):
            if el.find("intent-filter") is not None and el.get(a + "exported") is None:
                out.append(
                    _finding(
                        "HIGH",
                        "android_component_exported_missing",
                        where,
                        f"<{kind}> {el.get(a + 'name') or '(unnamed)'} has an intent filter but no android:exported; Android 12+ refuses to install the app",
                        'Add android:exported="true" (or "false" if nothing outside the app may start it)',
                    )
                )

    removed = False
    for el in root.iter("uses-permission"):
        if el.get(a + "name") == "com.google.android.gms.permission.AD_ID":
            removed = el.get("{%s}node" % TOOLS_NS) == "remove"
    if not removed:
        out.append(
            _finding(
                "INFO",
                "android_ad_id_kept",
                where,
                "The advertising id permission isn't removed; an ads or analytics SDK will merge it in",
                'Declare in Play\'s Data safety form what the SDKs actually collect or share with it, or remove it with tools:node="remove" if nothing may use it',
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
        config = None
    if not isinstance(config, dict):
        return out + [
            _finding(
                "MEDIUM",
                "play_games_config_unreadable",
                "games.json",
                "The Play Games id map isn't a JSON object",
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
        items = config.get(kind) or {}
        if isinstance(items, dict):
            for name, play_id in items.items():
                known[str(play_id)] = f"{kind[:-1]} {name}"

    code = _strip_comments(source_code)
    if code and known:
        used = set(_PLAY_ID.findall(code))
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
    bundle_sha256: str,
    where: str,
    strict: bool = False,
    bundle_file_found: Optional[bool] = None,
    bundle_is_aab: Optional[bool] = None,
) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    try:
        meta = json.loads(bundle_meta)
    except json.JSONDecodeError:
        meta = None
    if not isinstance(meta, dict):
        return [
            _finding(
                "HIGH",
                "bundle_stamp_unreadable",
                where,
                "The bundle's stamp isn't a JSON object, so there's no record of which commit it is",
                "Rebuild with the project's android-build script",
            )
        ]

    raw = meta.get("versionCode")
    code = None
    if isinstance(raw, int) and not isinstance(raw, bool):
        code = raw
    elif isinstance(raw, str) and re.fullmatch(r"[0-9]{1,10}", raw.strip()):
        code = int(raw.strip())
    if code is not None and not 1 <= code <= 2100000000:
        code = None
    on_play = [int(c) for c in play_version_codes]
    if code is None:
        out.append(
            _finding(
                "HIGH",
                "bundle_version_code_missing",
                where,
                "The stamp records no versionCode, so whether Play will take the bundle can't be checked",
                "Rebuild with the project's android-build script, which stamps the versionCode",
            )
        )
    elif on_play and code <= max(on_play):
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
    if not commit:
        out.append(
            _finding(
                "HIGH" if expected_commit else "MEDIUM",
                "bundle_commit_missing",
                where,
                "The bundle's stamp names no commit, so what it contains can't be checked",
                "Build with the project's android-build script, which stamps the commit",
            )
        )
    elif expected_commit and not commit.startswith(expected_commit):
        out.append(
            _finding(
                "HIGH",
                "bundle_wrong_commit",
                where,
                f"The bundle was built from {commit[:12]}, not the release commit {expected_commit[:12]}",
                "Check out the release commit in the Android worktree (discard build-generated edits first) and rebuild",
            )
        )

    recorded = str(meta.get("sha256") or "").lower()
    if strict and bundle_file_found is False:
        out.append(
            _finding(
                "HIGH",
                "bundle_file_missing",
                where,
                "There's a stamp but no bundle (.aab) next to it, so there's nothing verified to upload",
                "Rebuild with the project's android-build script",
            )
        )
    elif strict and bundle_is_aab is False:
        out.append(
            _finding(
                "HIGH",
                "bundle_not_aab",
                where,
                "The file beside the stamp isn't an Android App Bundle (no base/manifest/AndroidManifest.xml inside a zip)",
                "Rebuild with the project's android-build script",
            )
        )
    elif bundle_sha256 or strict:
        if not recorded:
            out.append(
                _finding(
                    "HIGH" if strict else "MEDIUM",
                    "bundle_sha256_missing",
                    where,
                    "The stamp records no sha256, so the bundle next to it can't be matched to it",
                    "Build with the project's android-build script, which stamps the sha256",
                )
            )
        elif bundle_sha256 and recorded != bundle_sha256.lower():
            out.append(
                _finding(
                    "HIGH",
                    "bundle_sha256_mismatch",
                    where,
                    "The bundle on disk isn't the one the stamp describes (sha256 differs); it was replaced or rebuilt without restamping",
                    "Rebuild with the project's android-build script",
                )
            )
        elif strict and not bundle_sha256:
            out.append(
                _finding(
                    "HIGH",
                    "bundle_sha256_unchecked",
                    where,
                    "The bundle's sha256 wasn't computed, so it can't be matched to the stamp",
                    "Pass the bundle's sha256 (the CLI computes it from the .aab beside the stamp)",
                )
            )
    return out


def package_from_build_allowed(source_code: str) -> bool:
    """A package name from the build script is shown only when the script
    readably sets the Android identifier in a method that runs."""
    return _built_package(_strip_comments(source_code or "")) is not None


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
    bundle_sha256: str = "",
    check_bundle: bool = False,
    bundle_file_found: Optional[bool] = None,
    bundle_is_aab: Optional[bool] = None,
) -> Dict[str, Any]:
    """Check a Unity game's Android release inputs. Every argument but the
    project settings is optional: a check runs only when its input is given.
    With `check_bundle`, a missing stamp is itself a finding."""
    project_settings = _normalise(project_settings)
    findings: List[Dict[str, str]] = []
    if not project_settings.strip():
        findings.append(
            _finding(
                "HIGH",
                "project_settings_missing",
                "ProjectSettings/ProjectSettings.asset",
                "No project settings were given, so nothing about the Android build can be checked",
                "Pass the contents of ProjectSettings/ProjectSettings.asset",
            )
        )
    else:
        findings += _check_project_settings(
            project_settings, int(min_target_sdk), source_code
        )
    if android_manifest:
        findings += _check_manifest(
            _normalise(android_manifest), "Assets/Plugins/Android/AndroidManifest.xml"
        )
    if games_ids_xml or games_json:
        findings += _check_play_games(games_ids_xml, games_json, source_code)
    if bundle_meta:
        findings += _check_bundle(
            bundle_meta,
            play_version_codes or [],
            expected_commit,
            bundle_sha256,
            "bundle stamp",
            strict=check_bundle,
            bundle_file_found=bundle_file_found,
            bundle_is_aab=bundle_is_aab,
        )
    elif check_bundle:
        findings.append(
            _finding(
                "HIGH",
                "bundle_stamp_missing",
                "android/*.aab.json",
                "A bundle check was asked for but there's no bundle stamp, so nothing proves which commit or versionCode the bundle is",
                "Build with the project's android-build script, or pass --bundle with the stamp's path",
            )
        )

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    package = _platform_value(project_settings, "applicationIdentifier")
    if package is None or _TEMPLATE_PACKAGE.search(package):
        named = re.search(
            r'SetApplicationIdentifier\s*\(\s*(?:BuildTargetGroup\.Android|NamedBuildTarget\.Android|\w*android\w*)\s*,\s*"([A-Za-z][\w.]+)"'
            r'|const\s+string\s+\w*Package\w*\s*=\s*"([A-Za-z][\w.]+)"',
            _strip_comments(source_code or ""),
            re.IGNORECASE,
        )
        if named and package_from_build_allowed(source_code):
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


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_aab(path: str) -> bool:
    """Whether a file is an Android App Bundle: a zip with the base module's
    manifest in it."""
    import zipfile

    try:
        with zipfile.ZipFile(path) as z:
            return "base/manifest/AndroidManifest.xml" in z.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


def collect_unity_project(root: str) -> Dict[str, Any]:
    """The audit's inputs, read from a Unity project checkout."""
    settings_path = os.path.join(root, "ProjectSettings", "ProjectSettings.asset")
    assets = os.path.join(root, "Assets")
    plugins = os.path.join(assets, "Plugins", "Android")

    ids_xml = ""
    if os.path.isdir(plugins):
        for dirpath, _, files in os.walk(plugins):
            if "games-ids.xml" in files:
                ids_xml = _read(os.path.join(dirpath, "games-ids.xml"))
                break

    games_json = ""
    for name in ("docs/play/games.json", "store/play/games.json", "play/games.json"):
        path = os.path.join(root, name)
        if os.path.isfile(path):
            games_json = _read(path)
            break

    # The game's own code and its Android plugin glue; other plugin folders
    # (iOS, third-party SDKs) are left out.
    sources: List[str] = []
    for dirpath, dirs, files in os.walk(assets):
        if os.path.normpath(dirpath) == os.path.normpath(assets):
            dirs[:] = [d for d in dirs if d != "Plugins"]
        for name in files:
            if name.endswith((".cs", ".java", ".kt")):
                sources.append(_read(os.path.join(dirpath, name)))
    if os.path.isdir(plugins):
        for dirpath, _, files in os.walk(plugins):
            for name in files:
                if name.endswith((".java", ".kt")):
                    sources.append(_read(os.path.join(dirpath, name)))

    # Release scripts name the build entry points (`-executeMethod X.Y`).
    for folder in ("Tools", "tools", "scripts", ".eas", ".github"):
        base = os.path.join(root, folder)
        if not os.path.isdir(base):
            continue
        for dirpath, _, files in os.walk(base):
            for name in files:
                if name.endswith((".sh", ".yml", ".yaml", ".py", ".ps1")):
                    text = _read(os.path.join(dirpath, name))
                    sources += re.findall(r"-executeMethod\s+[\w.]+", text)
    for name in ("codemagic.yaml", "codemagic.yml"):
        sources += re.findall(
            r"-executeMethod\s+[\w.]+", _read(os.path.join(root, name))
        )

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
        "games_json": games_json,
        "source_code": "\n".join(sources),
        "bundle_meta": _read(stamp) if stamp else "",
        "_bundle_path": stamp,
        "_settings_found": os.path.isfile(settings_path),
    }
