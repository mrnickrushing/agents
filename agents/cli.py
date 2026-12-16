"""
CLI for RushingTech Agents — invoke the deterministic tool handlers directly,
with no OPENAI_API_KEY / ANTHROPIC_API_KEY required.

Every agent's `.run()` needs an LLM to plan which tool to call. But the tool
*handlers* themselves are plain Python — regex/heuristic checks that take a
string and return findings. This CLI calls those handlers directly, so any
script (or another agent, e.g. Claude Code itself) can use the checks as a
static-analysis toolkit without a network round trip.

Usage:
    python -m agents.cli list
    python -m agents.cli run security_audit check_jwt_implementation --file code=backend/src/routes/auth.ts
    python -m agents.cli run security_audit scan_dependencies --file package_json=backend/package.json
    python -m agents.cli scan --path ~/Vitality
    python -m agents.cli scan --path ~/shield-ai --agents security_audit,auth_security --out report.json

`scan` findings are heuristic and can false-positive on context outside the one
file being checked. If ANTHROPIC_API_KEY or OPENAI_API_KEY is set, scan
automatically runs a second-pass LLM triage over the findings (override with
--triage/--no-triage) — see agents/triage.py.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import functools
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import time
import tokenize
from typing import Any, Callable, Dict, List, Optional, Tuple

from agents.api_architect import APIArchitectAgent
from agents.auth_security import AuthSecurityAgent
from agents.code_review import CodeReviewAgent
from agents.pr_review import PRReviewAgent
from agents.llm_security import LLMSecurityAgent
from agents.test_quality import TestQualityAgent
from agents.docs_drift import DocsDriftAgent
from agents.compliance import ComplianceAuditAgent
from agents.config_audit import ConfigAuditAgent
from agents import autofix
from agents.database_architect import DatabaseArchitectAgent
from agents.figma_scaffold import FigmaScaffoldAgent
from agents.fleet_policy import FleetPolicyAgent
from agents.flow_audit import FlowAuditAgent
from agents.frontend_performance import FrontendPerformanceAgent
from agents.healing import HealingAgent
from agents.iac_security import IACSecurityAgent
from agents.infra_monitor import InfraMonitorAgent
from agents.mobile_deploy import MobileDeployAgent
from agents.postmortem import PostmortemAgent
from agents.railway_deploy import RailwayDeployAgent
from agents.roblox_audit import RobloxAuditAgent
from agents.scaffolder import ScaffolderAgent
from agents.security_audit import SecurityAuditAgent
from agents.supply_chain_audit import SupplyChainAuditAgent
from agents.stripe_billing import StripeBillingAgent
from agents.training import DetectorTrainer
from agents.ui_generation import UIGenerationAgent
from agents import __version__
from agents.evolution import EvolutionStore, attach_finding_ids, default_database_path

AGENTS: Dict[str, type] = {
    "security_audit": SecurityAuditAgent,
    "config_audit": ConfigAuditAgent,
    "code_review": CodeReviewAgent,
    "pr_review": PRReviewAgent,
    "llm_security": LLMSecurityAgent,
    "test_quality": TestQualityAgent,
    "docs_drift": DocsDriftAgent,
    "stripe_billing": StripeBillingAgent,
    "railway_deploy": RailwayDeployAgent,
    "scaffolder": ScaffolderAgent,
    "ui_generation": UIGenerationAgent,
    "auth_security": AuthSecurityAgent,
    "mobile_deploy": MobileDeployAgent,
    "api_architect": APIArchitectAgent,
    "database_architect": DatabaseArchitectAgent,
    "flow_audit": FlowAuditAgent,
    "frontend_performance": FrontendPerformanceAgent,
    "iac_security": IACSecurityAgent,
    "infra_monitor": InfraMonitorAgent,
    "roblox_audit": RobloxAuditAgent,
    "supply_chain_audit": SupplyChainAuditAgent,
    "compliance": ComplianceAuditAgent,
    "postmortem": PostmortemAgent,
    "healing": HealingAgent,
    "training": DetectorTrainer,
    "figma_scaffold": FigmaScaffoldAgent,
    "fleet_policy": FleetPolicyAgent,
}

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

EXCLUDED_DIRS = {
    "node_modules",
    ".git",
    "dist",
    "build",
    ".expo",
    ".next",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    "Pods",
    ".gradle",
    ".railway",
    ".eas",
    "coverage",
    ".turbo",
    "vendor",
    "artifacts",
    # Wally (Roblox package manager) dependency output — the Roblox analog
    # of node_modules, not first-party source.
    "Packages",
    "DevPackages",
    "ServerPackages",
}

# Generated folders at the root of a Unity project: caches and build output
# with thousands of files that aren't the project's own source. Only there:
# elsewhere (src/Library, a .NET obj folder in a web repo) they can be real.
UNITY_ROOT_EXCLUDED_DIRS = {
    "Library",
    "Temp",
    "Logs",
    "obj",
    "UserSettings",
    "MemoryCaptures",
    "Builds",
    "ios",
    "android",
}
# Third-party SDKs vendored under a Unity project's Assets. Assets/Plugins is
# not here: it holds the game's own Android/iOS plugin code too.
UNITY_VENDOR_DIRS = {
    "ExternalDependencyManager",
    "GoogleMobileAds",
    "GooglePlayGames",
    "RevenueCat",
    "TextMesh Pro",
    "PlayServicesResolver",
    "Firebase",
}


def _excluded_dir(name: str, parent: str, unity_roots: set) -> bool:
    if parent in unity_roots:
        if name in UNITY_ROOT_EXCLUDED_DIRS:
            return True
        if name == "Packages":
            return False  # Unity's embedded packages are first-party code
    if name in EXCLUDED_DIRS:
        return True
    if name.endswith(
        (
            "_BackUpThisFolder_ButDontShipItWithYourGame",
            "_BurstDebugInformation_DoNotShip",
        )
    ):
        return True
    if name in UNITY_VENDOR_DIRS:
        for root in unity_roots:
            if parent.startswith(os.path.join(root, "Assets")):
                return True
    return False


MAX_FILE_BYTES = 1_000_000

# Content-pattern rules (glob is None) are meant to scan actual source code —
# without this, "jsonwebtoken"/"svix" appearing as a *dependency name* in
# package.json, or "client_secret"/"Face ID" appearing in prose in CLAUDE.md,
# matched the same regexes as real jwt.verify()/webhook-handler code and
# produced nonsense findings against files that have no logic to review.
CODE_EXTENSIONS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".vue",
    ".svelte",
    ".lua",
    ".luau",
}
NON_CODE_BASENAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "cargo.lock",
    "pipfile.lock",
    "poetry.lock",
    "mix.lock",
    "package.resolved",
    "go.mod",
    "gemfile",
}
TEXT_EXTENSIONS = CODE_EXTENSIONS | {
    ".cs",
    ".gd",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".sql",
    ".md",
    ".txt",
    ".env",
    ".cfg",
    ".ini",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".dockerfile",
    # config_audit surfaces. These were never opened before it existed, which
    # is why a fleet baseline showed zero findings across 12 Android
    # manifests and 11 plists — the gate, not the files, was the reason.
    ".xml",
    ".plist",
    ".example",
    ".entitlements",
}


def _nearest_up(path: str, name: str) -> str:
    """The closest `name` in the directories above `path`, or ""."""
    folder = os.path.dirname(os.path.abspath(path))
    for _ in range(12):
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    return ""


def _unity_context(path: str) -> Dict[str, Any]:
    """For a C# file in a Unity project: its path from the project root and
    whether the project has a link.xml."""
    settings = _nearest_up(
        path, os.path.join("ProjectSettings", "ProjectSettings.asset")
    )
    if not settings:
        return {"path": path, "has_link_xml": False}
    root = os.path.dirname(os.path.dirname(settings))
    return {"path": os.path.relpath(path, root), "has_link_xml": _has_link_xml(root)}


@functools.lru_cache(maxsize=64)
def _has_link_xml(unity_root: str) -> bool:
    """Whether a Unity project keeps types from stripping with a link.xml
    (looked up once per project, not per file)."""
    for _dirpath, dirs, files in os.walk(os.path.join(unity_root, "Assets")):
        dirs[:] = [d for d in dirs if d not in UNITY_VENDOR_DIRS]
        if "link.xml" in files:
            return True
    return False


def _godot_major(path: str) -> Optional[int]:
    from agents.game_code import godot_major_version

    project = _nearest_up(path, "project.godot")
    if not project:
        return None
    try:
        with open(project, encoding="utf-8") as fh:
            return godot_major_version(fh.read())
    except OSError:
        return None


def _sibling_text(path: str, name: str) -> str:
    """A file next to `path`, for checks that need its neighbours (app.json
    with eas.json and package.json)."""
    try:
        with open(os.path.join(os.path.dirname(path), name), encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


TEXT_BASENAMES = {
    "Dockerfile",
    "Procfile",
    "Gemfile",
    "Makefile",
    "requirements.txt",
    "package.json",
    "eas.json",
    "app.json",
    "codemagic.yaml",
    "codemagic.yml",
    ".env.example",
    "AndroidManifest.xml",
    "Info.plist",
    "wrangler.toml",
    "railway.toml",
    "railway.json",
    "go.mod",
    "setup.py",
    "setup.cfg",
    "Pipfile.lock",
    "poetry.lock",
    "mix.lock",
    "Package.swift",
    "Package.resolved",
    "Cargo.lock",
    "nginx.conf",
    "httpd.conf",
}

RAW_DISCOVERY_TOOLS = {
    "scan_dependencies",
    "audit_hardcoded_secrets",
    "review_eas_config",
    "review_codemagic_config",
    "review_deployment_config",
    "diagnose_build_failure",
}

SELF_ANALYSIS_EXCLUSIONS = {
    ("security_audit", "audit_hardcoded_secrets"): {"agents/security_audit.py"},
}


def _get_agent(name: str):
    cls = AGENTS.get(name)
    if not cls:
        raise SystemExit(
            f"Unknown agent '{name}'. Available: {', '.join(sorted(AGENTS))}"
        )
    return cls()


def _coerce(value: str) -> Any:
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    try:
        return int(value)
    except ValueError:
        pass
    return value


# ── `run`: direct single tool-call invocation ───────────────────────────


def cmd_list(_args: argparse.Namespace) -> None:
    for agent_name, cls in sorted(AGENTS.items()):
        instance = cls()
        print(f"\n{agent_name} — {instance.description}")
        for tool_name in sorted(instance._tool_handlers):
            print(f"  - {tool_name}")


def _collect_repo_files(root: str) -> Dict[str, str]:
    """Collect a repository into the {relative_path: content} map that the
    repository-wide tools take.

    Without this there was no way to call them from the CLI at all: `--arg`
    coerces only scalars, so a documented `files=@repo` arrived as the literal
    string and the handler failed on `.items()`.
    """
    root = os.path.realpath(os.path.expanduser(root))
    collected: Dict[str, str] = {}
    for path in _iter_files(root):
        if not _is_text_candidate(path):
            continue
        try:
            collected[os.path.relpath(path, root).replace(os.sep, "/")] = _read(path)
        except (OSError, UnicodeError):
            continue
    return collected


def cmd_run(args: argparse.Namespace) -> None:
    agent = _get_agent(args.agent)
    handler = agent._tool_handlers.get(args.tool)
    if not handler:
        raise SystemExit(
            f"Unknown tool '{args.tool}' for agent '{args.agent}'. Available: {', '.join(sorted(agent._tool_handlers))}"
        )

    kwargs: Dict[str, Any] = {}
    for item in args.arg or []:
        key, _, value = item.partition("=")
        kwargs[key] = _coerce(value)
    for item in args.file or []:
        key, _, path = item.partition("=")
        expanded = os.path.expanduser(path)
        # A binary file read with errors="ignore" silently corrupts the
        # content and the check then reports on noise. Refuse with a clear
        # error instead of guessing.
        try:
            with open(expanded, "rb") as probe:
                if b"\x00" in probe.read(8192):
                    raise SystemExit(
                        f"Refusing to read '{path}' as text: it looks binary. "
                        "These checks analyze source code, not binary assets."
                    )
        except OSError as exc:
            raise SystemExit(f"Cannot read '{path}': {exc}") from exc
        with open(expanded, "r", errors="ignore") as fh:
            kwargs[key] = fh.read()
    for item in args.repo or []:
        key, _, path = item.partition("=")
        kwargs[key] = _collect_repo_files(path or ".")
    if args.stdin:
        kwargs[args.stdin] = sys.stdin.read()

    result = handler(**kwargs)
    print(json.dumps(result, indent=2, default=str))


# ── `scan`: auto-discover relevant files and run the right handlers ────


def _iter_files(root: str, diagnostics: Optional[List[Dict[str, Any]]] = None):
    """Yield project files while recording anything that could not be scanned.

    A clean report must not quietly mean "we skipped the interesting file".
    Large and unreadable files are therefore surfaced as coverage diagnostics
    instead of disappearing from the result.
    """
    diagnostics = diagnostics if diagnostics is not None else []
    unity_roots: set = set()
    for dirpath, dirnames, filenames in os.walk(root):
        if os.path.isfile(
            os.path.join(dirpath, "ProjectSettings", "ProjectSettings.asset")
        ):
            unity_roots.add(dirpath)
        dirnames[:] = [
            d
            for d in dirnames
            if not _excluded_dir(d, dirpath, unity_roots)
            and not d.startswith(("dist-", "build-"))
            and (not d.startswith(".") or d in {".github"})
        ]
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                size = os.path.getsize(path)
                # Binary assets are never opened by the text analyzers, so a
                # large PNG/video is not a scan gap. Only report an oversized
                # file when it otherwise would have been analyzed as text.
                if size > MAX_FILE_BYTES and _is_text_candidate(path):
                    diagnostics.append(
                        {
                            "file": os.path.relpath(path, root),
                            "reason": "file_too_large",
                            "size_bytes": size,
                        }
                    )
                    continue
            except OSError as exc:
                diagnostics.append(
                    {
                        "file": os.path.relpath(path, root),
                        "reason": "stat_failed",
                        "error": str(exc),
                    }
                )
                continue
            yield path


def _read(path: str) -> str:
    with open(path, "r", errors="ignore") as fh:
        return fh.read()


def _discovery_text(path: str, content: str, tool_name: str) -> str:
    """Remove comments/string literals for rule *discovery* only.

    Detector implementations, tests, docs, and examples often mention a
    dangerous API as text. Searching raw source made a regex that documents
    ``eval(`` look exactly like production code that calls eval. Handlers
    still receive the original file; this sanitized view is only used to
    decide whether a handler is relevant. Secret/config/log rules explicitly
    opt into raw discovery because their evidence lives in literal values.
    """
    if tool_name in RAW_DISCOVERY_TOOLS:
        return content
    ext = os.path.splitext(path)[1].lower()
    if ext in (".lua", ".luau"):
        # Luau comments/strings use different syntax than the C-style rules
        # below (-- and --[[ ]] rather than // and /* */); left unhandled,
        # a comment or docstring mentioning e.g. "GetAsync(" would look like
        # a real DataStore call to every rule below.
        text = re.sub(
            r"--\[(=*)\[.*?\]\1\]",
            lambda m: "\n" * m.group(0).count("\n"),
            content,
            flags=re.DOTALL,
        )
        text = re.sub(r"--[^\n]*", "", text)
        text = re.sub(
            r"\[(=*)\[.*?\]\1\]",
            lambda m: "\n" * m.group(0).count("\n"),
            text,
            flags=re.DOTALL,
        )
        text = re.sub(r"([\"'])(?:\\.|(?!\1).)*\1", "", text)
        return text
    if ext == ".py":
        try:
            tokens = []
            for token_info in tokenize.generate_tokens(io.StringIO(content).readline):
                token_type, token_text, start, end, line = token_info
                token_name = tokenize.tok_name.get(token_type, "")
                if token_type in {
                    tokenize.STRING,
                    tokenize.COMMENT,
                } or token_name.startswith("FSTRING_"):
                    token_text = "\n" * token_text.count("\n")
                tokens.append((token_type, token_text))
            return tokenize.untokenize(tokens)
        except (tokenize.TokenError, IndentationError):
            return content

    # Conservative JS/TS removal. Preserve newlines so any line-oriented
    # patterns still behave predictably. Template-expression contents are
    # intentionally removed here; a real dangerous call also appears outside
    # the template in executable code and will still trigger its rule.
    text = re.sub(
        r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), content, flags=re.DOTALL
    )
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(
        r"`(?:\\.|[^`])*`",
        lambda m: "\n" * m.group(0).count("\n"),
        text,
        flags=re.DOTALL,
    )
    text = re.sub(r"([\"'])(?:\\.|(?!\1).)*\1", "", text)
    return text


# Some checks review a call site whose actual logic lives one hop away in an
# imported helper (a paywall screen that calls `Purchases.configure()`
# through a shared `lib/revenuecat.ts` wrapper, rather than inline). Judged
# alone, the call site looks like it's missing the setup it's actually
# delegating to that helper. For these tools, follow local imports one level
# deep and let the check see the imported file's content too.
CROSS_FILE_TOOLS = {
    "review_revenuecat_setup",
    "review_pagination",
    "review_apple_sign_in",
    "audit_health_check_endpoint",
    "review_error_boundary_coverage",
}

_JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_JS_LOCAL_IMPORT_RE = re.compile(r"""from\s+["'](\.{1,2}/[^"']+|@/[^"']+)["']""")
_PY_LOCAL_IMPORT_RE = re.compile(r"^\s*from\s+([.\w]+)\s+import", re.MULTILINE)


def _find_alias_root(start_dir: str) -> str:
    """A `@/...` import conventionally resolves against the nearest ancestor
    directory that has a package.json — walk up to find it."""
    current = os.path.realpath(start_dir)
    while True:
        if os.path.isfile(os.path.join(current, "package.json")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return start_dir


def _alias_base_dir(alias_root: str) -> str:
    """Read tsconfig.json's `@/*` path mapping (e.g. "./app/*") if present —
    it doesn't always point at the project root itself (Expo Router
    projects commonly map it to ./app/*) — falling back to the root."""
    try:
        with open(os.path.join(alias_root, "tsconfig.json")) as fh:
            tsconfig = json.load(fh)
        pattern = (
            tsconfig.get("compilerOptions", {}).get("paths", {}).get("@/*", ["./*"])[0]
        )
        return os.path.normpath(os.path.join(alias_root, pattern.rstrip("*")))
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        # Malformed/missing tsconfig.json, unexpected `paths` shape, or an
        # empty paths list ([0] on []) — any of these just means "couldn't
        # read a real alias mapping," fall back to the root guess.
        return alias_root


def _resolve_js_import(spec: str, from_dir: str) -> Optional[str]:
    if spec.startswith("@/"):
        base = os.path.join(_alias_base_dir(_find_alias_root(from_dir)), spec[2:])
    else:
        base = os.path.normpath(os.path.join(from_dir, spec))
    candidates = (
        [base]
        + [base + ext for ext in _JS_EXTS]
        + [os.path.join(base, "index" + ext) for ext in _JS_EXTS]
    )
    # TypeScript ESM source commonly imports the emitted `.js` filename.
    # Resolve that specifier back to its authored `.ts`/`.tsx` counterpart.
    base_ext = os.path.splitext(base)[1].lower()
    if base_ext in {".js", ".mjs", ".cjs"}:
        source_base = base[: -len(base_ext)]
        candidates.extend(source_base + ext for ext in _JS_EXTS)
    return next((c for c in candidates if os.path.isfile(c)), None)


def _resolve_py_import(module: str, from_dir: str, root: str) -> Optional[str]:
    relative_level = len(module) - len(module.lstrip("."))
    parts = [p for p in module.lstrip(".").split(".") if p]
    if not parts:
        return None
    if relative_level:
        relative_base = from_dir
        for _ in range(relative_level - 1):
            relative_base = os.path.dirname(relative_base)
        search_bases = (relative_base,)
    else:
        search_bases = (root, from_dir)
    for base in search_bases:
        candidate = os.path.join(base, *parts) + ".py"
        if os.path.isfile(candidate):
            return candidate
        # A package import (e.g. `from app.models import User`) resolves to
        # the package directory's __init__.py, not a same-named .py file.
        candidate_init = os.path.join(base, *parts, "__init__.py")
        if os.path.isfile(candidate_init):
            return candidate_init
    return None


# --- Luau requires ----------------------------------------------------------
#
# Roblox projects reach a sibling module through the *instance* tree, not the
# filesystem, so a require can take several shapes that all mean "the file next
# door": a relative string (`require("./Strings")`), a walk from the script's
# own instance (`require(script.Parent.Parent.World.TerrainBuilder)`), a
# service-rooted path (`require(game:GetService("ReplicatedStorage")
# :WaitForChild("LastLight").Strings)`), or a local alias bound to any of
# those (`local root = ReplicatedStorage:WaitForChild("LastLight", 8)` then
# `require(root.Strings)`). Rojo's project file is what maps the instance tree
# back onto directories, so resolving any of these needs to read it.

_LUAU_EXTS = (".luau", ".lua")

# `init.luau` doesn't become a child of its directory — it *becomes* the
# directory's instance, so `script` there means the folder, not the file.
_LUAU_INIT_STEMS = ("init", "init.server", "init.client")

_LUAU_REQUIRE_RE = re.compile(r"(?<![\w.:])require\s*\(")

# One step of an instance path. `game:GetService("X")` anchors at a service;
# `:WaitForChild("X")`/`:FindFirstChild("X")` are just child lookups spelled
# defensively (and WaitForChild takes an optional timeout argument).
_LUAU_STEP_RE = re.compile(
    r"""\s*(?:
        game\s*:\s*GetService\s*\(\s*["'](?P<service>\w+)["']\s*\)
      | :\s*(?:WaitForChild|FindFirstChild)\s*\(\s*["'](?P<child>[^"']+)["']
        (?:\s*,[^()]*)?\s*\)
      | \.\s*(?P<attr>[A-Za-z_]\w*)
      | (?P<head>[A-Za-z_]\w*)
    )""",
    re.X,
)


def _balanced_end(text: str, open_paren: int) -> int:
    """Index of the ")" matching the "(" at ``open_paren``, or -1."""
    depth = 0
    quote: Optional[str] = None
    i = open_paren
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


_ROJO_PATH_MAPS: Dict[str, Dict[str, str]] = {}


def _rojo_path_map(root: str) -> Dict[str, str]:
    """Map dotted instance paths to source directories, from the Rojo project.

    ``{"ReplicatedStorage": {"LastLight": {"$path": "src/shared"}}}`` becomes
    ``{"ReplicatedStorage.LastLight": "<root>/src/shared"}``.
    """
    cached = _ROJO_PATH_MAPS.get(root)
    if cached is not None:
        return cached
    mapping: Dict[str, str] = {}
    try:
        candidates = sorted(
            os.path.join(root, name)
            for name in os.listdir(root)
            if name.endswith(".project.json")
        )
    except OSError:
        return mapping
    # A `default.project.json` is the one Rojo serves unless told otherwise.
    candidates.sort(key=lambda p: os.path.basename(p) != "default.project.json")
    for candidate in candidates:
        try:
            with open(candidate, "r", errors="ignore") as fh:
                tree = json.load(fh).get("tree")
        except (OSError, ValueError, AttributeError):
            continue
        if not isinstance(tree, dict):
            continue

        def walk(node: Any, dotted: str) -> None:
            if not isinstance(node, dict):
                return
            path_value = node.get("$path")
            if dotted and isinstance(path_value, str):
                mapping.setdefault(dotted, os.path.join(root, path_value))
            for key, child in node.items():
                if key.startswith("$"):
                    continue
                walk(child, f"{dotted}.{key}" if dotted else key)

        walk(tree, "")
        if mapping:
            break
    _ROJO_PATH_MAPS[root] = mapping
    return mapping


def _luau_module_file(stem: str) -> Optional[str]:
    """The file backing an instance at filesystem location ``stem``."""
    candidates = [stem + ext for ext in _LUAU_EXTS]
    candidates += [
        os.path.join(stem, init + ext)
        for init in _LUAU_INIT_STEMS
        for ext in _LUAU_EXTS
    ]
    return next((c for c in candidates if os.path.isfile(c)), None)


def _luau_script_anchor(path: str) -> str:
    """Filesystem location of the instance `script` refers to inside ``path``."""
    stem, _ = os.path.splitext(path)
    if os.path.basename(stem) in _LUAU_INIT_STEMS or os.path.basename(stem).startswith(
        "init."
    ):
        return os.path.dirname(path)
    return stem


def _luau_steps(expr: str) -> Optional[List[str]]:
    """Tokenize an instance expression into path steps, or None if it isn't one.

    Services come back tagged (``"service:ReplicatedStorage"``) so the caller
    can tell `game:GetService("Foo")` from a variable that happens to be
    called ``Foo``.
    """
    steps: List[str] = []
    pos = 0
    while pos < len(expr):
        match = _LUAU_STEP_RE.match(expr, pos)
        if not match:
            break
        if match.group("service"):
            if steps:
                return None
            steps.append("service:" + match.group("service"))
        elif match.group("head"):
            if steps:
                return None
            steps.append(match.group("head"))
        else:
            if not steps:
                return None
            steps.append(match.group("child") or match.group("attr"))
        pos = match.end()
    if expr[pos:].strip():
        # Anything left over means this wasn't a plain instance path — a call,
        # an index by variable, a concatenation. Don't guess at it.
        return None
    return steps or None


def _luau_alias_expr(name: str, content: str) -> Optional[str]:
    """The expression a same-file `local <name> = ...` binds, if any."""
    match = re.search(
        r"^\s*local\s+" + re.escape(name) + r"\s*=\s*([^\n]+)$",
        content,
        re.MULTILINE,
    )
    return match.group(1).strip() if match else None


def _within_root(candidate: str, root: str) -> bool:
    """True when `candidate` really sits under `root`.

    A prefix test says yes to `/repo-backup/x` for root `/repo`; comparing
    the common ancestor does not.
    """
    try:
        return os.path.commonpath(
            [os.path.abspath(candidate), os.path.abspath(root)]
        ) == os.path.abspath(root)
    except ValueError:  # different drives on Windows
        return False


def _resolve_luau_import(
    spec: str, path: str, root: str, content: str
) -> Optional[str]:
    """Resolve one `require(...)` argument to a file inside the scan root."""
    found = _resolve_luau_target(spec.strip(), path, root, content)
    # Every form can address a file outside the repository being scanned —
    # enough `..` in a string require, a `script.Parent` walk that climbs too
    # far, a Rojo `$path` pointing at a sibling checkout. Findings must not be
    # based on source the scan was never pointed at.
    return found if found and _within_root(found, root) else None


def _resolve_luau_target(
    spec: str, path: str, root: str, content: str
) -> Optional[str]:

    literal = re.fullmatch(r"""["']([^"']+)["']""", spec)
    if literal:
        # A string require is relative to the requiring file's own directory,
        # the same way an ES module specifier is.
        target = literal.group(1)
        if not target.startswith("."):
            return None
        return _luau_module_file(
            os.path.normpath(os.path.join(os.path.dirname(path), target))
        )

    steps = _luau_steps(spec)
    for _ in range(4):  # bounded: alias -> alias -> service
        if not steps:
            return None
        head = steps[0]
        if head == "script":
            location = _luau_script_anchor(path)
            for step in steps[1:]:
                location = (
                    os.path.dirname(location)
                    if step == "Parent"
                    else os.path.join(location, step)
                )
            return _luau_module_file(location)

        if head.startswith("service:"):
            mapping = _rojo_path_map(root)
            dotted = ".".join([head.split(":", 1)[1]] + steps[1:])
            # Longest prefix wins: a project can map both a service and a
            # folder inside it.
            best = max(
                (p for p in mapping if dotted == p or dotted.startswith(p + ".")),
                key=len,
                default=None,
            )
            if best is None:
                return None
            rest = [s for s in dotted[len(best) :].split(".") if s]
            return _luau_module_file(os.path.join(mapping[best], *rest))

        # Otherwise the head is a local alias — substitute what it was bound
        # to and resolve again (`root` -> `ReplicatedStorage:WaitForChild(...)`
        # -> `game:GetService("ReplicatedStorage"):WaitForChild(...)`).
        alias = _luau_alias_expr(head, content)
        if not alias:
            return None
        expanded = _luau_steps(alias)
        if not expanded:
            return None
        steps = expanded + steps[1:]
    return None


def _luau_require_specs(content: str) -> List[str]:
    specs = []
    for match in _LUAU_REQUIRE_RE.finditer(content):
        end = _balanced_end(content, match.end() - 1)
        if end == -1:
            continue
        specs.append(content[match.end() : end])
    return specs


def _imported_sources(path: str, content: str, root: str, max_files: int = 8) -> str:
    """Concatenate up to `max_files` locally-imported helper modules' source.

    Returned separately from the importing file so a check can either append
    it (to see logic that lives one import away) or consult it only when
    resolving a named callee, without the imported file's own call sites
    being mistaken for the importer's."""
    from_dir = os.path.dirname(path)
    ext = os.path.splitext(path)[1]
    resolved: List[str] = []

    if ext in _JS_EXTS:
        for spec in _JS_LOCAL_IMPORT_RE.findall(content):
            found = _resolve_js_import(spec, from_dir)
            if found and found != path:
                resolved.append(found)
    elif ext == ".py":
        for module in _PY_LOCAL_IMPORT_RE.findall(content):
            found = _resolve_py_import(module, from_dir, root)
            if found and found != path:
                resolved.append(found)
    elif ext in _LUAU_EXTS:
        for spec in _luau_require_specs(content):
            found = _resolve_luau_import(spec, path, root, content)
            if found and found != path:
                resolved.append(found)

    if ext == ".py":
        comment_prefix = "#"
    elif ext in _LUAU_EXTS:
        comment_prefix = "--"
    else:
        comment_prefix = "//"
    combined = ""
    for found in resolved[:max_files]:
        try:
            combined += (
                f"\n\n{comment_prefix} --- imported from {os.path.relpath(found, root)} ---\n"
                + _read(found)
            )
        except OSError:
            continue
    return combined


def _inline_local_imports(
    path: str, content: str, root: str, max_files: int = 8
) -> str:
    """`content` with its locally-imported helper modules appended, so a
    single-file regex check can see logic that actually lives one import
    away instead of judging the call site in isolation."""
    return content + _imported_sources(path, content, root, max_files)


# Router layouts, in the order a file-system router nests them. expo-router
# uses `_layout`, the Next.js App Router uses `layout`.
_LAYOUT_BASENAMES = tuple(
    stem + ext for stem in ("_layout", "layout") for ext in _JS_EXTS
)


def _ancestor_layout_sources(path: str, root: str, max_files: int = 8) -> str:
    """Append the content of layout files in ancestor directories.

    expo-router and the Next.js App Router compose layouts by file-system
    nesting rather than imports: `app/_layout.tsx` wraps
    `app/(tabs)/_layout.tsx` without either file mentioning the other, so
    following imports finds nothing. An ErrorBoundary in a parent layout
    already covers every layout below it, and judging the nested file alone
    reported it as uncovered (sugarhaus and VibeMaps both, 2026-08-28).
    """
    if os.path.basename(path) not in _LAYOUT_BASENAMES:
        return ""

    root_abs = os.path.abspath(root)
    current = os.path.dirname(os.path.abspath(path))
    combined = ""
    seen = 0
    while seen < max_files:
        parent = os.path.dirname(current)
        # Stop at the repository root, and at the filesystem root if `path`
        # somehow sits outside it.
        if parent == current or not current.startswith(root_abs):
            break
        current = parent
        for base in _LAYOUT_BASENAMES:
            candidate = os.path.join(current, base)
            if not os.path.isfile(candidate):
                continue
            try:
                combined += (
                    f"\n\n// --- parent layout {os.path.relpath(candidate, root)} ---\n"
                    + _read(candidate)
                )
            except OSError:
                continue
            seen += 1
            break
    return combined


_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__)/|"
    r"(^|/)(test_\w+|\w+_test|\w+\.(test|spec))\.\w+$|"
    r"(^|/)(vitest|jest|playwright|cypress)\.config\.[^/]+$"
)


def _is_test_file(path: str) -> bool:
    # Test files mock/reference real function and constant names (e.g.
    # patching "_verify_apple_identity_token") without implementing the
    # logic themselves — content-based implementation-review rules would
    # otherwise "review" the mock as if it were the real handler.
    return bool(_TEST_PATH_RE.search(path.replace(os.sep, "/")))


# Per-tool basename exclusions: a file can match a rule's content trigger
# without being the right *kind* of file for that tool to review.
TOOL_FILE_EXCLUSIONS: Dict[str, Tuple[str, ...]] = {
    # A pure settings/config file (Pydantic BaseSettings, env var
    # declarations) can legitimately match a flow-behavior trigger — e.g.
    # GOOGLE_OAUTH_REDIRECT_URI — without containing any of the actual
    # request-handling logic (state, redirects) the check looks for, since
    # that logic lives in a companion route file.
    "review_oauth_flow": ("config.py", "settings.py"),
    # Conventional bootstrap/composition-root files (mount routers, set up
    # middleware) aren't route-handler bodies — reviewing "the route" here
    # means reviewing 100+ unrelated lines of app setup for input validation
    # that doesn't apply to whatever one-line route happens to live there.
    "review_express_route": (
        "index.ts",
        "index.js",
        "app.ts",
        "app.js",
        "server.ts",
        "server.js",
    ),
}

# Tools whose internal logic is language-specific (checks for "zod",
# JS-style .status(500), etc.) even though their discovery trigger can
# coincidentally match another language — e.g. FastAPI's `@router.get(...)`
# decorator contains the substring "router.get(" just like Express, but
# telling a Python/FastAPI route to "Add Zod validation" is nonsense.
TOOL_EXTENSION_ALLOWLIST: Dict[str, Tuple[str, ...]] = {
    "review_express_route": (".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs"),
    "validate_accessibility": (".tsx", ".jsx"),
    "review_stripe_webhook": (".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs"),
    "audit_remote_validation": (".lua", ".luau"),
    "audit_server_authority": (".lua", ".luau"),
    "audit_datastore_usage": (".lua", ".luau"),
    "audit_connection_leaks": (".lua", ".luau"),
    "audit_performance_patterns": (".lua", ".luau"),
    "review_receipt_processing": (".lua", ".luau"),
    "audit_text_filtering": (".lua", ".luau"),
    "audit_admin_backdoor": (".lua", ".luau"),
    "review_validation_script": (".mjs", ".cjs", ".js"),
    "review_luau_module": (".lua", ".luau"),
    "audit_frontend_performance": (".ts", ".tsx", ".js", ".jsx"),
}

# Each rule: (file_glob_or_None, content_regex_or_None, agent_key, tool_name, arg_builder)
# arg_builder(path, content) -> dict of kwargs for the tool handler.

RULES: List[
    Tuple[Optional[str], Optional[str], str, str, Callable[[str, str], Dict[str, Any]]]
] = [
    # --- config_audit: deployment and platform configuration -----------------
    # Every one of these surfaces produced zero findings on a fleet baseline
    # scan — not because they were clean, but because no rule looked.
    (
        "Dockerfile*",
        None,
        "config_audit",
        "audit_dockerfile",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "docker-compose*.yml",
        None,
        "config_audit",
        "audit_compose",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "docker-compose*.yaml",
        None,
        "config_audit",
        "audit_compose",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "compose.y*ml",
        None,
        "config_audit",
        "audit_compose",
        lambda p, c: {"content": c, "path": p},
    ),
    # Glob matches basename only; the handler drops anything outside
    # .github/workflows so the other yml files in the fleet cost nothing.
    (
        "*.yml",
        None,
        "config_audit",
        "audit_workflow",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "*.yaml",
        None,
        "config_audit",
        "audit_workflow",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "AndroidManifest.xml",
        None,
        "config_audit",
        "audit_android_manifest",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "Info.plist",
        None,
        "config_audit",
        "audit_ios_plist",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "wrangler.toml",
        None,
        "config_audit",
        "audit_wrangler",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "railway.toml",
        None,
        "config_audit",
        "audit_railway_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "railway.json",
        None,
        "config_audit",
        "audit_railway_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        ".env.example",
        None,
        "config_audit",
        "audit_env_example",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "next.config.js",
        None,
        "config_audit",
        "audit_framework_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "next.config.mjs",
        None,
        "config_audit",
        "audit_framework_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "nuxt.config.ts",
        None,
        "config_audit",
        "audit_framework_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "astro.config.mjs",
        None,
        "config_audit",
        "audit_framework_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "vite.config.ts",
        None,
        "config_audit",
        "audit_framework_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "tsconfig.json",
        None,
        "config_audit",
        "audit_tsconfig",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "jsconfig.json",
        None,
        "config_audit",
        "audit_tsconfig",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "build.gradle",
        None,
        "config_audit",
        "audit_gradle_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "gradle.properties",
        None,
        "config_audit",
        "audit_gradle_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "setup.py",
        None,
        "config_audit",
        "audit_python_packaging",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "setup.cfg",
        None,
        "config_audit",
        "audit_python_packaging",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "Gemfile",
        None,
        "config_audit",
        "audit_ruby_gemfile",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "go.mod",
        None,
        "config_audit",
        "audit_go_mod",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        ".env.local",
        None,
        "config_audit",
        "audit_env_local",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "nginx.conf",
        None,
        "config_audit",
        "audit_webserver_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "httpd.conf",
        None,
        "config_audit",
        "audit_webserver_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "*.conf",
        r"ssl_protocols|proxy_set_header|SetEnv",
        "config_audit",
        "audit_webserver_config",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "package.json",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "requirements*.txt",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "pnpm-lock.yaml",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "Cargo.lock",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "Pipfile.lock",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "poetry.lock",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "mix.lock",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        "Package.resolved",
        None,
        "security_audit",
        "scan_dependencies",
        lambda p, c: {"package_json": c},
    ),
    (
        None,
        r"\bhelmet\s*\(",
        "security_audit",
        "analyze_helmet_config",
        lambda p, c: {"config_json": c, "framework": "express"},
    ),
    (
        None,
        r"\bcors\s*\(|CORSMiddleware",
        "security_audit",
        "audit_cors_config",
        lambda p, c: {"cors_code": c},
    ),
    (
        None,
        r"jwt\.(sign|verify|decode|encode)\(",
        "security_audit",
        "check_jwt_implementation",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)(?:api[_-]?key|password|secret|token|database[_-]?url)\s*[:=]\s*[\"']|\bsk_(?:live|test)_|AKIA[0-9A-Z]{16}",
        "security_audit",
        "audit_hardcoded_secrets",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)res\.(?:send|json)\(\s*(?:err|error)\b|response\.(?:send|json)\(\s*(?:err|error)\b|debug\s*[:=]\s*true",
        "security_audit",
        "audit_error_handling",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)(?:console\.log|logger\.(?:log|info|debug|error))\([^\n]*(?:password|secret|token|api[_-]?key|req\.body|request\.body|process\.env)",
        "security_audit",
        "audit_logging_security",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"refresh[_-]?token",
        "auth_security",
        "review_refresh_token_rotation",
        lambda p, c: {"code": c, "language": "python" if p.endswith(".py") else "node"},
    ),
    (
        None,
        r"AppleAuthentication\.signInAsync|_verify_apple_identity_token|verifyApple|PyJWKClient|get_signing_key",
        "auth_security",
        "review_apple_sign_in",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"accounts\.google\.com|GOOGLE_OAUTH|google.*oauth",
        "auth_security",
        "review_oauth_flow",
        lambda p, c: {"code": c, "provider": "google"},
    ),
    (
        None,
        r"x-api-key|INTERNAL_API_KEY|requireApiKey|ADMIN_SECRET",
        "auth_security",
        "audit_shared_secret_auth",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"LocalAuthentication\.|isEnrolledAsync\(|hasHardwareAsync\(|authenticateAsync\(",
        "auth_security",
        "review_biometric_auth",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"stripe\.webhooks\.constructEvent|svix",
        "stripe_billing",
        "review_webhook_handler",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)stripe|revenuecat|purchasepackage|purchaseproduct|receipt|customer.*(?:update|billing)",
        "stripe_billing",
        "audit_billing_security",
        lambda p, c: {"integration_code": c},
    ),
    (
        "*.cs",
        r"\bUnityEngine\b|\bMonoBehaviour\b|#if\s+UNITY_",
        "code_review",
        "review_unity_csharp",
        lambda p, c: {"code": c, **_unity_context(p)},
    ),
    (
        "*.gd",
        None,
        "code_review",
        "review_gdscript",
        lambda p, c: {"code": c, "godot_major": _godot_major(p)},
    ),
    (
        "app.json",
        r'"expo"\s*:',
        "mobile_deploy",
        "audit_expo_updates",
        lambda p, c: {
            "app_json": c,
            "eas_json": _sibling_text(p, "eas.json"),
            "package_json": _sibling_text(p, "package.json"),
        },
    ),
    (
        "eas.json",
        None,
        "mobile_deploy",
        "review_eas_config",
        lambda p, c: {"eas_json": c},
    ),
    (
        "codemagic.yaml",
        None,
        "mobile_deploy",
        "review_codemagic_config",
        lambda p, c: {"codemagic_yaml": c},
    ),
    (
        "codemagic.yml",
        None,
        "mobile_deploy",
        "review_codemagic_config",
        lambda p, c: {"codemagic_yaml": c},
    ),
    (
        None,
        r"Purchases\.configure|react-native-purchases",
        "mobile_deploy",
        "review_revenuecat_setup",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"router\.(get|post|put|delete|patch)\(|app\.(get|post|put|delete|patch)\(",
        "code_review",
        "review_express_route",
        lambda p, c: {
            "code": c,
            "route_path": os.path.splitext(os.path.basename(p))[0],
            "auth_required": False,
        },
    ),
    (
        None,
        r"\buseState\(|\buseEffect\(",
        "code_review",
        "review_react_component",
        lambda p, c: {
            "code": c,
            "component_name": os.path.splitext(os.path.basename(p))[0],
            "is_native": bool(re.search(r"react-native|expo-", c)),
        },
    ),
    (
        None,
        r"<(?:img|input|textarea|select|div|span|button|a)\b",
        "ui_generation",
        "validate_accessibility",
        lambda p, c: {"component_code": c, "severity": "minor"},
    ),
    (
        None,
        r"pgTable\(|sqliteTable\(|from ['\"]drizzle-orm",
        "code_review",
        "review_drizzle_schema",
        lambda p, c: {
            "schema_code": c,
            "database": "sqlite" if "sqliteTable(" in c else "postgresql",
        },
    ),
    (
        None,
        r"z\.object\(|from ['\"]zod['\"]",
        "code_review",
        "review_zod_validation",
        lambda p, c: {"schema_code": c},
    ),
    (
        None,
        r"expo-notifications|Notifications\.(scheduleNotificationAsync|requestPermissionsAsync)",
        "code_review",
        "review_expo_integration",
        lambda p, c: {"code": c, "integration_type": "push_notifications"},
    ),
    # Require an actual SDK import, not just the word "HealthKit" — that also
    # matches wrapper-function names (isAppleHealthKitAvailable, syncHealthKit)
    # in every file that merely *calls* a health-sync module, not just the one
    # that implements it.
    (
        None,
        r"from ['\"]@kingstinct/react-native-healthkit|from ['\"]react-native-health['\"]|from ['\"]expo-health-connect",
        "code_review",
        "review_expo_integration",
        lambda p, c: {"code": c, "integration_type": "healthkit"},
    ),
    (
        None,
        r"expo-location|Location\.(getCurrentPositionAsync|watchPositionAsync|startLocationUpdatesAsync)",
        "code_review",
        "review_expo_integration",
        lambda p, c: {"code": c, "integration_type": "location"},
    ),
    (
        None,
        r"stripe\.webhooks\.constructEvent",
        "code_review",
        "review_stripe_webhook",
        lambda p, c: {"code": c},
    ),
    (
        None,
        # The discovery expression only has to over-approximate: the handler
        # itself requires real SQL statement shape plus an interpolation
        # before it says anything. Naming three specific receivers meant a
        # file whose only sink was `conn.execute(...)` or `cur.execute(...)`
        # — the usual spelling in Python — never reached the handler at all.
        # `_discovery_text` re-spaces Python tokens, so this is matched
        # against `conn .execute (` — the old expression, which required
        # `db.execute(` verbatim, could never match a Python file at all.
        r"\.\s*execute(?:many|script)?\s*\(|\.\s*query\s*\(|\.\s*raw\s*\(",
        "security_audit",
        "audit_sql_injection",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"dangerouslySetInnerHTML|\.innerHTML\s*\+?=(?!=)|\|\s*safe\b|Markup\(|\bv-html\s*=|\{@html\b|bypassSecurityTrustHtml\(",
        "security_audit",
        "audit_xss_patterns",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"express-session|cookie-session|req\.session\b",
        "security_audit",
        "audit_csrf_protection",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\beval\(|new Function\(|exec(Sync)?\(|subprocess\.(run|call|Popen)\(|os\.system\(",
        "security_audit",
        "audit_input_validation",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\bmulter\(|UploadFile",
        "security_audit",
        "audit_file_upload",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\.on\(\s*['\"]connection['\"]|io\.use\(",
        "security_audit",
        "audit_websocket_auth",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"router\.get\(|app\.get\(|@(?:router|app)\.get\(",
        "api_architect",
        "review_pagination",
        lambda p, c: {"code": c, "endpoint": os.path.splitext(os.path.basename(p))[0]},
    ),
    (
        None,
        r"res\.status\(5\d\d\)|HTTPException\(",
        "api_architect",
        "review_error_response_shape",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"router\.(post|delete)\(|app\.(post|delete)\(|@(?:router|app)\.(?:post|delete)\(",
        "api_architect",
        "audit_status_codes",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"429|Retry-After|X-RateLimit-",
        "api_architect",
        "review_rate_limit_contract",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?:res\.json|JSONResponse|return)\s*\([^\n]{0,120}errors\s*:",
        "api_architect",
        "review_graphql_error_contract",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"constructEvent\s*\(|Webhook\.verify\s*\(|webhooks?\.(?:verify|construct)",
        "api_architect",
        "review_webhook_reliability",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"pgTable\(|sqliteTable\(|from ['\"]drizzle-orm|ForeignKey\(",
        "database_architect",
        "review_index_coverage",
        lambda p, c: {
            "schema_code": c,
            "database": "sqlite" if "sqliteTable(" in c else "postgresql",
        },
    ),
    (
        None,
        r"pgTable\(|sqliteTable\(|from ['\"]drizzle-orm|ForeignKey\(",
        "database_architect",
        "review_constraints",
        lambda p, c: {"schema_code": c},
    ),
    (
        None,
        r"op\.add_column\(|op\.drop_column\(|ALTER TABLE\b",
        "database_architect",
        "review_migration_safety",
        lambda p, c: {"migration_code": c},
    ),
    (
        None,
        r"\.map\(|\.forEach\(|for\s*\([^)]*\)\s*\{",
        "database_architect",
        "review_n_plus_one",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\.sql`|queryRaw|executeRaw|literal_column\(|text\(|\.raw\(",
        "database_architect",
        "review_escape_hatches",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"constructEvent\s*\(|oauth_callback\s*\(|UploadFile\s*\(|multer\s*\(|Promise\.all|asyncio\.gather",
        "flow_audit",
        "audit_flow_logic",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"<img|<button|useEffect|requestAnimationFrame|import .* from ['\"]lodash['\"]",
        "frontend_performance",
        "audit_frontend_performance",
        lambda p, c: {"code": c},
    ),
    (
        "*.tf",
        None,
        "iac_security",
        "audit_iac_security",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "*.yaml",
        r"kind:|apiVersion:|resource|ClusterRoleBinding",
        "iac_security",
        "audit_iac_security",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "*.yml",
        r"kind:|apiVersion:|resource|ClusterRoleBinding",
        "iac_security",
        "audit_iac_security",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "Dockerfile*",
        None,
        "iac_security",
        "audit_iac_security",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "docker-compose*.y*ml",
        None,
        "iac_security",
        "audit_iac_security",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "package.json",
        None,
        "supply_chain_audit",
        "audit_supply_chain",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "pnpm-lock.yaml",
        None,
        "supply_chain_audit",
        "audit_supply_chain",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "requirements*.txt",
        None,
        "supply_chain_audit",
        "audit_supply_chain",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "Cargo.lock",
        None,
        "supply_chain_audit",
        "audit_supply_chain",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        "go.mod",
        None,
        "supply_chain_audit",
        "audit_supply_chain",
        lambda p, c: {"content": c, "path": p},
    ),
    (
        None,
        r"sentry_sdk\.init\(|Sentry\.init\(",
        "infra_monitor",
        "review_sentry_setup",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"[\"']\/health(z)?[\"']|[\"']\/ping[\"']|[\"']\/status[\"']",
        "infra_monitor",
        "audit_health_check_endpoint",
        lambda p, c: {"code": c},
    ),
    (
        "_layout.tsx",
        None,
        "infra_monitor",
        "review_error_boundary_coverage",
        lambda p, c: {"code": c},
    ),
    (
        "App.tsx",
        None,
        "infra_monitor",
        "review_error_boundary_coverage",
        lambda p, c: {"code": c},
    ),
    (
        "Dockerfile",
        None,
        "railway_deploy",
        "review_deployment_config",
        lambda p, c: {"config_text": c, "filename": os.path.basename(p), "path": p},
    ),
    (
        "*.dockerfile",
        None,
        "railway_deploy",
        "review_deployment_config",
        lambda p, c: {"config_text": c, "filename": os.path.basename(p), "path": p},
    ),
    (
        "railway.toml",
        None,
        "railway_deploy",
        "review_deployment_config",
        lambda p, c: {"config_text": c, "filename": os.path.basename(p), "path": p},
    ),
    (
        "railway.json",
        None,
        "railway_deploy",
        "review_deployment_config",
        lambda p, c: {"config_text": c, "filename": os.path.basename(p), "path": p},
    ),
    (
        "Procfile",
        None,
        "railway_deploy",
        "review_deployment_config",
        lambda p, c: {"config_text": c, "filename": os.path.basename(p), "path": p},
    ),
    (
        "*build*.log",
        r"(?i)error|failed|exception|timeout|ENOENT|ENOMEM|EADDRINUSE",
        "railway_deploy",
        "diagnose_build_failure",
        lambda p, c: {"build_log": c},
    ),
    (
        "*.project.json",
        None,
        "roblox_audit",
        "review_rojo_project_structure",
        lambda p, c: {"project_json": c},
    ),
    (
        None,
        r"OnServerEvent\s*:\s*Connect\s*\(|OnServerInvoke\s*=",
        "roblox_audit",
        "audit_remote_validation",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\bLocalPlayer\b",
        "roblox_audit",
        "audit_server_authority",
        lambda p, c: {"code": c, "is_client_script": True},
    ),
    (
        None,
        r"[:.](?:Get|Set|Update|Increment|Remove)Async\s*\(",
        "roblox_audit",
        "audit_datastore_usage",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r":\s*Connect\s*\(\s*function",
        "roblox_audit",
        "audit_connection_leaks",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?<!task\.)\b(?:wait|spawn|delay)\s*\(|(?:Heartbeat|RenderStepped|Stepped)\s*:\s*Connect\s*\(|\bwhile\s+true\s+do\b",
        "roblox_audit",
        "audit_performance_patterns",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"ProcessReceipt|Prompt(?:Product)?PurchaseFinished",
        "roblox_audit",
        "review_receipt_processing",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r":\s*(?:FireAllClients|FireClient)\s*\(",
        "roblox_audit",
        "audit_text_filtering",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\.\s*(?:Name|DisplayName)\s*==\s*[\"']",
        "roblox_audit",
        "audit_admin_backdoor",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(",
        "roblox_audit",
        "review_validation_script",
        lambda p, c: {"code": c, "script_name": os.path.relpath(p)},
    ),
    (
        None,
        r".",
        "roblox_audit",
        "review_luau_module",
        lambda p, c: {"code": c, "module_name": os.path.relpath(p)},
    ),
    # --- postmortem: incident pattern detection in incident/postmortem docs --
    (
        "*incident*.md",
        None,
        "postmortem",
        "analyze_incident",
        lambda p, c: {"incident_text": c},
    ),
    (
        "*postmortem*.md",
        None,
        "postmortem",
        "analyze_incident",
        lambda p, c: {"incident_text": c},
    ),
    (
        "*runbook*.md",
        None,
        "postmortem",
        "analyze_incident",
        lambda p, c: {"incident_text": c},
    ),
    # --- llm_security: the code around a model call ---------------------------
    # Gated on SDK identifiers rather than call syntax: `_discovery_text`
    # strips string literals and re-spaces Python tokens, so `openai` survives
    # as an import while `openai.chat.completions.create(` does not.
    (
        None,
        r"(?i)\bopenai\b|\banthropic\b|litellm|\bollama\b|langchain"
        r"|generateText|streamText|generativeai|bedrock-runtime|@ai-sdk",
        "llm_security",
        "audit_prompt_construction",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)\bopenai\b|\banthropic\b|litellm|\bollama\b|langchain"
        r"|generateText|streamText|generativeai|bedrock-runtime|@ai-sdk",
        "llm_security",
        "audit_token_limits",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)dangerouslyAllowBrowser|\bopenai\b|\banthropic\b|generativeai",
        "llm_security",
        "audit_llm_key_exposure",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)\bopenai\b|\banthropic\b|litellm|generateText|generateObject",
        "llm_security",
        "audit_llm_output_handling",
        lambda p, c: {"code": c},
    ),
    (
        None,
        r"(?i)\bopenai\b|\banthropic\b|litellm|langchain|tool_choice|function_call",
        "llm_security",
        "audit_llm_tool_exposure",
        lambda p, c: {"code": c},
    ),
    # --- test_quality: the tests themselves -----------------------------------
    # Glob-matched, not content-matched: a content-gated rule skips test files
    # by design, so the only way to review a test is to name its filename shape.
    (
        "test_*.py",
        None,
        "test_quality",
        "audit_test_suite",
        lambda p, c: {"code": c},
    ),
    (
        "*_test.py",
        None,
        "test_quality",
        "audit_test_suite",
        lambda p, c: {"code": c},
    ),
    (
        "*.test.*",
        None,
        "test_quality",
        "audit_test_suite",
        lambda p, c: {"code": c},
    ),
    (
        "*.spec.*",
        None,
        "test_quality",
        "audit_test_suite",
        lambda p, c: {"code": c},
    ),
]


_FINDING_KEYS = (
    "findings",
    "jwt_findings",
    "cors_findings",
    "diagnoses",
    "recommendations",
    "issues",
)
_A11Y_SEVERITY = {
    "critical": "HIGH",
    "serious": "MEDIUM",
    "moderate": "LOW",
    "minor": "INFO",
}


def _normalize_findings(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw: List[Any] = []
    for key in _FINDING_KEYS:
        value = result.get(key)
        if isinstance(value, list):
            raw.extend(value)

    normalized = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        finding = dict(item)
        original = str(finding.get("severity", "INFO"))
        severity = _A11Y_SEVERITY.get(original.lower(), original.upper())
        if severity not in SEVERITY_RANK:
            finding["detector_severity"] = original
            severity = "INFO"
        finding["severity"] = severity
        issue = str(finding.get("issue", finding.get("message", ""))).strip()
        if not issue:
            continue
        finding["issue"] = issue
        fingerprint = (severity, re.sub(r"\s+", " ", issue.lower()))
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        normalized.append(finding)
    return normalized


def _integrity_findings(path: str, content: str) -> List[Dict[str, Any]]:
    """Cheap, high-confidence checks that apply before framework heuristics."""
    findings: List[Dict[str, Any]] = []
    base = os.path.basename(path)
    ext = os.path.splitext(base)[1].lower()

    if re.search(r"(?m)^(?:<<<<<<< |=======\s*$|>>>>>>> )", content):
        findings.append(
            {
                "severity": "CRITICAL",
                "issue": "Unresolved merge-conflict marker is present",
                "fix": "Resolve the conflict and remove every <<<<<<< / ======= / >>>>>>> marker",
                "confidence": "high",
            }
        )

    if ext == ".py":
        try:
            ast.parse(content, filename=path)
        except SyntaxError as exc:
            findings.append(
                {
                    "severity": "CRITICAL",
                    "issue": f"Python syntax error at line {exc.lineno}: {exc.msg}",
                    "fix": "Fix the syntax error; this module cannot be imported or executed",
                    "line": exc.lineno,
                    "confidence": "high",
                }
            )

    strict_json = (
        ext == ".json"
        and not fnmatch.fnmatch(base.lower(), "tsconfig*.json")
        and base.lower() != "jsconfig.json"
    )
    if strict_json:
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            findings.append(
                {
                    "severity": "HIGH",
                    "issue": f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}",
                    "fix": "Correct the JSON syntax; consumers will reject this configuration",
                    "line": exc.lineno,
                    "confidence": "high",
                }
            )
    return findings


def _is_text_candidate(path: str) -> bool:
    base = os.path.basename(path)
    if base.startswith("Dockerfile"):  # Dockerfile.prod, Dockerfile.dev
        return True
    return (
        base in TEXT_BASENAMES or os.path.splitext(base)[1].lower() in TEXT_EXTENSIONS
    )


def _project_handles_async_route_errors(path: str, root: str) -> bool:
    """Detect Express 5/async-error support in the file's nearest package.

    A monorepo can contain Express 5 in one app and Express 4 in another. A
    workspace-wide yes/no answer would incorrectly suppress real findings in
    the Express 4 package, so walk from the reviewed file toward the root and
    stop at its nearest package manifest.
    """
    current = os.path.realpath(os.path.dirname(path))
    root = os.path.realpath(root)
    while current == root or current.startswith(root + os.sep):
        manifest = os.path.join(current, "package.json")
        if not os.path.isfile(manifest):
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
            continue
        try:
            with open(manifest, encoding="utf-8") as fh:
                package = json.load(fh)
        except (OSError, ValueError, TypeError):
            return False
        dependencies = {
            **(package.get("dependencies") or {}),
            **(package.get("devDependencies") or {}),
        }
        if "express-async-errors" in dependencies:
            return True
        express_version = str(dependencies.get("express", ""))
        major = re.search(r"(?:^|[^\d])([1-9]\d*)", express_version)
        return bool(major and int(major.group(1)) >= 5)
    return False


def _project_runtime_command(root: str) -> Optional[List[str]]:
    """Return a safe default project verification command when one is declared."""
    commands = _project_runtime_commands(root)
    return commands[0] if commands else None


def _project_runtime_commands(root: str) -> List[List[str]]:
    """Return autodetected runtime verification commands."""
    commands: List[List[str]] = []
    package_path = os.path.join(root, "package.json")
    try:
        with open(package_path, encoding="utf-8") as fh:
            package = json.load(fh)
    except (OSError, ValueError, TypeError):
        package = None
    scripts = package.get("scripts") if isinstance(package, dict) else None
    if isinstance(scripts, dict):
        if isinstance(scripts.get("test"), str):
            commands.append(["npm", "test"])
        if isinstance(scripts.get("build"), str):
            commands.append(["npm", "run", "build"])
        if isinstance(scripts.get("lint"), str):
            commands.append(["npm", "run", "lint"])
        if os.path.isfile(os.path.join(root, "tsconfig.json")) and (
            "typescript" in str(package.get("devDependencies", {})).lower()
            or "typescript" in str(package.get("dependencies", {})).lower()
        ):
            commands.append(["npx", "tsc", "--noEmit"])
        if isinstance(scripts.get("audit"), str):
            commands.append(["npm", "run", "audit"])

    has_python_project = os.path.isfile(
        os.path.join(root, "requirements.txt")
    ) or os.path.isfile(os.path.join(root, "pyproject.toml"))
    if has_python_project:
        # pytest is detected in the running interpreter, not on PATH: inside a
        # venv the console script is often missing from PATH while
        # `python -m pytest` works, and running via sys.executable verifies the
        # same environment the operator is actually using.
        try:
            import importlib.util

            pytest_spec = importlib.util.find_spec("pytest")
        except (ImportError, ValueError):
            pytest_spec = None
        if pytest_spec is not None:
            commands.append([sys.executable, "-m", "pytest", "-q"])
    pyproject_text = ""
    try:
        with open(os.path.join(root, "pyproject.toml"), encoding="utf-8") as fh:
            pyproject_text = fh.read()
    except OSError:
        pass
    if "[tool.pylint" in pyproject_text and shutil.which("pylint"):
        commands.append(["pylint", "."])
    if os.path.isfile(os.path.join(root, "Cargo.lock")) and shutil.which("cargo-audit"):
        commands.append(["cargo", "audit"])
    return commands


def _run_runtime_verification(
    root: str,
    command: Optional[List[str]],
    timeout_seconds: int,
) -> Dict[str, Any]:
    commands = [command] if command else _project_runtime_commands(root)
    if not commands:
        return {
            "status": "not_configured",
            "reason": "No project test/build/lint/typecheck runtime command was found.",
        }
    checks = []
    started_all = time.monotonic()
    for check_command in commands:
        started = time.monotonic()
        try:
            completed = subprocess.run(
                check_command,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            output = "\n".join(part for part in (exc.stdout, exc.stderr) if part)
            checks.append(
                {
                    "status": "failed",
                    "reason": f"Runtime verification timed out after {timeout_seconds}s.",
                    "command": check_command,
                    "duration_seconds": round(time.monotonic() - started, 3),
                    "output_tail": output[-4000:],
                }
            )
            continue
        except OSError as exc:
            checks.append(
                {
                    "status": "failed",
                    "reason": f"Could not start runtime verification: {exc}",
                    "command": check_command,
                    "duration_seconds": round(time.monotonic() - started, 3),
                }
            )
            continue
        output = "\n".join(
            part for part in (completed.stdout, completed.stderr) if part
        )
        checks.append(
            {
                "status": "passed" if completed.returncode == 0 else "failed",
                "command": check_command,
                "exit_code": completed.returncode,
                "duration_seconds": round(time.monotonic() - started, 3),
                "output_tail": output[-4000:],
            }
        )

    failed = [c for c in checks if c.get("status") != "passed"]
    output_tail = "\n".join(
        (c.get("output_tail") or "") for c in checks if c.get("output_tail")
    )[-4000:]
    return {
        "status": "failed" if failed else "passed",
        "command": commands[0],
        "commands_run": commands,
        "checks": checks,
        "duration_seconds": round(time.monotonic() - started_all, 3),
        "output_tail": output_tail,
    }


def _run_scan(
    root: str,
    agent_filter: Optional[List[str]],
    runtime: bool = False,
    runtime_command: Optional[List[str]] = None,
    runtime_timeout: int = 120,
    knowledge_graph: bool = False,
) -> Dict[str, Any]:
    root = os.path.realpath(os.path.expanduser(root))
    results: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    agent_cache: Dict[str, Any] = {}
    agents_exercised = set()
    targeted_files = set()
    matched_files = set()
    seen_paths = set()
    test_files = set()
    code_files = set()
    checks_run = 0
    async_route_error_cache: Dict[str, bool] = {}

    for path in _iter_files(root, diagnostics):
        base = os.path.basename(path)
        ext = os.path.splitext(base)[1].lower()
        relpath = os.path.relpath(path, root)
        seen_paths.add(relpath)
        if _is_test_file(path):
            test_files.add(relpath)
        if ext in CODE_EXTENSIONS:
            code_files.add(relpath)
        if not _is_text_candidate(path):
            continue

        try:
            content = _read(path)
        except (OSError, UnicodeError) as exc:
            diagnostics.append(
                {"file": relpath, "reason": "read_failed", "error": str(exc)}
            )
            continue
        source_hash = hashlib.sha256(
            content.encode("utf-8", errors="replace")
        ).hexdigest()[:24]

        integrity = _integrity_findings(path, content)
        if integrity:
            results.append(
                {
                    "file": relpath,
                    "agent": "project_integrity",
                    "tool": "syntax_and_conflicts",
                    "source_hash": source_hash,
                    "result": {"findings": integrity},
                }
            )
            matched_files.add(relpath)

        for glob, content_re, agent_key, tool_name, arg_builder in RULES:
            if agent_filter and agent_key not in agent_filter:
                continue
            if relpath in SELF_ANALYSIS_EXCLUSIONS.get((agent_key, tool_name), set()):
                continue
            if glob and not fnmatch.fnmatch(base, glob):
                continue
            if base in TOOL_FILE_EXCLUSIONS.get(tool_name, ()):
                continue
            allowed_exts = TOOL_EXTENSION_ALLOWLIST.get(tool_name)
            if allowed_exts and ext not in allowed_exts:
                continue
            if content_re:
                if glob is None and (
                    base in NON_CODE_BASENAMES
                    or base.startswith(".env")
                    or ext not in CODE_EXTENSIONS
                    or _is_test_file(path)
                ):
                    continue
                if not re.search(content_re, _discovery_text(path, content, tool_name)):
                    continue

            targeted_files.add(relpath)
            agents_exercised.add(agent_key)
            checks_run += 1
            try:
                agent = agent_cache.setdefault(agent_key, _get_agent(agent_key))
                handler = agent._tool_handlers[tool_name]
                effective_content = (
                    _inline_local_imports(path, content, root)
                    if tool_name in CROSS_FILE_TOOLS
                    else content
                )
                if tool_name == "review_error_boundary_coverage":
                    effective_content += _ancestor_layout_sources(path, root)
                if tool_name == "review_express_route":
                    package_dir = os.path.dirname(path)
                    handles_async_route_errors = async_route_error_cache.setdefault(
                        package_dir,
                        _project_handles_async_route_errors(path, root),
                    )
                    if handles_async_route_errors:
                        effective_content += (
                            "\n// project-level evidence: express-async-errors"
                        )
                call_kwargs = arg_builder(path, effective_content)
                if tool_name == "audit_remote_validation" and ext in _LUAU_EXTS:
                    # Passed alongside the file rather than appended to it: a
                    # required module's own remote handlers must not be
                    # audited as if they lived here. The check only searches
                    # this text for a named callee's definition.
                    call_kwargs["imported_code"] = _imported_sources(
                        path, content, root
                    )
                result = handler(**call_kwargs)
                if not isinstance(result, dict):
                    result = {
                        "error": f"Tool returned {type(result).__name__}, expected dict"
                    }
            except Exception as exc:
                result = {"error": f"{type(exc).__name__}: {exc}"}

            findings = _normalize_findings(result)
            # A rule that measured verdicts have shown to be mostly wrong
            # keeps running — the fix might land tomorrow — but its findings
            # stop spending HIGH-severity attention until it earns it back.
            demoted_rules = load_rule_trust().get("demoted", {})
            rule_key = f"{agent_key}.{tool_name}"
            if rule_key in demoted_rules:
                for f_item in findings:
                    if f_item.get("severity") != "INFO":
                        f_item["pre_demotion_severity"] = f_item["severity"]
                        f_item["severity"] = "INFO"
                        f_item["demoted"] = (
                            f"rule precision {demoted_rules[rule_key]:.0%} over "
                            "recorded verdicts — see `agents precision`"
                        )
            if findings:
                result = dict(result)
                result["findings"] = findings
            if findings or result.get("error"):
                results.append(
                    {
                        "file": relpath,
                        "agent": agent_key,
                        "tool": tool_name,
                        "source_hash": source_hash,
                        "result": result,
                    }
                )
                matched_files.add(relpath)

    summary: Dict[str, int] = {}
    tool_errors = 0
    for entry in results:
        if entry["result"].get("error"):
            tool_errors += 1
        for finding in _entry_findings(entry):
            sev = finding.get("severity", "INFO")
            summary[sev] = summary.get(sev, 0) + 1

    verification_gaps = []
    if code_files and not test_files:
        verification_gaps.append(
            "No test files were found; static checks cannot verify runtime behavior or regressions."
        )
    if code_files and not any(p.startswith(".github/workflows/") for p in seen_paths):
        verification_gaps.append(
            "No GitHub Actions workflow was found; tests and checks may not be enforced on every change."
        )
    package_files = [p for p in seen_paths if os.path.basename(p) == "package.json"]
    lockfile_names = {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    }
    has_lockfile = any(os.path.basename(p) in lockfile_names for p in seen_paths)
    package_has_dependencies = False
    for package_file in package_files:
        try:
            with open(os.path.join(root, package_file), encoding="utf-8") as fh:
                package = json.load(fh)
            if isinstance(package, dict):
                package_has_dependencies = package_has_dependencies or any(
                    isinstance(package.get(key), dict) and bool(package.get(key))
                    for key in (
                        "dependencies",
                        "devDependencies",
                        "optionalDependencies",
                        "peerDependencies",
                    )
                )
        except (OSError, ValueError, TypeError):
            continue
    if package_files and package_has_dependencies and not has_lockfile:
        verification_gaps.append(
            "package.json exists without a recognized lockfile; dependency resolution is not reproducible."
        )

    scannable_agents = {rule[2] for rule in RULES}
    if agent_filter:
        scannable_agents &= set(agent_filter)
    runtime_result = {"status": "not_requested"}
    if runtime:
        runtime_result = _run_runtime_verification(
            root,
            runtime_command or _project_runtime_command(root),
            max(1, runtime_timeout),
        )
        if runtime_result["status"] == "not_configured":
            verification_gaps.append(
                "Runtime verification was requested but no test script or explicit command was configured."
            )
        elif runtime_result["status"] == "failed":
            verification_gaps.append(
                "Runtime verification failed; inspect runtime_verification.output_tail."
            )

    coverage = {
        "files_considered": len(seen_paths),
        "text_files_scanned": len([p for p in seen_paths if _is_text_candidate(p)]),
        "code_files": len(code_files),
        "test_files": len(test_files),
        "targeted_files": len(targeted_files),
        "files_without_targeted_checks": sorted(
            p
            for p in code_files
            if p not in targeted_files
            and p not in test_files
            and not p.endswith(".d.luau")
        )[:100],
        "checks_run": checks_run,
        "agents_exercised": sorted(agents_exercised),
        "agents_not_applicable": sorted(scannable_agents - agents_exercised),
        "generation_only_agents": ["scaffolder"],
        "skipped_files": diagnostics,
        "tool_errors": tool_errors,
        "verification_gaps": verification_gaps,
        "runtime_verification": runtime_result,
    }
    coverage["confidence"] = (
        "incomplete"
        if diagnostics or tool_errors or runtime_result["status"] == "failed"
        else (
            "static-plus-runtime-verified"
            if runtime_result["status"] == "passed"
            else (
                "static-plus-triage-pending"
                if results
                else "static-clean-runtime-unverified"
            )
        )
    )

    coverage["knowledge_graph"] = {"status": "not_requested"}
    if knowledge_graph:
        try:
            from agents.knowledge_graph import CodebaseGraph

            graph = CodebaseGraph.build(root)
            coverage["knowledge_graph"] = {"status": "built", **graph.stats()}
            graph.close()
        except Exception as exc:
            coverage["knowledge_graph"] = {
                "status": "failed",
                "error": f"{type(exc).__name__}: {exc}",
            }
            coverage["verification_gaps"].append(
                "Knowledge-graph indexing failed; cross-file context is incomplete."
            )

    return {
        "project": root,
        "files_scanned": coverage["text_files_scanned"],
        "files_matched": len(matched_files),
        "results": results,
        "summary": summary,
        "coverage": coverage,
    }


def _entry_findings(entry: Dict[str, Any]) -> List[Dict[str, Any]]:
    return _normalize_findings(entry["result"])


def _effective_entry_verdict(entry: Dict[str, Any]) -> Optional[str]:
    # Persisted feedback is deliberately evaluated first. It may contain
    # a human correction to an earlier model verdict, and human feedback
    # is the authority in the evolution store.
    feedback = entry.get("feedback", {})
    if feedback.get("verdict"):
        return feedback["verdict"]
    return entry.get("triage", {}).get("verdict")


def _effective_finding_verdict(
    finding: Dict[str, Any], entry: Dict[str, Any]
) -> Optional[str]:
    # triage_report()/apply_feedback() record a verdict on each individual
    # finding first, then derive a summary verdict on the entry (CONFIRMED
    # if *any* finding was confirmed, FALSE_POSITIVE only if *all* were).
    # A finding's own verdict is authoritative for that finding; the entry
    # aggregate is only a fallback for findings nothing has verdicted
    # individually — using the aggregate directly would treat a dismissed
    # finding as active just because another finding in the same file was
    # confirmed (or vice versa).
    feedback = finding.get("feedback") or {}
    if feedback.get("verdict"):
        return feedback["verdict"]
    triage = finding.get("triage") or {}
    if triage.get("verdict"):
        return triage["verdict"]
    return _effective_entry_verdict(entry)


def _partition_active_dismissed(
    results: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    dismissed = [e for e in results if _effective_entry_verdict(e) == "FALSE_POSITIVE"]
    dismissed_ids = {id(e) for e in dismissed}
    active = [e for e in results if id(e) not in dismissed_ids]
    return active, dismissed


def _highest_active_severity_at_or_above(report: Dict[str, Any], fail_on: str) -> bool:
    """True if a finding not individually dismissed meets or exceeds fail_on severity."""
    threshold = SEVERITY_RANK[fail_on]
    for entry in report.get("results", []):
        for finding in _entry_findings(entry):
            if _effective_finding_verdict(finding, entry) == "FALSE_POSITIVE":
                continue
            if SEVERITY_RANK.get(finding.get("severity", "INFO"), 9) <= threshold:
                return True
    return False


def _format_report(report: Dict[str, Any]) -> str:
    coverage = report.get("coverage", {})
    lines = [
        f"Scan: {report['project']}",
        f"Files scanned: {report.get('files_scanned', '?')}",
        f"Files with findings: {report['files_matched']}",
        f"Checks run: {coverage.get('checks_run', '?')}",
        f"Coverage confidence: {coverage.get('confidence', 'unknown')}",
        "",
    ]
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    if report["summary"]:
        lines.append(
            "Summary: "
            + ", ".join(
                f"{s}={report['summary'][s]}"
                for s in sev_order
                if s in report["summary"]
            )
        )
        lines.append("")

    if coverage.get("agents_exercised"):
        lines.append("Agents exercised: " + ", ".join(coverage["agents_exercised"]))
    if coverage.get("agents_not_applicable"):
        lines.append(
            "Agents with no matching project evidence: "
            + ", ".join(coverage["agents_not_applicable"])
        )
    if coverage.get("files_without_targeted_checks"):
        lines.append(
            f"Production code files with no specialized check: {len(coverage['files_without_targeted_checks'])} (see JSON report)"
        )
    if coverage.get("skipped_files"):
        lines.append(
            f"Skipped/unreadable files: {len(coverage['skipped_files'])} (see JSON report)"
        )
    if coverage.get("tool_errors"):
        lines.append(
            f"Detector execution errors: {coverage['tool_errors']} — this scan is incomplete"
        )
    if coverage.get("verification_gaps"):
        lines.append("Verification gaps:")
        for gap in coverage["verification_gaps"]:
            lines.append(f"  - {gap}")
    runtime_result = coverage.get("runtime_verification", {})
    if isinstance(runtime_result, dict):
        runtime_status = runtime_result.get("status")
        if runtime_status == "not_requested":
            lines.append(
                "Runtime verification: not requested (use --runtime to run the project's declared test command)"
            )
        else:
            lines.append(f"Runtime verification: {runtime_status}")
    elif runtime_result == "not_executed":
        lines.append(
            "Runtime verification: not executed (tests/typecheck/lint/build/external services are outside this static scan)"
        )
    if coverage:
        lines.append("")

    triage_summary = report.get("triage_summary")
    if triage_summary:
        lines.append(
            f"Triage: {triage_summary['confirmed']} confirmed, "
            f"{triage_summary['false_positive']} dismissed as false positives, "
            f"{triage_summary['unknown']} unverified"
        )
        lines.append("")

    def sort_key(entry):
        sevs = [
            SEVERITY_RANK.get(f.get("severity", "INFO"), 9)
            for f in _entry_findings(entry)
        ]
        return min(sevs) if sevs else 9

    # Findings triage confirmed (or that weren't triaged at all) stay front
    # and center; ones triage dismissed move to a short section at the end
    # instead of disappearing outright, so the verdict itself stays
    # auditable rather than silently swallowing the heuristic's output.
    active, dismissed = _partition_active_dismissed(report["results"])

    for entry in sorted(active, key=sort_key):
        if entry["result"].get("error"):
            lines.append(
                f"[{entry['agent']}.{entry['tool']}] {entry['file']}  ERROR: {entry['result']['error']}"
            )
            continue
        lines.append(f"[{entry['agent']}.{entry['tool']}] {entry['file']}")
        for f in _entry_findings(entry):
            sev = f.get("severity", "INFO")
            issue = f.get("issue", "")
            fix = f.get("fix", "")
            finding_id = f.get("finding_id")
            suffix = f"  ({finding_id})" if finding_id else ""
            lines.append(f"  {sev:<8} {issue}{suffix}")
            if fix:
                lines.append(f"           fix: {fix}")
            feedback = f.get("feedback")
            if feedback:
                lines.append(
                    f"           learned: {feedback['verdict']} ({feedback['source']}) — {feedback['reason']}"
                )
            finding_triage = f.get("triage")
            if finding_triage:
                lines.append(
                    f"           triage: {finding_triage['verdict']} — {finding_triage['reason']}"
                )
        triage = entry.get("triage")
        if triage and not any(f.get("triage") for f in _entry_findings(entry)):
            lines.append(f"           triage: {triage['verdict']} — {triage['reason']}")
        lines.append("")

    if dismissed:
        lines.append(
            f"── Dismissed as false positives by triage or learned feedback ({len(dismissed)}) ──"
        )
        lines.append("")
        for entry in dismissed:
            lines.append(f"[{entry['agent']}.{entry['tool']}] {entry['file']}")
            verdict = entry.get("feedback") or entry.get("triage") or {}
            source = "learned feedback" if entry.get("feedback") else "triage"
            lines.append(
                f"  {source}: {verdict.get('verdict', 'FALSE_POSITIVE')} — "
                f"{verdict.get('reason', 'No reason recorded')}"
            )
            for finding in _entry_findings(entry):
                if finding.get("finding_id"):
                    lines.append(f"  id: {finding['finding_id']}")
        lines.append("")

    return "\n".join(lines)


def _scan_input_fingerprint(
    scan_path: str, agent_filter: Optional[List[str]], options: Dict[str, Any]
) -> str:
    digest = hashlib.sha256()
    root = os.path.realpath(os.path.expanduser(scan_path))
    for path in _iter_files(root):
        try:
            stat = os.stat(path)
        except OSError:
            continue
        digest.update(os.path.relpath(path, root).encode())
        digest.update(str(stat.st_size).encode())
        digest.update(str(stat.st_mtime_ns).encode())
    digest.update(
        json.dumps(
            {"agents": agent_filter, **options}, sort_keys=True, default=str
        ).encode()
    )
    return digest.hexdigest()[:24]


def cmd_scan(args: argparse.Namespace) -> None:
    agent_filter = [a.strip() for a in args.agents.split(",")] if args.agents else None
    if agent_filter:
        unknown = sorted(set(agent_filter) - set(AGENTS))
        if unknown:
            raise SystemExit(
                f"Unknown scan agent(s): {', '.join(unknown)}. Available: {', '.join(sorted(AGENTS))}"
            )
    scan_path = args.path_flag or args.path or "."
    runtime_command = (
        shlex.split(args.runtime_command) if args.runtime_command else None
    )
    scan_id = (
        args.workflow_id
        or hashlib.sha256(os.path.realpath(scan_path).encode()).hexdigest()[:16]
    )
    from agents.streaming import (
        get_default_bus,
        scan_completed_event,
        scan_started_event,
    )

    bus = get_default_bus()
    bus.publish_sync(scan_id, scan_started_event(scan_id, scan_path, 0))

    scan_kwargs = {
        "runtime": args.runtime,
        "runtime_command": runtime_command,
        "runtime_timeout": args.runtime_timeout,
        "knowledge_graph": args.knowledge_graph,
    }
    report = None
    durable_status = "not_requested"
    durability_db = None
    if args.durable_db:
        from agents.durability import DurabilityDB

        durability_db = DurabilityDB(path=os.path.expanduser(args.durable_db))
        fingerprint = _scan_input_fingerprint(scan_path, agent_filter, scan_kwargs)
        step_id = f"scan:{fingerprint}"
        existing = durability_db.get_step(step_id, scan_id)
        if existing and existing["status"] == "completed":
            report = existing["outputs"]
            durable_status = "resumed"
        else:
            durability_db.upsert_step(
                step_id=step_id,
                workflow_id=scan_id,
                status="running",
                inputs=scan_kwargs,
                started_at=time.time(),
            )

    if report is None:
        report = _run_scan(scan_path, agent_filter, **scan_kwargs)
        if durability_db:
            durability_db.upsert_step(
                step_id=step_id,
                workflow_id=scan_id,
                status="completed",
                inputs=scan_kwargs,
                outputs=report,
                completed_at=time.time(),
            )
            durable_status = "checkpointed"
    report.setdefault("coverage", {})["durability"] = durable_status

    triage_on = args.triage
    if triage_on is None:
        # Auto-detect: only turn on when a key is actually present, so the
        # "no API key needed" promise still holds for anyone who hasn't set
        # one up — and holds automatically wherever one has, with no extra
        # flag to remember when wiring this into a new project.
        triage_on = bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("OPENAI_API_KEY"))

    if triage_on and report["results"]:
        provider = args.triage_provider or (
            "anthropic" if os.getenv("ANTHROPIC_API_KEY") else "openai"
        )
        try:
            from agents.triage import triage_report

            report = triage_report(report, provider=provider, model=args.triage_model)
        except Exception as exc:
            coverage = report.get("coverage", {})
            coverage["confidence"] = "incomplete"
            coverage["triage_error"] = f"{type(exc).__name__}: {exc}"
            coverage.setdefault("verification_gaps", []).append(
                "LLM triage failed; findings remain heuristic and unverified."
            )
            print(
                f"Triage failed ({type(exc).__name__}: {exc}); keeping heuristic findings.",
                file=sys.stderr,
            )
    elif triage_on:
        report["triage_summary"] = {"confirmed": 0, "false_positive": 0, "unknown": 0}
        report.get("coverage", {})["triage"] = "not_needed"
    else:
        coverage = report.get("coverage", {})
        coverage["triage"] = "disabled" if args.triage is False else "no_api_key"
        if (
            report["results"]
            and coverage.get("confidence") == "static-plus-triage-pending"
        ):
            coverage["confidence"] = "static-findings-untriaged"

    attach_finding_ids(report)
    if args.record:
        try:
            with EvolutionStore(args.db) as store:
                store.apply_feedback(report)
                scan_id = store.record_scan(report, detector_version=__version__)
            report["evolution"]["recorded"] = True
            report["evolution"]["scan_id"] = scan_id
        except (OSError, sqlite3.Error) as exc:
            report.setdefault("evolution", {})["recorded"] = False
            report["evolution"]["error"] = f"{type(exc).__name__}: {exc}"
            print(f"Evolution history could not be recorded: {exc}", file=sys.stderr)
    else:
        report.setdefault("evolution", {})["recorded"] = False

    print(_format_report(report))
    if report.get("evolution", {}).get("recorded"):
        print(
            f"Evolution: recorded as {report['evolution']['scan_id']} "
            f"({report['evolution'].get('learned_verdicts_applied', 0)} learned verdicts applied)"
        )
    if args.out:
        with open(os.path.expanduser(args.out), "w") as fh:
            json.dump(report, fh, indent=2, default=str)
        print(f"\nFull JSON report written to {args.out}")

    total_findings = sum(report.get("summary", {}).values())
    bus.publish_sync(scan_id, scan_completed_event(scan_id, total_findings))
    if durability_db:
        durability_db.close()

    if args.fail_on != "never" and _highest_active_severity_at_or_above(
        report, args.fail_on
    ):
        raise SystemExit(1)


RULE_TRUST_FILE = "rule_trust.json"
# Below this confirmed-precision, a rule's findings demote to INFO until the
# rule is fixed. Chosen from lived data: session 12 found two of five policy
# rules wrong, and the config_audit first pass had seven false secrets — a
# rule that is wrong more than half the time it is judged costs more
# attention than it saves.
TRUST_THRESHOLD = 0.5
# Precision over fewer verdicts than this is noise, not a measurement.
TRUST_MIN_VERDICTS = 5


def _trust_path() -> str:
    import os as _os

    root = _os.environ.get("AGENTS_STATE_DIR") or _os.path.join(
        _os.path.expanduser("~"), ".local", "state", "rushingtech-agents"
    )
    return _os.path.join(root, RULE_TRUST_FILE)


def load_rule_trust() -> Dict[str, Any]:
    try:
        with open(_trust_path()) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def rule_precision(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Per-rule confirmed precision from recorded verdicts.

    The scanner does not rewrite its own detectors (evolution.py's opening
    line); this is the measurement that decides which detectors still deserve
    their severity. Only rules with enough verdicts to mean something are
    scored — precision over three data points is a coin toss with a decimal.
    """
    # Count each *finding* once, not once per scan that recorded it.
    #
    # The obvious join — feedback JOIN findings ON finding_id — multiplies
    # every verdict by the number of scans the finding appears in, because
    # findings carries one row per (finding, scan). Two real verdicts read
    # as twelve after six rescans, which is enough to push a rule past the
    # "scored" threshold and demote it on a single human opinion. Caught by
    # noticing a rule reported 12 verdicts while the feedback table held 2.
    #
    # Multiple verdicts on one finding resolve the way evolution.py resolves
    # them: any CONFIRMED wins, since a human confirming something once
    # settles it regardless of earlier dismissals.
    with EvolutionStore(db_path) as store:
        rows = store.connection.execute("""
            WITH resolved AS (
                SELECT finding_id,
                       MAX(CASE WHEN verdict = 'CONFIRMED' THEN 1 ELSE 0 END) AS confirmed
                FROM feedback
                GROUP BY finding_id
            ),
            rule_of AS (
                SELECT finding_id, MIN(agent) AS agent, MIN(tool) AS tool
                FROM findings
                GROUP BY finding_id
            )
            SELECT r.agent AS agent, r.tool AS tool,
                   SUM(v.confirmed) AS confirmed,
                   SUM(1 - v.confirmed) AS false_positive
            FROM resolved v
            JOIN rule_of r ON r.finding_id = v.finding_id
            GROUP BY r.agent, r.tool
            """).fetchall()
    by_rule: Dict[str, Dict[str, int]] = {}
    for r in rows:
        by_rule[f"{r['agent']}.{r['tool']}"] = {
            "CONFIRMED": r["confirmed"] or 0,
            "FALSE_POSITIVE": r["false_positive"] or 0,
        }
    out = []
    for rule, counts in sorted(by_rule.items()):
        total = counts["CONFIRMED"] + counts["FALSE_POSITIVE"]
        out.append(
            {
                "rule": rule,
                "confirmed": counts["CONFIRMED"],
                "false_positive": counts["FALSE_POSITIVE"],
                "verdicts": total,
                "precision": counts["CONFIRMED"] / total if total else None,
                "scored": total >= TRUST_MIN_VERDICTS,
            }
        )
    return out


def cmd_fix(args: argparse.Namespace) -> None:
    """Apply the mechanical fixes. Dry-run is the default, on purpose: this
    edits workflow files and committed config, and a fixer you cannot preview
    is a fixer you have to trust blindly."""
    root = args.path or "."
    kinds = {k.strip() for k in args.kinds.split(",")} if args.kinds else None

    result = autofix.plan(root, apply=args.apply, kinds=kinds)

    if not result.changes:
        print("nothing to fix" + ("" if args.apply else " (dry run)"))
    else:
        verb = "fixed" if args.apply else "would fix"
        for change in result.changes:
            print(f"  [{change.kind}] {change.path}: {change.detail}")
        totals = ", ".join(f"{n} {k}" for k, n in sorted(result.by_kind().items()))
        print(f"\n{verb}: {totals}")

    if result.unresolved:
        # A tag whose SHA could not be resolved is left exactly as it was.
        # Rewriting it to a guess would break the workflow while looking like
        # a security improvement.
        print(
            f"\ncould not resolve {len(result.unresolved)} action ref(s) — left unchanged:",
            file=sys.stderr,
        )
        for item in result.unresolved[:10]:
            print(f"  {item}", file=sys.stderr)

    if args.apply:
        problems = autofix.validate_workflows(root)
        if problems:
            # A fixer that emits invalid YAML has broken CI in the name of
            # securing it. Say so loudly; the edits are already on disk.
            print(
                "\n❌ workflow files no longer parse after fixing — revert and report:",
                file=sys.stderr,
            )
            for problem in problems:
                print(f"  {problem}", file=sys.stderr)
            raise SystemExit(1)
        print("workflow YAML re-validated OK")
    else:
        print("\n(dry run — nothing written. Re-run with --apply)")


def cmd_precision(args: argparse.Namespace) -> None:
    rows = rule_precision(args.db)
    if not rows:
        print(
            "No verdicts recorded yet. Verdicts come from `agents feedback`, "
            "the MCP's record(kind='verdict'), or scan-time triage "
            "(needs ANTHROPIC_API_KEY)."
        )
        return
    demoted = {}
    for r in rows:
        flag = ""
        if (
            r["scored"]
            and r["precision"] is not None
            and r["precision"] < TRUST_THRESHOLD
        ):
            flag = "  → DEMOTE to INFO"
            demoted[r["rule"]] = round(r["precision"], 3)
        p = f"{r['precision']:.0%}" if r["precision"] is not None else "—"
        note = "" if r["scored"] else f"  (only {r['verdicts']} verdicts — not scored)"
        print(
            f"{p:>5}  {r['rule']:<44} {r['confirmed']}✓ {r['false_positive']}✗{note}{flag}"
        )
    if args.write_trust:
        path = _trust_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            json.dump({"demoted": demoted}, fh, indent=2)
        print(
            f"\nwrote {path} — {len(demoted)} rule(s) demoted. Scans now tag "
            "their findings INFO until precision recovers or the file is removed."
        )


def cmd_feedback(args: argparse.Namespace) -> None:
    try:
        with EvolutionStore(args.db) as store:
            result = store.add_feedback(
                args.finding_id, args.verdict, args.reason or ""
            )
    except KeyError as exc:
        raise SystemExit(str(exc)) from exc
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    print(
        f"Recorded {result['verdict']} for {result['finding_id']}\n"
        f"Detector: {result['detector']}\n"
        f"File: {result['file']}"
    )


def cmd_history(args: argparse.Namespace) -> None:
    with EvolutionStore(args.db) as store:
        runs = store.recent_runs(project=args.project, limit=args.limit)
    if not runs:
        print("No recorded scans.")
        return
    for run in runs:
        print(
            f"{run['scan_id']}  {run['created_at']}  v{run['detector_version']}  "
            f"findings={run['findings']}  {run['project_path']}"
        )


def cmd_eval(args: argparse.Namespace) -> None:
    with EvolutionStore(args.db) as store:
        evaluation = store.evaluate(project=args.project)
    print(json.dumps(evaluation, indent=2))


def cmd_luau_scan(args: argparse.Namespace) -> None:
    """Run the deterministic Luau checks over a repository.

    Separate from `run` because it needs no provider, no key and no network,
    which is the whole point: it belongs in a pre-commit hook or a CI step
    where an agent invocation would be too slow and too expensive to justify.
    """
    from agents.luau_static import analyze_repository

    report = analyze_repository(args.root, args.rules)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Scanned {report['files_scanned']} Luau files in {report['root']}")
        counts = report["by_severity"]
        print(
            f"  HIGH {counts['HIGH']}   MEDIUM {counts['MEDIUM']}   LOW {counts['LOW']}"
        )
        if not report["findings"]:
            print("\nNo findings.")
        for finding in report["findings"]:
            print(f"\n[{finding['severity']}] {finding['rule']}")
            print(f"  {finding['file']}:{finding['line']}")
            print(f"  {finding['issue']}")
            print(f"  fix: {finding['fix']}")

    if args.fail_on != "never":
        threshold = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[args.fail_on]
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        if any(order.get(f["severity"], 3) <= threshold for f in report["findings"]):
            raise SystemExit(1)


def cmd_android_audit(args: argparse.Namespace) -> None:
    """Check a Unity game's Android release inputs before a Play upload.

    Offline and keyless like luau-scan, so a release script can run it right
    before building and refuse to go on when it fails. Exit codes: 0 ready,
    1 a finding at or above --fail-on, 2 bad input.
    """
    from agents.android_release import (
        DEFAULT_MIN_TARGET_SDK,
        audit_android_release,
        collect_unity_project,
        is_aab,
        sha256_of,
    )

    def bad_input(message: str) -> None:
        print(f"android-audit: {message}", file=sys.stderr)
        raise SystemExit(2)

    inputs = collect_unity_project(args.root)
    if not inputs["_settings_found"]:
        bad_input(
            f"{args.root}: no ProjectSettings/ProjectSettings.asset (not a Unity project)"
        )
    try:
        codes = [
            int(c) for c in (args.play_version_codes or "").split(",") if c.strip()
        ]
    except ValueError:
        bad_input(
            f"--play-version-codes must be comma-separated numbers: {args.play_version_codes!r}"
        )

    check_bundle = bool(args.check_bundle or args.bundle)
    stamp_path = args.bundle or inputs["_bundle_path"]
    bundle_meta, bundle_sha = "", ""
    bundle_found = None
    bundle_valid = None
    if check_bundle and stamp_path:
        try:
            with open(stamp_path, encoding="utf-8") as fh:
                bundle_meta = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            bad_input(f"can't read the bundle stamp {stamp_path}: {exc}")
        aab = stamp_path[: -len(".json")] if stamp_path.endswith(".json") else ""
        bundle_found = bool(aab) and os.path.isfile(aab)
        if bundle_found:
            bundle_valid = is_aab(aab)
            try:
                bundle_sha = sha256_of(aab)
            except OSError as exc:
                bad_input(f"can't read the bundle {aab}: {exc}")

    report = audit_android_release(
        inputs["project_settings"],
        android_manifest=inputs["android_manifest"],
        games_ids_xml=inputs["games_ids_xml"],
        games_json=inputs["games_json"],
        source_code=inputs["source_code"],
        bundle_meta=bundle_meta,
        play_version_codes=codes,
        expected_commit=args.expected_commit or "",
        min_target_sdk=args.min_target_sdk or DEFAULT_MIN_TARGET_SDK,
        bundle_sha256=bundle_sha,
        check_bundle=check_bundle,
        bundle_file_found=bundle_found,
        bundle_is_aab=bundle_valid,
    )
    report["bundle"] = stamp_path if check_bundle else None
    if check_bundle and bundle_found and bundle_valid:
        # The built bundle itself: its merged manifest is what ships.
        from agents.artifact_audit import audit_aab

        try:
            stamped = json.loads(bundle_meta).get("versionCode")
        except (ValueError, AttributeError):
            stamped = None
        built = audit_aab(
            aab,
            expected_package=report.get("package") or "",
            expected_version_code=stamped if isinstance(stamped, int) else None,
            play_version_codes=codes,
            min_target_sdk=args.min_target_sdk or DEFAULT_MIN_TARGET_SDK,
        )
        report["artifact"] = {k: v for k, v in built.items() if k != "findings"}
        report["findings"] += built["findings"]
        for f in built["findings"]:
            report["by_severity"][f["severity"]] = (
                report["by_severity"].get(f["severity"], 0) + 1
            )

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    threshold = order.get(args.fail_on, -1)
    blocking = [
        f for f in report["findings"] if order.get(f["severity"], 9) <= threshold
    ]
    # One gate for JSON consumers: "ready" follows --fail-on, like the exit code.
    report["fail_on"] = args.fail_on
    report["ready"] = not blocking

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Android release audit: {report['package'] or '(no package)'} in {args.root}"
        )
        counts = report["by_severity"]
        print("  " + "   ".join(f"{k} {v}" for k, v in counts.items()))
        if not report["findings"]:
            print("\nNo findings.")
        for finding in report["findings"]:
            print(f"\n[{finding['severity']}] {finding['rule']}")
            print(f"  {finding['file']}")
            print(f"  {finding['issue']}")
            print(f"  fix: {finding['fix']}")
        verdict = "READY" if not blocking else "NOT READY"
        print(f"\n{verdict} (fail-on {args.fail_on})")

    if blocking:
        raise SystemExit(1)


def cmd_artifact_audit(args: argparse.Namespace) -> None:
    """Check a built artifact (.aab, .ipa, or a zipped Xcode export) before it
    is uploaded. Exit codes: 0 passes, 1 a finding at or above --fail-on,
    2 bad input."""
    from agents.artifact_audit import audit_artifact

    if not os.path.isfile(args.path):
        print(f"artifact-audit: no such file {args.path}", file=sys.stderr)
        raise SystemExit(2)
    try:
        codes = [
            int(c) for c in (args.play_version_codes or "").split(",") if c.strip()
        ]
    except ValueError:
        print("artifact-audit: --play-version-codes must be numbers", file=sys.stderr)
        raise SystemExit(2)
    expected: Dict[str, Any] = {
        "expected_package": args.package or "",
        "play_version_codes": codes,
        "expected_bundle_id": args.bundle_id or "",
        "expected_version": args.version or "",
        "expected_build": args.build or "",
    }
    if args.version_code is not None:
        expected["expected_version_code"] = args.version_code
    if args.min_target_sdk:
        expected["min_target_sdk"] = args.min_target_sdk
    report = audit_artifact(args.path, **expected)
    _print_gate(report, args, f"Artifact audit: {args.path}")


def _print_gate(report: Dict[str, Any], args: argparse.Namespace, title: str) -> None:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    threshold = order.get(args.fail_on, -1)
    blocking = [
        f for f in report["findings"] if order.get(f["severity"], 9) <= threshold
    ]
    report["fail_on"] = args.fail_on
    report["ready"] = not blocking
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(title)
        print("  " + "   ".join(f"{k} {v}" for k, v in report["by_severity"].items()))
        if not report["findings"]:
            print("\nNo findings.")
        for finding in report["findings"]:
            print(f"\n[{finding['severity']}] {finding['rule']}")
            print(f"  {finding['file']}")
            print(f"  {finding['issue']}")
            print(f"  fix: {finding['fix']}")
        print(f"\n{'READY' if not blocking else 'NOT READY'} (fail-on {args.fail_on})")
    if blocking:
        raise SystemExit(1)


def cmd_scaffold_figma(args: argparse.Namespace) -> None:
    agent = FigmaScaffoldAgent()
    if args.figma_json:
        with open(args.figma_json, encoding="utf-8") as fh:
            extracted = agent._extract_design_tokens(fh.read())
        if extracted.get("error"):
            raise SystemExit(extracted["error"])
        result = agent._scaffold_from_tokens(
            extracted["tokens"], args.app_name, args.payment_model
        )
    else:
        result = agent._scaffold_default_app(args.app_name, args.payment_model)

    output = os.path.realpath(os.path.expanduser(args.output))
    if os.path.exists(output) and os.listdir(output) and not args.force:
        raise SystemExit(
            f"Output directory is not empty: {output} (use --force to write generated files)"
        )
    for relative, content in result["files"].items():
        destination = os.path.realpath(os.path.join(output, relative))
        if os.path.commonpath([output, destination]) != output:
            raise SystemExit(f"Generated path escapes output directory: {relative}")
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        with open(destination, "w", encoding="utf-8") as fh:
            fh.write(content)
    print(f"Generated {len(result['files'])} files in {output}")


def cmd_serve(args: argparse.Namespace) -> None:
    """Run the hosted service: dashboard + GitHub webhook receiver + /health."""
    try:
        from agents.server import serve
    except ImportError as exc:
        raise SystemExit(
            f"{exc}\nThe hosted service needs the web extra: "
            "pip install 'rushingtech-agents[web]'"
        ) from exc

    serve(host=args.host, port=args.port, db_path=args.db, threads=args.threads)


def fetch_remote_findings(
    url: str, token: str, project: Optional[str] = None, limit: int = 200
) -> List[Dict[str, Any]]:
    """Pull findings from a hosted dashboard (`agents serve`) over its API."""
    import urllib.parse
    import urllib.request

    query = {"limit": str(limit)}
    if project:
        query["project"] = project
    endpoint = url.rstrip("/") + "/api/findings?" + urllib.parse.urlencode(query)
    request = urllib.request.Request(
        endpoint,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            # Cloudflare's browser check rejects the default urllib agent.
            "User-Agent": f"rushingtech-agents/{__version__}",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.loads(response.read().decode("utf-8", errors="replace"))
    return list(payload.get("findings", []))


def cmd_remote_findings(args: argparse.Namespace) -> None:
    """Print findings recorded on the hosted dashboard, as Markdown or JSON."""
    from agents.web import findings_markdown

    token = args.token or os.environ.get("AGENTS_DASHBOARD_TOKEN", "")
    if not token:
        raise SystemExit(
            "A token is required: --token or AGENTS_DASHBOARD_TOKEN (the service's "
            "DASHBOARD_TOKEN)."
        )
    try:
        findings = fetch_remote_findings(
            args.url, token, project=args.project, limit=args.limit
        )
    except OSError as exc:
        raise SystemExit(f"Could not reach {args.url}: {exc}") from exc
    include_dismissed = getattr(args, "include_dismissed", False)
    if args.json:
        if not include_dismissed:
            findings = [f for f in findings if f.get("verdict") != "FALSE_POSITIVE"]
        print(json.dumps(findings, indent=2))
        return
    print(findings_markdown(findings, include_dismissed=include_dismissed))


def cmd_remote_feedback(args: argparse.Namespace) -> None:
    """Record a verdict on the hosted dashboard (POST /api/feedback)."""
    import urllib.error
    import urllib.request

    token = args.token or os.environ.get("AGENTS_DASHBOARD_TOKEN", "")
    if not token:
        raise SystemExit("A token is required: --token or AGENTS_DASHBOARD_TOKEN.")
    body = json.dumps(
        {"finding_id": args.finding_id, "verdict": args.verdict, "reason": args.reason}
    ).encode()
    request = urllib.request.Request(
        args.url.rstrip("/") + "/api/feedback",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": f"rushingtech-agents/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            result = json.loads(response.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise SystemExit(f"{exc.code}: {detail}") from exc
    except OSError as exc:
        raise SystemExit(f"Could not reach {args.url}: {exc}") from exc
    print(
        f"{result['verdict']} {result['finding_id']} ({result['detector']} on "
        f"{result['file']})"
    )


def cmd_prospect_report(args: argparse.Namespace) -> None:
    """Delegate to agents.prospect_report's own argument parser."""
    from agents.prospect_report import main as prospect_main

    sys.argv = ["agents prospect-report", *args.prospect_args]
    raise SystemExit(prospect_main())


def cmd_review(args: argparse.Namespace) -> None:
    """Review a pull request with the graph-indexed reviewer swarm."""
    from agents.pr_review import ReviewMemory, run_review

    if args.diff == "-":
        diff = sys.stdin.read()
    elif args.diff:
        with open(os.path.expanduser(args.diff), "r", encoding="utf-8") as handle:
            diff = handle.read()
    else:
        diff = None

    overrides: Dict[str, Any] = {}
    if args.strictness:
        overrides["strictness"] = args.strictness
    if args.comment_types:
        overrides["commentTypes"] = [
            item.strip() for item in args.comment_types.split(",") if item.strip()
        ]

    pull_request: Dict[str, Any] = {}
    if args.pr_json:
        with open(os.path.expanduser(args.pr_json), "r", encoding="utf-8") as handle:
            pull_request = json.load(handle)

    memory = None
    if not args.no_memory:
        try:
            memory = ReviewMemory()
        except Exception:
            memory = None

    try:
        report = run_review(
            repo_path=args.path,
            diff=diff,
            base=args.base,
            head=args.head,
            overrides=overrides or None,
            pull_request=pull_request,
            use_graph=not args.no_graph,
            memory=memory,
        )
    finally:
        if memory is not None:
            memory.close()

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(report["markdown"])

    if args.fail_on and report.get("reviewed"):
        from agents.pr_review import SEVERITIES

        threshold = SEVERITIES.index(args.fail_on)
        blocking = [
            item
            for item in report["findings"]
            if SEVERITIES.index(item["severity"]) <= threshold
        ]
        if blocking:
            print(
                f"\n{len(blocking)} finding(s) at or above {args.fail_on} — failing.",
                file=sys.stderr,
            )
            raise SystemExit(1)


def cmd_review_feedback(args: argparse.Namespace) -> None:
    """Teach the reviewer which comment categories are worth surfacing."""
    from agents.pr_review import ReviewMemory

    project = os.path.realpath(os.path.expanduser(args.path))
    with ReviewMemory() as memory:
        recorded = memory.record(
            project, {"category": args.category, "title": args.note}, args.verdict
        )
        recorded["tallies"] = memory.tallies(project)
        recorded["suppressed_categories"] = sorted(
            memory.suppressed_categories(project)
        )
    print(json.dumps(recorded, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m agents.cli", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all agents and their tools").set_defaults(
        func=cmd_list
    )

    p_review = sub.add_parser(
        "review",
        help="Review a pull request with the graph-indexed reviewer swarm",
    )
    p_review.add_argument(
        "--path", default=".", help="Repository checkout to review against"
    )
    p_review.add_argument(
        "--diff",
        help="Unified diff file to review, or '-' to read from stdin. "
        "Omit to diff with git.",
    )
    p_review.add_argument(
        "--base", default="HEAD~1", help="Base revision when diffing with git"
    )
    p_review.add_argument(
        "--head", default="HEAD", help="Head revision when diffing with git"
    )
    p_review.add_argument(
        "--strictness",
        type=int,
        choices=[1, 2, 3],
        help="1 verbose, 2 balanced, 3 critical only (overrides greptile.json)",
    )
    p_review.add_argument(
        "--comment-types",
        help="Comma-separated subset of logic,syntax,style to surface",
    )
    p_review.add_argument(
        "--pr-json", help="JSON file of PR metadata for scope filters"
    )
    p_review.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_review.add_argument(
        "--fail-on",
        choices=["P0", "P1", "P2"],
        help="Exit non-zero when a finding at or above this severity is found",
    )
    p_review.add_argument(
        "--no-graph",
        action="store_true",
        help="Skip codebase indexing and review the diff alone",
    )
    p_review.add_argument(
        "--no-memory",
        action="store_true",
        help="Ignore learned suppressions for this run",
    )
    p_review.set_defaults(func=cmd_review)

    p_rf = sub.add_parser(
        "review-feedback",
        help="Record a reaction to a review comment so the reviewer learns",
    )
    p_rf.add_argument("category", help="Finding category, e.g. convention:raw_sql")
    p_rf.add_argument("verdict", choices=["upvote", "downvote", "addressed", "ignored"])
    p_rf.add_argument("--path", default=".", help="Repository the comment was on")
    p_rf.add_argument("--note", default="", help="Optional note for the record")
    p_rf.set_defaults(func=cmd_review_feedback)

    p_luau = sub.add_parser(
        "luau-scan",
        help="Deterministic Luau/Rojo static analysis of a repository (no API key required)",
    )
    p_luau.add_argument(
        "root", nargs="?", default=".", help="Repository root (default: cwd)"
    )
    p_luau.add_argument("--rules", nargs="*", help="Only run these rules")
    p_luau.add_argument("--json", action="store_true", help="Emit raw JSON")
    p_luau.add_argument(
        "--fail-on",
        choices=["HIGH", "MEDIUM", "LOW", "never"],
        default="HIGH",
        help="Exit non-zero when a finding at or above this severity exists (default: HIGH)",
    )
    p_luau.set_defaults(func=cmd_luau_scan)

    p_android = sub.add_parser(
        "android-audit",
        help="Check a Unity game's Android release inputs before a Play upload (no API key required)",
    )
    p_android.add_argument(
        "root", nargs="?", default=".", help="Unity project root (default: cwd)"
    )
    p_android.add_argument(
        "--play-version-codes",
        help="Comma-separated version codes Play already has (from `play-publish status`)",
    )
    p_android.add_argument(
        "--expected-commit", help="The commit being released; the bundle must match it"
    )
    p_android.add_argument(
        "--bundle", help="The bundle's stamp JSON (default: android/*.aab.json)"
    )
    p_android.add_argument(
        "--check-bundle",
        action="store_true",
        help="Also check the bundle stamp (run after building, before uploading)",
    )
    p_android.add_argument("--min-target-sdk", type=int, help="Play's target-API floor")
    p_android.add_argument("--json", action="store_true", help="Emit raw JSON")
    p_android.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "never"],
        default="HIGH",
        help="Exit non-zero when a finding at or above this severity exists (default: HIGH)",
    )
    p_android.set_defaults(func=cmd_android_audit)

    p_artifact = sub.add_parser(
        "artifact-audit",
        help="Check a built .aab / .ipa / zipped Xcode export before uploading (no API key required)",
    )
    p_artifact.add_argument("path", help="The artifact")
    p_artifact.add_argument("--package", help="Expected Android package")
    p_artifact.add_argument(
        "--version-code", type=int, help="Expected Android versionCode"
    )
    p_artifact.add_argument(
        "--play-version-codes", help="Comma-separated codes Play already has"
    )
    p_artifact.add_argument(
        "--min-target-sdk", type=int, help="Play's target-API floor"
    )
    p_artifact.add_argument("--bundle-id", help="Expected iOS bundle id")
    p_artifact.add_argument("--version", help="Expected iOS marketing version")
    p_artifact.add_argument("--build", help="Expected iOS build number")
    p_artifact.add_argument("--json", action="store_true", help="Emit raw JSON")
    p_artifact.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "never"],
        default="HIGH",
    )
    p_artifact.set_defaults(func=cmd_artifact_audit)

    p_run = sub.add_parser("run", help="Invoke a single tool handler directly")
    p_run.add_argument("agent", choices=sorted(AGENTS))
    p_run.add_argument("tool")
    p_run.add_argument(
        "--arg", action="append", help="key=value literal argument (repeatable)"
    )
    p_run.add_argument(
        "--file",
        action="append",
        help="key=path — read file contents into this argument (repeatable)",
    )
    p_run.add_argument(
        "--repo",
        action="append",
        metavar="KEY=PATH",
        help="key=path — collect a repository into this argument as a "
        "{path: content} map, for repository-wide tools (docs_drift, fleet_policy)",
    )
    p_run.add_argument("--stdin", help="argument name to fill from stdin")
    p_run.set_defaults(func=cmd_run)
    p_figma = sub.add_parser(
        "scaffold-app-from-figma",
        help="Generate an Expo app and Railway backend from Figma JSON",
    )
    p_figma.add_argument("--app-name", required=True)
    p_figma.add_argument("--output", required=True)
    p_figma.add_argument(
        "--figma-json", help="Path to an exported Figma API JSON response"
    )
    p_figma.add_argument(
        "--payment-model",
        choices=["subscription", "one_time", "freemium"],
        default="subscription",
    )
    p_figma.add_argument(
        "--force", action="store_true", help="Allow writing into a non-empty directory"
    )
    p_figma.set_defaults(func=cmd_scaffold_figma)
    p_fix = sub.add_parser(
        "fix",
        help="Apply mechanical fixes (pin actions, scope workflow tokens, document env vars, harden compose)",
    )
    p_fix.add_argument("path", nargs="?", help="Repository root (default: .)")
    p_fix.add_argument(
        "--apply", action="store_true", help="write the changes (default: dry run)"
    )
    p_fix.add_argument(
        "--kinds",
        help="comma-separated subset: pin-actions, workflow-permissions, "
        "env-example, compose",
    )
    p_fix.set_defaults(func=cmd_fix)

    p_precision = sub.add_parser(
        "precision",
        help="Per-rule precision from recorded verdicts; --write-trust demotes low-precision rules to INFO",
    )
    p_precision.add_argument(
        "--db", help="Path to evolution.db (default: standard location)"
    )
    p_precision.add_argument(
        "--write-trust",
        action="store_true",
        help="write the demotion map scans consult",
    )
    p_precision.set_defaults(func=cmd_precision)

    p_scan = sub.add_parser(
        "scan", help="Auto-discover relevant files in a project and run matching checks"
    )
    p_scan.add_argument(
        "path", nargs="?", help="Project root to scan (positional form)"
    )
    p_scan.add_argument(
        "--path", dest="path_flag", help="Project root to scan (flag form)"
    )
    p_scan.add_argument(
        "--agents", help="Comma-separated agent keys to restrict the scan to"
    )
    p_scan.add_argument("--out", help="Write the full JSON report to this path")
    p_scan.add_argument(
        "--knowledge-graph",
        action="store_true",
        help="Build and report the cross-file symbol/import/call graph",
    )
    p_scan.add_argument(
        "--durable-db",
        help="SQLite checkpoint database; unchanged scans with the same workflow ID resume instantly",
    )
    p_scan.add_argument(
        "--workflow-id",
        help="Stable durable/streaming scan ID (default: hash of project path)",
    )
    p_scan.add_argument(
        "--triage",
        dest="triage",
        action="store_true",
        default=None,
        help="Force LLM triage of findings on (requires ANTHROPIC_API_KEY or OPENAI_API_KEY). "
        "On by default when one of those is set.",
    )
    p_scan.add_argument(
        "--no-triage",
        dest="triage",
        action="store_false",
        help="Force triage off, even if an API key is present in the environment.",
    )
    p_scan.add_argument(
        "--triage-provider",
        choices=["anthropic", "openai"],
        help="Provider for triage (default: auto-detect from env)",
    )
    p_scan.add_argument("--triage-model", help="Override the default triage model")
    p_scan.add_argument(
        "--runtime",
        action="store_true",
        help="Opt in to runtime verification; runs the project's test script or --runtime-command",
    )
    p_scan.add_argument(
        "--runtime-command",
        help="Explicit runtime command for --runtime (parsed without a shell; example: 'npm test')",
    )
    p_scan.add_argument(
        "--runtime-timeout",
        type=int,
        default=120,
        help="Runtime verification timeout in seconds (default: %(default)s)",
    )
    p_scan.add_argument(
        "--db",
        default=default_database_path(),
        help="Evolution SQLite database (default: %(default)s or AGENTS_EVOLUTION_DB)",
    )
    p_scan.add_argument(
        "--no-record",
        dest="record",
        action="store_false",
        default=True,
        help="Do not record this scan or apply learned feedback",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "never"],
        default="never",
        help="Exit non-zero if an active (non-dismissed) finding at or above this severity "
        "is present. Default: never (report-only — this scan does not gate anything "
        "until you opt in). Findings triage or learned feedback dismissed as false "
        "positives are excluded from this check.",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_feedback = sub.add_parser(
        "feedback", help="Confirm or dismiss a recorded finding"
    )
    p_feedback.add_argument("finding_id", help="Stable agf_* ID printed by scan")
    p_feedback.add_argument("verdict", choices=["confirm", "dismiss"])
    p_feedback.add_argument(
        "--reason", required=True, help="Why this verdict is correct"
    )
    p_feedback.add_argument("--db", default=default_database_path())
    p_feedback.set_defaults(func=cmd_feedback)

    p_history = sub.add_parser("history", help="Show recently recorded scans")
    p_history.add_argument("--project", help="Only show scans for this project path")
    p_history.add_argument("--limit", type=int, default=10)
    p_history.add_argument("--db", default=default_database_path())
    p_history.set_defaults(func=cmd_history)

    p_eval = sub.add_parser(
        "eval", help="Measure confirmed findings, false positives, and triage agreement"
    )
    p_eval.add_argument("--project", help="Only evaluate one project path")
    p_eval.add_argument("--db", default=default_database_path())
    p_eval.set_defaults(func=cmd_eval)

    p_serve = sub.add_parser(
        "serve",
        help="Run the hosted service: dashboard, GitHub webhook receiver, /health (needs the [web] extra)",
    )
    p_serve.add_argument(
        "--host",
        default=os.environ.get("HOST", "0.0.0.0"),
        help="Bind host (default: $HOST or 0.0.0.0)",
    )
    p_serve.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "8000")),
        help="Bind port (default: $PORT or 8000)",
    )
    p_serve.add_argument(
        "--db", default=None, help="Path to evolution.db (default: $AGENTS_DB or XDG)"
    )
    p_serve.add_argument("--threads", type=int, default=8)
    p_serve.set_defaults(func=cmd_serve)

    p_remote = sub.add_parser(
        "remote-findings",
        help="Pull findings from a hosted dashboard (agents serve) as Markdown or JSON",
    )
    p_remote.add_argument(
        "--url",
        default=os.environ.get(
            "AGENTS_DASHBOARD_URL", "https://agents.rushingtechnologies.com"
        ),
        help="Dashboard base URL (default: $AGENTS_DASHBOARD_URL)",
    )
    p_remote.add_argument(
        "--token", help="Bearer token (default: $AGENTS_DASHBOARD_TOKEN)"
    )
    p_remote.add_argument(
        "--project", help="Only one repository, as owner/name (or a local path)"
    )
    p_remote.add_argument("--limit", type=int, default=200)
    p_remote.add_argument("--json", action="store_true", help="Raw JSON instead")
    p_remote.add_argument(
        "--include-dismissed",
        action="store_true",
        help="Also list findings already dismissed as false positives",
    )
    p_remote.set_defaults(func=cmd_remote_findings)

    p_rfb = sub.add_parser(
        "remote-feedback",
        help="Confirm or dismiss a finding on a hosted dashboard (agents serve)",
    )
    p_rfb.add_argument("finding_id")
    p_rfb.add_argument("verdict", choices=["confirm", "dismiss"])
    p_rfb.add_argument("--reason", required=True)
    p_rfb.add_argument(
        "--url",
        default=os.environ.get(
            "AGENTS_DASHBOARD_URL", "https://agents.rushingtechnologies.com"
        ),
    )
    p_rfb.add_argument(
        "--token", help="Bearer token (default: $AGENTS_DASHBOARD_TOKEN)"
    )
    p_rfb.set_defaults(func=cmd_remote_feedback)

    p_prospect = sub.add_parser(
        "prospect-report",
        help="Render a prospect-facing report from a scan (same flags as python -m agents.prospect_report)",
    )
    p_prospect.add_argument("prospect_args", nargs=argparse.REMAINDER)
    p_prospect.set_defaults(func=cmd_prospect_report)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
