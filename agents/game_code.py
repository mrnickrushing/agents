"""
Deterministic review checks for game code: Unity C# and Godot GDScript.

Each check targets a failure that reaches players and that a model review
tends to miss in a large diff:

Unity C#
- Platform calls (`new AndroidJavaObject(...)`, JNI calls,
  `[DllImport("__Internal")]`) outside a preprocessor branch that only
  compiles for that platform: they throw in the Editor and on the other
  platform. Branch conditions are evaluated (`!`, `&&`, `||`, parentheses,
  `#elif`/`#else`), not pattern-matched.
- Event subscriptions (`Thing.OnChanged += Handler`, Handler a method of the
  class) with no matching `-=` on the same target in the same class, and
  lambdas subscribed to events (they can never be removed).
- Lookups in per-frame methods (GetComponent, Find*, Resources.Load) and
  per-frame allocations (LINQ, `new List`), Debug.Log every frame.
- `async void` (exceptions vanish; Unity messages are a lower-severity case).
- Reflection by name (Type.GetType("..."), GetMethod("...")) that IL2CPP's
  code stripping can break, unless a link.xml or [Preserve] covers it.
- Whole save blobs in PlayerPrefs.

Godot GDScript
- Godot 3 syntax in a Godot 4 project (yield, export var, onready var,
  .instance(), string-based connect, setget, File.new(), Pool*Array,
  KinematicBody, OS.get_ticks_msec): parse or runtime errors in 4.
- Node lookups in _process/_physics_process, and awaits started every frame.

Comments and string contents are blanked (positions kept) before matching,
so prose and literals don't count. Every occurrence is reported, so a PR
review that keeps only changed lines never loses a new finding behind an
old one.
"""

from __future__ import annotations

import functools
import itertools
import re
from typing import Any, Dict, List, Optional, Set, Tuple

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
MAX_PER_RULE = 25  # per file, so one noisy pattern can't drown the rest


def _finding(
    severity: str, rule: str, line: int, issue: str, fix: str, snippet: str = ""
) -> Dict[str, Any]:
    return {
        "severity": severity,
        "rule": rule,
        "line": line,
        "issue": issue,
        "fix": fix,
        "snippet": snippet.strip()[:200],
    }


def _report(
    findings: List[Dict[str, Any]], cap: Optional[int] = MAX_PER_RULE
) -> Dict[str, Any]:
    seen: Set[Tuple[str, int]] = set()
    per_rule: Dict[str, int] = {}
    kept = []
    for f in sorted(
        findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["line"])
    ):
        key = (f["rule"], f["line"])
        if key in seen or (cap is not None and per_rule.get(f["rule"], 0) >= cap):
            continue
        seen.add(key)
        per_rule[f["rule"]] = per_rule.get(f["rule"], 0) + 1
        kept.append(f)
    counts: Dict[str, int] = {}
    for f in kept:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"findings": kept, "by_severity": counts, "total_issues": len(kept)}


# ── C# lexing ──────────────────────────────────────────────────────────────


def _blank(code: str, start: int, end: int) -> str:
    return re.sub(r"[^\n]", " ", code[start:end])


def _scan_cs_string(code: str, i: int, out: List[str], keep: bool) -> int:
    """Copy (or blank) the string literal starting at `i` (its prefix
    included) into `out`; returns the index after it. Interpolation holes
    in $-strings are code: they are lexed recursively, so a quote or brace
    inside `{...}` doesn't end the string early."""
    n = len(code)
    start = i
    verbatim = interpolated = False
    while i < n and code[i] in "@$":
        verbatim = verbatim or code[i] == "@"
        interpolated = interpolated or code[i] == "$"
        i += 1
    if code.startswith('"""', i):  # raw string literal (C# 11): N >= 3 quotes
        run = 0
        while i + run < n and code[i + run] == '"':
            run += 1
        closing = '"' * run
        j = code.find(closing, i + run)
        j = n if j < 0 else j + run
        out.append(
            code[start:j]
            if keep
            else code[start:i] + '"' + _blank(code, i + 1, max(i + 1, j - 1)) + '"'
        )
        return j
    out.append(code[start : i + 1])  # prefix and opening quote
    i += 1
    while i < n:
        c = code[i]
        if verbatim and code.startswith('""', i):
            out.append(code[i : i + 2] if keep else "  ")
            i += 2
        elif not verbatim and c == "\\":
            out.append(code[i : i + 2] if keep else _blank(code, i, i + 2))
            i += 2
        elif interpolated and code.startswith("{{", i):
            out.append("{{" if keep else "  ")
            i += 2
        elif interpolated and c == "{":
            out.append("{")
            i = _scan_cs_code(code, i + 1, out, keep, stop="}")
            if i < n:
                out.append("}")
                i += 1
        elif c == '"':
            out.append('"')
            return i + 1
        elif c == "\n" and not verbatim:
            return i  # unterminated regular string: stop at the line end
        else:
            out.append(c if keep else (" " if c != "\n" else "\n"))
            i += 1
    return i


def _scan_cs_code(code: str, i: int, out: List[str], keep: bool, stop: str = "") -> int:
    """Lex C# from `i`, blanking comments (and string contents unless
    `keep`). With `stop`, returns at the unmatched closing brace."""
    n = len(code)
    depth = 0
    while i < n:
        c = code[i]
        if stop and c == "{":
            depth += 1
        elif stop and c == "}":
            if depth == 0:
                return i
            depth -= 1
        if code.startswith("//", i):
            j = code.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif code.startswith("/*", i):
            j = code.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(_blank(code, i, j))
            i = j
        elif c == '"' or (c in "@$" and i + 1 < n and code[i + 1] in '"@$'):
            i = _scan_cs_string(code, i, out, keep)
        elif c == "'" and i + 2 < n and (code[i + 2] == "'" or code[i + 1] == "\\"):
            j = code.find("'", i + 2)
            j = n if j < 0 else j + 1
            out.append(code[i:j] if keep else "'" + " " * max(0, j - i - 2) + "'")
            i = j
        else:
            out.append(c)
            i += 1
    return i


def _blank_c_like(code: str, keep_strings: bool = False) -> str:
    """C# with comments (and, unless kept, string/char contents) blanked;
    quotes and line breaks stay, so positions and line numbers line up."""
    out: List[str] = []
    _scan_cs_code(code, 0, out, keep_strings)
    return "".join(out)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _line_text(code: str, line: int) -> str:
    lines = code.splitlines()
    return lines[line - 1] if 0 < line <= len(lines) else ""


def _block_end(text: str, open_brace: int) -> int:
    """Index just past the brace matching the one at `open_brace` (strings
    and comments already blanked)."""
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def _method_bodies(text: str, names: Tuple[str, ...]) -> List[Tuple[str, int, int]]:
    """(name, start, end) of each method body named in `names`, block or
    expression-bodied (`void Update() => Tick();`)."""
    found = []
    pattern = re.compile(
        r"\b(?:void|IEnumerator|async\s+void|async\s+Task)\s+("
        + "|".join(map(re.escape, names))
        + r")\s*\([^)]*\)\s*(\{|=>)"
    )
    for m in pattern.finditer(text):
        if m.group(2) == "{":
            brace = m.end() - 1
            found.append((m.group(1), brace, _block_end(text, brace)))
        else:
            end = text.find(";", m.end())
            found.append((m.group(1), m.end(), len(text) if end < 0 else end + 1))
    return found


def _class_spans(text: str) -> List[Tuple[int, int]]:
    """(start, end) of every class/struct/record body."""
    spans = []
    for m in re.finditer(r"\b(?:class|struct|record)\s+\w+[^{;]*\{", text):
        brace = m.end() - 1
        spans.append((brace, _block_end(text, brace)))
    return spans


def _enclosing_class(spans: List[Tuple[int, int]], index: int) -> Tuple[int, int]:
    inner = (0, 0)
    for start, end in spans:
        if start <= index < end and (inner == (0, 0) or start >= inner[0]):
            inner = (start, end)
    return inner


# ── Preprocessor ───────────────────────────────────────────────────────────

ANDROID_SYMBOLS = ("s_UNITY_ANDROID",)
IOS_SYMBOLS = ("s_UNITY_IOS", "s_UNITY_IPHONE")
EDITOR_SYMBOLS = ("s_UNITY_EDITOR",)


_PP_TOKEN = re.compile(r"\s*(\|\||&&|==|!=|!|\(|\)|[A-Za-z_]\w*)")


def _cond(expr: str) -> Optional[str]:
    """A #if expression parsed with C#'s preprocessor grammar
    (|| < && < ==/!= (left-assoc) < ! < primary) and emitted as a fully
    parenthesized Python boolean expression over symbol names, or None when
    it isn't a valid preprocessor expression."""
    text = expr.strip()
    tokens: List[str] = []
    pos = 0
    while pos < len(text):
        m = _PP_TOKEN.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip():
                return None
            break
        tokens.append(m.group(1))
        pos = m.end()
    if not tokens:
        return None
    at = [0]
    depth = [0]

    def peek() -> str:
        return tokens[at[0]] if at[0] < len(tokens) else ""

    def take() -> str:
        token = peek()
        at[0] += 1
        return token

    def primary() -> str:
        token = take()
        if token == "(":
            depth[0] += 1
            if depth[0] > 64:
                raise ValueError("nested too deeply")
            inner = or_expr()
            depth[0] -= 1
            if take() != ")":
                raise ValueError("unbalanced")
            return f"({inner})"
        if token == "true":
            return "True"
        if token == "false":
            return "False"
        if re.fullmatch(r"[A-Za-z_]\w*", token or ""):
            return (
                "s_" + token
            )  # never a Python keyword or literal (a symbol may be named True)
        raise ValueError(f"unexpected {token!r}")

    def unary() -> str:
        negations = 0
        while peek() == "!":
            take()
            negations += 1
            if negations > 64:
                raise ValueError("too many negations")
        inner = primary()
        return f"(not {inner})" if negations % 2 else inner

    def equality() -> str:
        left = unary()
        while peek() in ("==", "!="):
            op = take()
            right = unary()
            left = f"(({left}) {op} ({right}))"
        return left

    def and_expr() -> str:
        left = equality()
        while peek() == "&&":
            take()
            left = f"({left} and {equality()})"
        return left

    def or_expr() -> str:
        left = and_expr()
        while peek() == "||":
            take()
            left = f"({left} or {and_expr()})"
        return left

    try:
        result = or_expr()
    except (ValueError, RecursionError):
        return None
    return result if at[0] == len(tokens) else None


def _symbols(py: str) -> List[str]:
    return sorted(set(re.findall(r"\bs_\w+", py)))


UNREADABLE = "s__UNREADABLE_CONDITION"


@functools.lru_cache(maxsize=1024)
def _never_unless(py: str, symbols: Tuple[str, ...], when: bool = False) -> bool:
    """Whether the condition is false whenever every one of `symbols` has
    the value `when`. With when=False: the branch needs one of the symbols
    (it only compiles for that platform). With when=True and one symbol:
    the branch never compiles while it is defined (e.g. excludes the
    Editor)."""
    names = sorted(set(_symbols(py)) | set(symbols))
    if len(names) > 12:
        return False
    for values in itertools.product((False, True), repeat=len(names)):
        env = dict(zip(names, values))
        if when:
            if not all(env.get(s, False) for s in symbols):
                continue
        elif any(env.get(s) for s in symbols):
            continue
        try:
            if eval(
                py, {"__builtins__": {}}, env
            ):  # noqa: S307 - booleans over names only
                return False
        except Exception:
            return False
    return True


def _guards(text: str) -> Dict[int, str]:
    """For each line of comment-free C#, the combined condition under which
    it compiles ("" when unconditional), from the enclosing
    #if/#elif/#else branches. Unreadable conditions restrict nothing."""
    # Per open #if: the conditions of its branches so far (None when
    # unreadable), and the active branch's effective condition.
    stack: List[Tuple[List[Optional[str]], Optional[str]]] = []
    result: Dict[int, str] = {}

    def effective(prior: List[Optional[str]], own: Optional[str]) -> Optional[str]:
        if own is None or any(p is None for p in prior):
            return UNREADABLE  # an unknown condition: neither guards nor covers
        return " and ".join([f"not ({p})" for p in prior] + [f"({own})"])

    combined = ""
    for number, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*#\s*(if|elif|else|endif)\b(.*)", line)
        if m:
            kind, expr = m.group(1), m.group(2)
            if kind == "if":
                own = _cond(expr)
                stack.append(([own], effective([], own)))
            elif kind == "elif" and stack:
                prior, _ = stack[-1]
                own = _cond(expr)
                stack[-1] = (prior + [own], effective(prior, own))
            elif kind == "else" and stack:
                prior, _ = stack[-1]
                stack[-1] = (prior, effective(prior, "True"))
            elif kind == "endif" and stack:
                stack.pop()
            # Nested branches combine: `#if (UNITY_IOS || UNITY_ANDROID)`
            # around `#if UNITY_ANDROID ... #else` makes the else iOS-only.
            known = [c for _, c in stack if c is not None]
            combined = " and ".join(f"({c})" for c in known)
        result[number] = combined
    return result


@functools.lru_cache(maxsize=1024)
def _covers(outer: str, inner: str) -> bool:
    """Whether code under condition `inner` compiles whenever code under
    `outer` does ("" means unconditional)."""
    if not inner:
        return True
    outer = outer or "True"
    names = sorted(set(_symbols(outer)) | set(_symbols(inner)))
    if len(names) > 12:
        return False
    for values in itertools.product((False, True), repeat=len(names)):
        env = dict(zip(names, values))
        try:
            holds = eval(outer, {"__builtins__": {}}, env)  # noqa: S307
            if holds and not eval(inner, {"__builtins__": {}}, env):  # noqa: S307
                return False
        except Exception:
            return False
    return True


def _platform_only(cond: str, symbols: Tuple[str, ...]) -> bool:
    return bool(cond) and _never_unless(cond, symbols, False)


def _excludes_editor(cond: str) -> bool:
    return bool(cond) and _never_unless(cond, EDITOR_SYMBOLS, True)


def _editor_only(cond: str) -> bool:
    return bool(cond) and _never_unless(cond, EDITOR_SYMBOLS, False)


# ── Unity C# ───────────────────────────────────────────────────────────────

PER_FRAME = ("Update", "LateUpdate", "FixedUpdate", "OnGUI")
UNITY_MESSAGES = {
    "Awake",
    "Start",
    "OnEnable",
    "OnDisable",
    "OnDestroy",
    "Update",
    "LateUpdate",
    "FixedUpdate",
    "OnApplicationPause",
    "OnApplicationFocus",
    "OnApplicationQuit",
}
# Creating or calling into Java fails outside Android; merely naming the
# types (signatures, a class deriving from AndroidJavaProxy) compiles and
# runs everywhere, so only construction and JNI calls count.
_ANDROID_API = re.compile(
    r"\bnew\s+AndroidJava(?:Object|Class)\s*\(|\bAndroidJNI(?:Helper)?\s*\.\s*\w+\s*\("
)
_IOS_IMPORT = re.compile(r"\[\s*(?:[\w.]+\.)?DllImport(?:Attribute)?\s*\(\s*\"")
_EVENTISH = re.compile(
    r"^(?:On[A-Z]\w*|\w*(?:Changed|Event|Completed|Loaded|Unloaded|Clicked|Pressed|Raised|Received|Finished|Started|Ended|Updated))$"
)


def review_unity_csharp(
    code: str,
    path: str = "",
    has_link_xml: bool = False,
    cap: Optional[int] = MAX_PER_RULE,
) -> Dict[str, Any]:
    """Unity C# checks (see the module docstring). `path` lets Editor-only
    scripts skip the player-only checks; `has_link_xml` says the project
    keeps types from IL2CPP stripping with a link.xml."""
    findings: List[Dict[str, Any]] = []
    text = _blank_c_like(code)
    with_strings = _blank_c_like(code, keep_strings=True)
    norm = "/" + path.replace("\\", "/")
    editor_only = "/Editor/" in norm or norm.endswith(".Editor.cs")
    is_behaviour = bool(
        re.search(
            r"\bclass\s+\w+\s*:\s*[\w.]*(?:MonoBehaviour|NetworkBehaviour)\b", text
        )
    )

    # 1. Platform calls outside a branch that only compiles for the platform.
    if not editor_only:
        guards = _guards(text)
        for m in _ANDROID_API.finditer(text):
            line = _line_of(text, m.start())
            cond = guards.get(line, "")
            if UNREADABLE in cond:
                continue  # a condition this evaluator can't read: no verdict
            if _platform_only(cond, ANDROID_SYMBOLS) and not _excludes_editor(cond):
                findings.append(
                    _finding(
                        "MEDIUM",
                        "unity_android_api_in_editor",
                        line,
                        "This Android call is guarded for Android but not excluded from the Editor; with the build target set to Android, the Editor compiles it and it throws there",
                        "Use `#if UNITY_ANDROID && !UNITY_EDITOR`",
                        _line_text(code, line),
                    )
                )
                continue
            if not _platform_only(cond, ANDROID_SYMBOLS):
                call = " ".join(m.group(0).split())
                findings.append(
                    _finding(
                        "HIGH",
                        "unity_android_api_unguarded",
                        line,
                        f"`{call}` runs outside an Android-only `#if` branch; it throws in the Editor and on iOS",
                        "Wrap the Android call in `#if UNITY_ANDROID && !UNITY_EDITOR` with a fallback for other platforms",
                        _line_text(code, line),
                    )
                )
        for m in _IOS_IMPORT.finditer(text):
            if not with_strings[m.end() - 1 :].startswith('"__Internal"'):
                continue
            line = _line_of(text, m.start())
            cond = guards.get(line, "")
            if UNREADABLE in cond:
                continue
            if _platform_only(cond, IOS_SYMBOLS) and not _excludes_editor(cond):
                findings.append(
                    _finding(
                        "MEDIUM",
                        "unity_ios_import_in_editor",
                        line,
                        "This __Internal import is guarded for iOS but not excluded from the Editor; with the build target set to iOS, calling it in the Editor throws EntryPointNotFoundException",
                        "Use `#if UNITY_IOS && !UNITY_EDITOR`",
                        _line_text(code, line),
                    )
                )
                continue
            if not _platform_only(cond, IOS_SYMBOLS):
                findings.append(
                    _finding(
                        "HIGH",
                        "unity_ios_import_unguarded",
                        line,
                        'A `[DllImport("__Internal")]` native call is declared outside an iOS-only `#if` branch; calling it in the Editor or on Android throws EntryPointNotFoundException',
                        "Wrap the import and its callers in `#if UNITY_IOS && !UNITY_EDITOR`",
                        _line_text(code, line),
                    )
                )

    # 2. Event subscriptions: a method group (a method declared here) or a
    # lambda added to something event-shaped; the matching -= must use the
    # same target and handler in the same class.
    if is_behaviour:
        methods = set(
            re.findall(r"\b[\w<>\[\],.?]+\s+(\w+)\s*\([^)]*\)\s*(?:\{|=>)", text)
        )
        declared_events = set(
            re.findall(r"\bevent\s+[\w<>,.\s?]+?\s+(\w+)\s*[;={]", text)
        )
        spans = _class_spans(text)
        event_guards = _guards(text)
        for m in re.finditer(r"(?<![\w.])([A-Za-z_][\w.]*)\s*\+=\s*([^;]+);", text):
            target, handler = m.group(1), m.group(2).strip()
            line = _line_of(text, m.start())
            target_name = target.split(".")[-1]
            eventish = target_name in declared_events or (
                "." in target and bool(_EVENTISH.match(target_name))
            )
            if re.match(r"^(?:async\s+)?\(?[\w\s,]*\)?\s*=>|^delegate\b", handler):
                if eventish:
                    findings.append(
                        _finding(
                            "MEDIUM",
                            "unity_lambda_event_subscription",
                            line,
                            f"A lambda is subscribed to {target}; it can never be unsubscribed, so this object keeps getting called after it is destroyed",
                            "Subscribe a named method in OnEnable and remove it with -= in OnDisable",
                            _line_text(code, line),
                        )
                    )
                continue
            # Ints, floats and delegates held in variables aren't handlers.
            if (
                not eventish
                or not re.match(r"^[A-Za-z_][\w.]*$", handler)
                or handler.split(".")[-1] not in methods
            ):
                continue
            start, end = _enclosing_class(spans, m.start())
            if not end:
                start, end = 0, len(text)
            # This class's own code: nested classes are other objects.
            body = text[start:end]
            for ns, ne in spans:
                if start < ns and ne <= end:
                    body = (
                        body[: ns - start]
                        + _blank(body, ns - start, ne - start)
                        + body[ne - start :]
                    )
            unsub = re.compile(
                rf"(?<![\w.]){re.escape(target)}\s*-=\s*{re.escape(handler)}\s*;"
            )
            # The -= must compile whenever the += does (an iOS-only or
            # Editor-only -= doesn't clean up a player-build or Android +=).
            sub_cond = event_guards.get(line, "")
            # Together, the -= branches must compile whenever the += does
            # (e.g. one in #if UNITY_EDITOR and one in its #else).
            cleanup = [
                event_guards.get(_line_of(text, start + u.start()), "")
                for u in unsub.finditer(body)
            ]
            if not cleanup:
                removed = False
            elif any(c == "" for c in cleanup):
                removed = True
            else:
                removed = _covers(sub_cond, " or ".join(f"({c})" for c in cleanup))
            if not removed:
                findings.append(
                    _finding(
                        "MEDIUM",
                        "unity_event_not_unsubscribed",
                        line,
                        f"{handler} is added to {target} but never removed in this class; after the object is destroyed the event still calls it",
                        f"Add `{target} -= {handler};` in OnDisable or OnDestroy (matching where it is added)",
                        _line_text(code, line),
                    )
                )

    # 3. Per-frame lookups, allocations and logging. A body that removes
    # itself (Destroy(this), enabled = false) runs once, not every frame.
    if is_behaviour:
        for name, start, end in _method_bodies(text, PER_FRAME):
            body = text[start:end]
            if re.search(r"\bDestroy\s*\(\s*this\s*\)|\benabled\s*=\s*false\b", body):
                continue
            for pattern, severity, rule, what, fix in (
                (
                    r"\bGetComponent(?:InChildren|InParent|s)?\s*<|\bGetComponent\s*\(",
                    "MEDIUM",
                    "unity_per_frame_lookup",
                    "GetComponent",
                    "Cache the component in Awake and reuse it",
                ),
                (
                    r"\b(?:GameObject\.Find(?:WithTag|GameObjectsWithTag)?|(?:Object\.)?Find(?:Objects?OfType|FirstObjectByType|AnyObjectByType|ObjectsByType))\s*[<(]",
                    "MEDIUM",
                    "unity_per_frame_lookup",
                    "a scene search (Find*)",
                    "Find once (Awake/Start) and keep the reference",
                ),
                (
                    r"\bResources\.Load\b",
                    "MEDIUM",
                    "unity_per_frame_lookup",
                    "Resources.Load",
                    "Load once and keep the asset",
                ),
                (
                    r"\.(?:Where|Select|OrderBy|ToList|ToArray|Any|First)\s*\(|\bnew\s+(?:List|Dictionary|HashSet)\s*<",
                    "LOW",
                    "unity_per_frame_allocation",
                    "LINQ or a new collection",
                    "Reuse a preallocated collection; LINQ allocates garbage every frame",
                ),
                (
                    r"\bDebug\.Log(?:Warning|Error|Format)?\s*\(",
                    "LOW",
                    "unity_per_frame_log",
                    "Debug.Log",
                    "Log on change, not every frame (logging is slow on device)",
                ),
            ):
                for candidate in re.finditer(pattern, body):
                    line = _line_of(text, start + candidate.start())
                    # Lazy caching (`if (x == null) x = GetComponent...`) runs once.
                    if re.search(
                        r"==\s*null|\bnull\s*==|\?\?=", _line_text(text, line)
                    ):
                        continue
                    findings.append(
                        _finding(
                            severity,
                            rule,
                            line,
                            f"{name}() runs {what} every frame",
                            fix,
                            _line_text(code, line),
                        )
                    )

    # 4. async void.
    for m in re.finditer(r"\basync\s+void\s+(\w+)\s*\(([^)]*)\)", text):
        name, params = m.group(1), m.group(2)
        if re.search(r"\bobject\??\s+\w+\s*,\s*[\w.]*EventArgs\b", params):
            continue  # event handler signature
        line = _line_of(text, m.start())
        message = name in UNITY_MESSAGES
        findings.append(
            _finding(
                "LOW" if message else "MEDIUM",
                "unity_async_void",
                line,
                f"`async void {name}` swallows exceptions"
                + (
                    " (a Unity message: wrap the body in try/catch and log)"
                    if message
                    else "; callers can't await or catch it"
                ),
                "Return Task (or UniTask/Awaitable) and await it; keep async void for event handlers only",
                _line_text(code, line),
            )
        )

    # 5. Reflection by name under IL2CPP stripping (player code only: the
    # Editor runs Mono and strips nothing). Matched on code, so a mention
    # inside a string doesn't count.
    preserved = (
        editor_only
        or has_link_xml
        or bool(re.search(r"\[\s*(?:UnityEngine\.Scripting\.)?Preserve\s*\]", text))
    )
    for m in re.finditer(
        r"\b(?:Type\.GetType|Assembly\.\w*GetType|\.GetMethod|\.GetProperty|\.GetField)\s*\(\s*\"",
        text,
    ):
        line = _line_of(text, m.start())
        findings.append(
            _finding(
                "INFO" if preserved else "MEDIUM",
                "unity_reflection_by_name",
                line,
                "Reflection by name: IL2CPP's code stripping can remove the type or member, and the lookup returns null on device only",
                "Reference the type directly, or keep it with [Preserve] / a link.xml entry",
                _line_text(code, line),
            )
        )

    # 6. Save blobs in PlayerPrefs.
    for m in re.finditer(
        r"PlayerPrefs\.SetString\s*\([^;]*(?:JsonUtility\.ToJson|JsonConvert\.SerializeObject|ToJson\s*\()",
        text,
    ):
        line = _line_of(text, m.start())
        findings.append(
            _finding(
                "LOW",
                "unity_save_in_playerprefs",
                line,
                "A serialized save is stored in PlayerPrefs: size-limited on some platforms, not atomic, and wiped with the app's preferences",
                "Write saves to Application.persistentDataPath (temp file, then replace) with a version field",
                _line_text(code, line),
            )
        )
    return _report(findings, cap)


# ── Godot GDScript ─────────────────────────────────────────────────────────

_GODOT3_IN_4 = (
    (
        r"\byield\s*\(",
        "yield() is Godot 3; Godot 4 uses `await`",
        "Replace with `await signal` / `await get_tree().process_frame`",
    ),
    (
        r"^[ \t]*export\s*(?:\(|var\b)",
        "`export var` is Godot 3; Godot 4 uses `@export var`",
        "Use `@export var name: Type`",
    ),
    (
        r"^[ \t]*onready\s+var\b",
        "`onready var` is Godot 3; Godot 4 uses `@onready var`",
        "Use `@onready var`",
    ),
    (
        r"\.instance\s*\(\s*\)",
        "`.instance()` is Godot 3; Godot 4 uses `.instantiate()`",
        "Use `.instantiate()`",
    ),
    (
        r"\bconnect\s*\(\s*\"[^\"\n]*\"\s*,\s*\w+\s*,\s*\"",
        'string-based `connect("signal", target, "method")` is Godot 3',
        "Use `signal_name.connect(method)`",
    ),
    (
        r"\bsetget\b",
        "`setget` is Godot 3; Godot 4 uses property `set`/`get` blocks",
        "Rewrite as `var x: T: set = _set_x, get = _get_x`",
    ),
    (
        r"\b(?:File|Directory)\.new\s*\(",
        "File/Directory.new() is Godot 3; Godot 4 uses FileAccess / DirAccess",
        "Use FileAccess.open() / DirAccess.open()",
    ),
    (
        r"\bPool(?:String|Int|Real|Byte|Vector2|Vector3|Color)Array\b",
        "Pool*Array types are Godot 3; Godot 4 uses Packed*Array",
        "Use the Packed*Array type",
    ),
    (
        r"\bKinematicBody(?:2D)?\b",
        "KinematicBody is Godot 3; Godot 4 uses CharacterBody",
        "Use CharacterBody2D/3D (move_and_slide takes no arguments in 4)",
    ),
    (
        r"\bOS\.get_ticks_m(?:sec|s)\b",
        "OS.get_ticks_msec() moved to Time in Godot 4",
        "Use Time.get_ticks_msec()",
    ),
)


def godot_major_version(project_godot: str) -> Optional[int]:
    """The Godot major version a project.godot targets, or None."""
    m = re.search(
        r"config/features\s*=\s*PackedStringArray\(([^)]*)\)", project_godot or ""
    )
    if m:
        v = re.search(r'"(\d+)\.\d+', m.group(1))
        if v:
            return int(v.group(1))
    m = re.search(r"^config_version\s*=\s*(\d+)", project_godot or "", re.MULTILINE)
    if m:
        return 4 if int(m.group(1)) >= 5 else 3
    return None


def _blank_gd(code: str) -> str:
    """GDScript with # comments and string contents blanked, lines kept.
    Single-line strings keep their quotes (so call shapes stay visible); a
    string spanning lines is blanked whole, so its closing line can't look
    like a dedent that ends a function."""
    out: List[str] = []
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if c == "#":
            j = code.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif c in "\"'":
            quote = code[i : i + 3] if code[i : i + 3] in ('"""', "'''") else c
            j = i + len(quote)
            while j < n and not code.startswith(quote, j):
                if code[j] == "\n" and len(quote) == 1:
                    break
                j += 2 if code[j] == "\\" else 1
            j = min(n, j + len(quote))
            literal = code[i:j]
            if "\n" in literal:
                out.append(_blank(code, i, j))
            elif len(literal) >= 2:
                out.append(literal[0] + " " * (len(literal) - 2) + literal[-1])
            else:
                out.append(literal)
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _gd_functions(text: str) -> List[Tuple[str, int, int]]:
    """(name, start, end) for each func, by indentation."""
    lines = text.split("\n")
    offsets, pos = [], 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1
    funcs = []
    for idx, line in enumerate(lines):
        m = re.match(r"^(\s*)(?:static\s+)?func\s+(\w+)", line)
        if not m:
            continue
        indent = len(m.group(1))
        end = len(text)
        for k in range(idx + 1, len(lines)):
            stripped = lines[k].strip()
            if stripped and len(lines[k]) - len(lines[k].lstrip()) <= indent:
                end = offsets[k]
                break
        funcs.append((m.group(2), offsets[idx], end))
    return funcs


def review_gdscript(
    code: str, godot_major: Optional[int] = None, cap: Optional[int] = MAX_PER_RULE
) -> Dict[str, Any]:
    """GDScript checks; pass the project's Godot major version (see
    godot_major_version) to enable the Godot 3 → 4 syntax checks."""
    findings: List[Dict[str, Any]] = []
    text = _blank_gd(code)

    if godot_major == 4:
        for pattern, issue, fix in _GODOT3_IN_4:
            for m in re.finditer(pattern, text, re.MULTILINE):
                line = _line_of(text, m.start())
                findings.append(
                    _finding(
                        "HIGH",
                        "godot3_syntax_in_godot4",
                        line,
                        issue + " (this project is Godot 4)",
                        fix,
                        _line_text(code, line),
                    )
                )

    for name, start, end in _gd_functions(text):
        if name not in ("_process", "_physics_process"):
            continue
        body = text[start:end]
        for m in re.finditer(
            r"\bget_node\s*\(|\$[A-Za-z_\"]|\bfind_child\s*\(|get_nodes_in_group\s*\(",
            body,
        ):
            line = _line_of(text, start + m.start())
            findings.append(
                _finding(
                    "LOW",
                    "godot_per_frame_lookup",
                    line,
                    f"{name}() looks up nodes every frame",
                    "Use an @onready var reference set once",
                    _line_text(code, line),
                )
            )
        for m in re.finditer(r"\bawait\b", body):
            line = _line_of(text, start + m.start())
            findings.append(
                _finding(
                    "MEDIUM",
                    "godot_await_in_process",
                    line,
                    f"{name}() awaits: every frame starts another paused call, and they pile up",
                    "Start the wait from an event (signal or input) with a guard flag, not from the per-frame callback",
                    _line_text(code, line),
                )
            )
    return _report(findings, cap)
