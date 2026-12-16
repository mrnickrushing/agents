"""Unity C# and Godot GDScript checks (agents.game_code) and their wiring into
scan and the PR review."""

import json
import os
import subprocess
import sys
import textwrap

from agents.code_review import CodeReviewAgent
from agents.game_code import godot_major_version, review_gdscript, review_unity_csharp


def _rules(report):
    return [f["rule"] for f in report["findings"]]


BEHAVIOUR = """
using UnityEngine;
public class Hud : MonoBehaviour {{
{body}
}}
"""


def cs(body):
    return BEHAVIOUR.format(body=textwrap.indent(textwrap.dedent(body), "    "))


def test_android_calls_need_a_guard():
    bad = cs('void Go() { using (var c = new AndroidJavaClass("x.Y")) { } }')
    assert "unity_android_api_unguarded" in _rules(review_unity_csharp(bad))
    good = cs("""
        void Go() {
        #if UNITY_ANDROID && !UNITY_EDITOR
            using (var c = new AndroidJavaClass("x.Y")) { }
        #else
            Debug.Log("no android");
        #endif
        }
        """)
    assert review_unity_csharp(good)["findings"] == []
    in_else = cs("""
        void Go() {
        #if UNITY_ANDROID
            Debug.Log("a");
        #else
            var c = new AndroidJavaObject("x.Y");
        #endif
        }
        """)
    assert "unity_android_api_unguarded" in _rules(review_unity_csharp(in_else))
    # Naming the types compiles everywhere.
    proxy = cs('sealed class Answer : AndroidJavaProxy { Answer() : base("x") {} }')
    assert review_unity_csharp(proxy)["findings"] == []
    either = cs("""
        #if UNITY_ANDROID || UNITY_IOS
        void Go() { var c = new AndroidJavaObject("x"); }
        #endif
        """)
    assert "unity_android_api_unguarded" in _rules(review_unity_csharp(either))


def test_ios_imports_need_a_guard():
    bad = cs(
        '[System.Runtime.InteropServices.DllImport("__Internal")] static extern void Share();'
    )
    assert "unity_ios_import_unguarded" in _rules(review_unity_csharp(bad))
    good = cs("""
        #if UNITY_IOS && !UNITY_EDITOR
        [System.Runtime.InteropServices.DllImport("__Internal")] static extern void Share();
        #endif
        """)
    assert review_unity_csharp(good)["findings"] == []


def test_event_subscriptions():
    leak = cs("""
        void OnEnable() { Session.OnChanged += Refresh; }
        void Refresh() {}
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(leak))
    paired = cs("""
        void OnEnable() { Session.OnChanged += Refresh; }
        void OnDisable() { Session.OnChanged -= Refresh; }
        void Refresh() {}
        """)
    assert review_unity_csharp(paired)["findings"] == []
    lam = cs("void Start() { Session.DayEnded += r => Toast(r); }")
    assert "unity_lambda_event_subscription" in _rules(review_unity_csharp(lam))
    # Arithmetic isn't an event.
    score = cs("int score; void Add(int points) { score += points; }")
    assert review_unity_csharp(score)["findings"] == []
    declared = cs("""
        public event System.Action tick;
        void Start() { tick += Beat; }
        void Beat() {}
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(declared))


def test_per_frame_work():
    hot = cs("""
        void Update() {
            var r = GetComponent<Renderer>();
            var all = FindObjectsOfType<Light>();
            var near = enemies.Where(e => e.alive).ToList();
            Debug.Log("tick");
        }
        """)
    rules = _rules(review_unity_csharp(hot))
    assert rules.count("unity_per_frame_lookup") == 2
    assert "unity_per_frame_allocation" in rules and "unity_per_frame_log" in rules
    lazy = cs(
        "Renderer _r; void Update() { if (_r == null) _r = GetComponent<Renderer>(); }"
    )
    assert review_unity_csharp(lazy)["findings"] == []
    once = cs("void Update() { var l = GetComponent<Light>(); Destroy(this); }")
    assert review_unity_csharp(once)["findings"] == []
    cached = cs("Renderer _r; void Awake() { _r = GetComponent<Renderer>(); }")
    assert review_unity_csharp(cached)["findings"] == []


def test_async_void_reflection_and_playerprefs():
    code = cs("""
        async void Load() { await System.Threading.Tasks.Task.Delay(1); }
        async void Start() { await System.Threading.Tasks.Task.Delay(1); }
        async void OnClick(object sender, System.EventArgs e) { }
        void Find() { var t = System.Type.GetType("Game.Thing"); }
        void Save() { PlayerPrefs.SetString("save", JsonUtility.ToJson(state)); }
        """)
    report = review_unity_csharp(code)
    sev = {(f["rule"], f["severity"]) for f in report["findings"]}
    assert ("unity_async_void", "MEDIUM") in sev and ("unity_async_void", "LOW") in sev
    assert _rules(report).count("unity_async_void") == 2
    assert ("unity_reflection_by_name", "MEDIUM") in sev
    assert ("unity_save_in_playerprefs", "LOW") in sev
    kept = review_unity_csharp(code, has_link_xml=True)
    assert ("unity_reflection_by_name", "INFO") in {
        (f["rule"], f["severity"]) for f in kept["findings"]
    }
    editor = review_unity_csharp(code, path="Assets/Editor/Build.cs")
    assert ("unity_reflection_by_name", "INFO") in {
        (f["rule"], f["severity"]) for f in editor["findings"]
    }


def test_comments_and_strings_do_not_count():
    code = cs("""
        // new AndroidJavaClass("x") would break here
        /* Session.OnChanged += Refresh; */
        void Update() { var s = "GetComponent<Renderer>()"; }
        """)
    assert review_unity_csharp(code)["findings"] == []


GD4 = """
extends Node2D

@onready var label = $Label

func _ready():
    yield(get_tree(), "idle_frame")
    var scene = preload("res://x.tscn").instance()

func _process(delta):
    var hud = get_node("Hud")
    await get_tree().create_timer(1.0).timeout
"""


def test_gdscript_godot4():
    rules = _rules(review_gdscript(GD4, 4))
    assert rules.count("godot3_syntax_in_godot4") == 2
    assert "godot_per_frame_lookup" in rules and "godot_await_in_process" in rules
    assert "godot3_syntax_in_godot4" not in _rules(review_gdscript(GD4, 3))
    commented = "extends Node\n# yield(get_tree(), 'x')\nvar s = \"yield(\"\n"
    assert review_gdscript(commented, 4)["findings"] == []


def test_godot_version_detection():
    assert (
        godot_major_version(
            '[application]\nconfig/features=PackedStringArray("4.3", "Mobile")\n'
        )
        == 4
    )
    assert godot_major_version("config_version=4\n") == 3
    assert godot_major_version("config_version=5\n") == 4
    assert godot_major_version("") is None


def test_agent_exposes_both():
    handlers = CodeReviewAgent()._bind_tool_handlers()
    assert handlers["review_unity_csharp"](code=cs("void X() {}"))["findings"] == []
    assert (
        handlers["review_gdscript"](code="extends Node\n", godot_major=4)["findings"]
        == []
    )


def _cli(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "agents.cli", *args],
        capture_output=True,
        text=True,
        cwd=cwd or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env={
            **os.environ,
            "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        },
    )


def test_scan_routes_unity_and_godot(tmp_path):
    (tmp_path / "ProjectSettings").mkdir()
    (tmp_path / "ProjectSettings" / "ProjectSettings.asset").write_text(
        "PlayerSettings:\n"
    )
    (tmp_path / "Assets").mkdir()
    (tmp_path / "Assets" / "Hud.cs").write_text(
        cs('void Go() { var c = new AndroidJavaObject("x"); }')
    )
    (tmp_path / "game").mkdir()
    (tmp_path / "game" / "project.godot").write_text(
        'config/features=PackedStringArray("4.3")\n'
    )
    (tmp_path / "game" / "main.gd").write_text(GD4)
    out = tmp_path / "report.json"
    result = _cli(
        "scan",
        "--path",
        str(tmp_path),
        "--out",
        str(out),
        "--no-triage",
        "--fail-on",
        "never",
    )
    assert out.exists(), result.stderr[-2000:]
    text = out.read_text()
    assert "unity_android_api_unguarded" in text
    assert "godot3_syntax_in_godot4" in text


def test_pr_review_comments_on_changed_game_lines(tmp_path):
    from agents.pr_review import ReviewContext, parse_unified_diff, review_game_code

    (tmp_path / "Assets").mkdir()
    source = cs("""
        void Update() { var r = GetComponent<Renderer>(); }
        void Go() { var c = new AndroidJavaObject("x"); }
        """)
    (tmp_path / "Assets" / "Hud.cs").write_text(source)
    lines = source.splitlines()
    go_line = next(i for i, text in enumerate(lines, 1) if "AndroidJavaObject" in text)
    diff = (
        "diff --git a/Assets/Hud.cs b/Assets/Hud.cs\n--- a/Assets/Hud.cs\n+++ b/Assets/Hud.cs\n"
        f"@@ -{go_line},0 +{go_line},1 @@\n+{lines[go_line - 1]}\n"
    )
    from agents.review_config import ReviewConfig

    context = ReviewContext(
        repo_path=str(tmp_path),
        files=parse_unified_diff(diff),
        config=ReviewConfig(repo_root=str(tmp_path)),
    )
    findings = review_game_code(context)
    titles = [f.title for f in findings]
    assert any("AndroidJavaObject" in t for t in titles)
    assert not any("every frame" in t for t in titles)  # unchanged line
    assert all(f.reviewer == "game" for f in findings)
    assert json.dumps([f.to_dict() for f in findings])


# ── Review round 1 (game code) ─────────────────────────────────────────────


def test_guard_conditions_are_evaluated():
    def unguarded(directive_block):
        return "unity_android_api_unguarded" in _rules(
            review_unity_csharp(cs(directive_block))
        )

    assert unguarded(
        '#if !(UNITY_ANDROID)\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert unguarded(
        '#if DEBUG // UNITY_ANDROID\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert unguarded(
        '/*\n#if UNITY_ANDROID\n*/\nvoid A() { var c = new AndroidJavaObject("x"); }\n/*\n#endif\n*/'
    )
    assert not unguarded(
        '#if !UNITY_ANDROID\nvoid A() {}\n#else\nvoid B() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert not unguarded(
        '#if UNITY_IOS\nvoid A() {}\n#elif UNITY_ANDROID && !UNITY_EDITOR\nvoid B() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert unguarded(
        '#if UNITY_IOS\nvoid A() {}\n#else\nvoid B() { var c = new AndroidJavaObject("x"); }\n#endif'
    )


def test_event_matching_is_exact_and_handler_must_be_a_method():
    other = cs("""
        void OnEnable() { Events.OnChanged += Refresh; }
        void OnDisable() { OtherEvents.OnChanged -= Refresh; }
        void Refresh() {}
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(other))
    arithmetic = cs("int scoreChanged; void Add(int delta) { scoreChanged += delta; }")
    assert review_unity_csharp(arithmetic)["findings"] == []
    two_classes = (
        "using UnityEngine;\n"
        "public class A : MonoBehaviour { void OnEnable() { Bus.OnTick += Beat; } void Beat() {} }\n"
        "public class B : MonoBehaviour { void OnDisable() { Bus.OnTick -= Beat; } void Beat() {} }\n"
    )
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(two_classes))


def test_bodies_and_strings():
    expr = cs("void Update() => GetComponent<Renderer>().enabled = true;")
    assert "unity_per_frame_lookup" in _rules(review_unity_csharp(expr))
    interp = cs(
        'void Update() { var s = $@"{Format("}")}"; var r = GetComponent<Renderer>(); }'
    )
    assert "unity_per_frame_lookup" in _rules(review_unity_csharp(interp))
    verbatim = cs('void A() { var doc = @"call Type.GetType(""Game.X"") here"; }')
    assert "unity_reflection_by_name" not in _rules(review_unity_csharp(verbatim))


def test_every_occurrence_is_reported():
    code = cs("""
        void A() { var c = new AndroidJavaObject("x"); }
        void B() { var d = new AndroidJavaObject("y"); }
        """)
    assert _rules(review_unity_csharp(code)).count("unity_android_api_unguarded") == 2


def test_godot_connect_and_multiline_strings():
    code = 'extends Node\nfunc _ready():\n    connect("ready", self, "_on_ready")\n'
    assert "godot3_syntax_in_godot4" in _rules(review_gdscript(code, 4))
    doc = 'extends Node\nfunc _process(delta):\n    var s = """\nnot a dedent\n"""\n    await get_tree().process_frame\n'
    assert "godot_await_in_process" in _rules(review_gdscript(doc, 4))


def test_scan_keeps_first_party_folders(tmp_path):
    from agents.cli import _excluded_dir

    unity = str(tmp_path / "game")
    roots = {unity}
    assert not _excluded_dir("Plugins", os.path.join(unity, "Assets"), roots)
    assert _excluded_dir("GoogleMobileAds", os.path.join(unity, "Assets"), roots)
    assert _excluded_dir("Library", unity, roots)
    assert not _excluded_dir("Packages", unity, roots)
    assert not _excluded_dir("Library", str(tmp_path / "web" / "src"), roots)
    assert _excluded_dir("Packages", str(tmp_path / "roblox"), roots)


def test_pr_review_edges(tmp_path):
    from agents.pr_review import ReviewContext, parse_unified_diff, review_game_code
    from agents.review_config import ReviewConfig

    # Nested Godot project, plain-Lua file, unreadable file.
    (tmp_path / "game").mkdir()
    (tmp_path / "game" / "project.godot").write_text(
        'config/features=PackedStringArray("4.3")\n'
    )
    (tmp_path / "game" / "main.gd").write_text(
        "extends Node\nfunc _ready():\n    yield(get_tree(), 'idle_frame')\n"
    )
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "queue.lua").write_text(
        "local q = {}\nfunction q:Remove() end\nq:Remove()\n"
    )

    def diff(path, line, text):
        return (
            f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -{line},0 +{line},1 @@\n+{text}\n"
        )

    patch = (
        diff("game/main.gd", 3, "    yield(get_tree(), 'idle_frame')")
        + diff("lib/queue.lua", 3, "q:Remove()")
        + diff("Assets/Gone.cs", 1, 'var c = new AndroidJavaObject("x");')
    )
    context = ReviewContext(
        repo_path=str(tmp_path),
        files=parse_unified_diff(patch),
        config=ReviewConfig(repo_root=str(tmp_path)),
    )
    findings = review_game_code(context)
    files = {f.file for f in findings}
    assert "game/main.gd" in files
    assert "lib/queue.lua" not in files
    assert "Assets/Gone.cs" not in files


def test_nested_guards_combine():
    code = cs("""
        #if (UNITY_IOS || UNITY_ANDROID) && !UNITY_EDITOR
        #if UNITY_ANDROID
        void A() { var c = new AndroidJavaObject("x"); }
        #else
        [System.Runtime.InteropServices.DllImport("__Internal")] static extern bool Flag();
        #endif
        #endif
        """)
    assert review_unity_csharp(code)["findings"] == []


# ── Review round 2 (game code) ─────────────────────────────────────────────


def test_android_guard_must_exclude_the_editor():
    code = cs(
        '#if UNITY_ANDROID\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert _rules(review_unity_csharp(code)) == ["unity_android_api_in_editor"]
    ios = cs(
        '#if UNITY_IOS\n[System.Runtime.InteropServices.DllImport("__Internal")] static extern void S();\n#endif'
    )
    assert _rules(review_unity_csharp(ios)) == ["unity_ios_import_in_editor"]


def test_guard_evaluation_is_cached_and_fast():
    import time

    lines = "\n".join(f"void M{i}() {{}}" for i in range(400))
    code = cs(
        "#if (UNITY_IOS || UNITY_ANDROID) && !UNITY_EDITOR\n" + lines + "\n#endif"
    )
    started = time.time()
    review_unity_csharp(code)
    assert time.time() - started < 1.0


def test_editor_only_unsubscribe_does_not_count():
    code = cs("""
        void OnEnable() { Bus.OnTick += Beat; }
        #if UNITY_EDITOR
        void OnDisable() { Bus.OnTick -= Beat; }
        #endif
        void Beat() {}
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(code))


def test_raw_strings_with_more_quotes():
    code = cs('void Update() { var s = """"text with """ inside""""; }')
    assert "unity_per_frame_lookup" not in _rules(review_unity_csharp(code))
    code2 = cs(
        'void Update() { var s = """"GetComponent<Renderer>() """ x""""; var r = GetComponent<Light>(); }'
    )
    assert _rules(review_unity_csharp(code2)).count("unity_per_frame_lookup") == 1


def test_cap_and_godot_anchors():
    many = cs(
        "void Update() {\n"
        + "\n".join("var r = GetComponent<Renderer>();" for _ in range(30))
        + "\n}"
    )
    assert len(review_unity_csharp(many)["findings"]) == 25
    assert len(review_unity_csharp(many, cap=None)["findings"]) == 30
    gd = "extends Node\n\nexport var speed = 3\n\nonready var label = $Label\n"
    lines = {f["line"] for f in review_gdscript(gd, 4)["findings"]}
    assert lines == {3, 5}


def test_pr_review_reads_the_reviewed_revision(tmp_path):
    import subprocess as sp

    from agents.pr_review import run_review

    def git(*args):
        sp.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "Assets").mkdir()
    f = tmp_path / "Assets" / "Hud.cs"
    f.write_text(cs("void A() {}"))
    git("add", ".")
    git("commit", "-qm", "base")
    f.write_text(cs('void A() {}\nvoid B() { var c = new AndroidJavaObject("x"); }'))
    git("commit", "-qam", "add android call")
    head = sp.run(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    git("checkout", "-q", "HEAD~1")  # the working tree is on the old revision
    result = run_review(str(tmp_path), base="HEAD", head=head, use_graph=False)
    assert any(
        "AndroidJavaObject" in (x.get("title") or "") for x in result["findings"]
    )


def test_round3_cases():
    cross = cs("""
        #if UNITY_ANDROID && !UNITY_EDITOR
        void OnEnable() { Bus.OnTick += Beat; }
        #endif
        #if UNITY_IOS && !UNITY_EDITOR
        void OnDisable() { Bus.OnTick -= Beat; }
        #endif
        void Beat() {}
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(cross))
    same = cs("""
        #if UNITY_ANDROID && !UNITY_EDITOR
        void OnEnable() { Bus.OnTick += Beat; }
        void OnDisable() { Bus.OnTick -= Beat; }
        #endif
        void Beat() {}
        """)
    assert "unity_event_not_unsubscribed" not in _rules(review_unity_csharp(same))
    nested = cs("""
        void OnEnable() { Bus.OnTick += Beat; }
        void Beat() {}
        class Inner { void Off() { Bus.OnTick -= Beat; } void Beat() {} }
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(nested))
    literal = cs(
        '#if UNITY_ANDROID == true && !UNITY_EDITOR\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert review_unity_csharp(literal)["findings"] == []


def test_round4_cases():
    editor_cmp = cs("""
        void OnEnable() { Bus.OnTick += Beat; }
        #if (UNITY_EDITOR) == true
        void OnDisable() { Bus.OnTick -= Beat; }
        #endif
        void Beat() {}
        """)
    assert "unity_event_not_unsubscribed" in _rules(review_unity_csharp(editor_cmp))
    reversed_cmp = cs(
        '#if true == UNITY_ANDROID && !UNITY_EDITOR\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert review_unity_csharp(reversed_cmp)["findings"] == []
    both = cs("""
        void OnEnable() { Bus.OnTick += Beat; }
        #if UNITY_EDITOR
        void OnDisable() { Bus.OnTick -= Beat; }
        #else
        void OnDestroy() { Bus.OnTick -= Beat; }
        #endif
        void Beat() {}
        """)
    assert "unity_event_not_unsubscribed" not in _rules(review_unity_csharp(both))
    odd = cs(
        '#if UNITY_ANDROID + 1\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert review_unity_csharp(odd)["findings"] == []  # unreadable: no verdict


def test_preprocessor_grammar():
    from agents.game_code import _cond

    def env_eval(expr, **env):
        return eval(
            _cond(expr), {"__builtins__": {}}, {"s_" + k: v for k, v in env.items()}
        )

    assert env_eval("UNITY_ANDROID == true == false", UNITY_ANDROID=False) is True
    assert env_eval("UNITY_ANDROID == true == false", UNITY_ANDROID=True) is False
    assert env_eval(
        "UNITY_ANDROID && true == !UNITY_EDITOR", UNITY_ANDROID=True, UNITY_EDITOR=False
    )
    assert _cond("A + 1") is None and _cond("(A") is None and _cond("") is None
    chained = cs(
        '#if UNITY_ANDROID == true == false\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert "unity_android_api_unguarded" in _rules(review_unity_csharp(chained))
    mixed = cs(
        '#if UNITY_ANDROID && true == !UNITY_EDITOR\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert review_unity_csharp(mixed)["findings"] == []


def test_symbols_named_like_literals_and_deep_nesting():
    true_symbol = cs(
        '#if UNITY_ANDROID == True && !UNITY_EDITOR\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    assert "unity_android_api_unguarded" in _rules(review_unity_csharp(true_symbol))
    deep = "(" * 210 + "UNITY_ANDROID && !UNITY_EDITOR" + ")" * 210
    code = cs(
        "#if " + deep + '\nvoid A() { var c = new AndroidJavaObject("x"); }\n#endif'
    )
    review_unity_csharp(code)  # no RecursionError; unreadable gives no verdict
