# RushingTech Agents

**AI agents for solo full-stack operators with OpenAI & Anthropic (Claude) support.**

Twenty-seven specialized agents (132 tools total) that understand React/Node/Express, FastAPI, React Native/Expo, Unity and Godot games, Google Play and App Store Connect, Stripe, Railway, Roblox/Luau, infrastructure, compliance, supply-chain risk, and security hardening. Dual-provider support, Claude-powered UI generation, and a no-API-key CLI expose the deterministic checks directly.

Built for the workflow at [Rushing Technologies](https://rushingtechnologies.com) — one person, every layer, real software that ships.

## 🆕 Version 2.19.0 — game code review (Unity C#, Godot, Luau)

`code_review` gains two deterministic tools, and `scan` and the PR review run
them:

- **`review_unity_csharp`**:
  - Android/iOS native calls outside their `#if` guards (they throw in the
    Editor and on the other platform).
  - Events subscribed and never unsubscribed, and lambdas subscribed to
    events (they can never be removed).
  - Per-frame lookups, allocations and logging in `Update`.
  - `async void`.
  - Reflection by name that IL2CPP stripping breaks, unless a link.xml or
    `[Preserve]` covers it.
  - Whole saves stored in PlayerPrefs.
- **`review_gdscript`**: Godot 3 syntax in a Godot 4 project, and node
  lookups and awaits in `_process`.
- **The PR review** has a new "game" reviewer. It runs these checks, and the
  Luau analyzer's per-file rules, on each changed `.cs`/`.gd`/`.luau` file,
  and comments only on changed lines.
- **`scan`** skips engine-generated folders (`Library`, `Temp`, `Logs`,
  `obj`, `.godot`) and, inside a Unity project, its platform exports and
  vendored SDKs. A Unity project's scan went from over ten minutes to
  seconds.

## 🆕 Version 2.18.0 — what actually ships

**`agents artifact-audit <file>`** reads the built artifact, not the source:

- **Android App Bundle**: decodes the merged manifest (aapt2 protobuf, no
  tools needed) and checks package, versionCode (against the stamp and Play),
  target API, debuggable, cleartext traffic, components missing
  `android:exported` (including ones a library added), sensitive permissions a
  library merged in, ARM64 native code, the upload signature, and the base
  module against Play's 200 MB limit.
- **iOS .ipa or zipped Xcode export**: bundle id (build-setting placeholders
  resolved from the app target), version and build, export compliance, empty
  permission strings, the AdMob app id when the SDK is present, and a
  development push entitlement in a store build.

`agents android-audit --check-bundle` now runs the bundle checks too.
MobileDeployAgent gains `audit_built_artifact` and `audit_expo_updates`
(runtimeVersion policy, updates.url, and channels per EAS profile after
`extends` — a test profile sharing production's channel is flagged), and
`agents scan` runs the Expo check on any `app.json`. The EAS review reads the
effective production profile, so settings inherited through `extends` count.

## 🆕 Version 2.17.0 — Android release audits and field notes

**`agents android-audit`** checks a Unity game's Android release before a Play
upload — offline, no key, exit code for scripts:

```bash
agents android-audit ~/mygame                                   # settings, manifest, Play Games ids
agents android-audit ~/mygame-android --check-bundle \
    --play-version-codes "$(play-publish codes com.example.game)" \
    --expected-commit "$(git -C ~/mygame rev-parse HEAD)"     # the built bundle too
```

It flags Mono or missing ARM64, a target API below Play's floor (or left on
"automatic"), predictive back left on, signing passwords in ProjectSettings,
manifest merge and exported-activity errors, AD_ID left in, a Play Games
project or id that doesn't match the configuration, and a bundle whose
versionCode Play already has or whose commit isn't the release. Values a build
script sets at build time count as set. MobileDeployAgent exposes it as the
`audit_android_release` tool.

**Field notes** (`agents/field_notes.py`): every agent's brief is widened with
the areas it now covers (Unity and Godot games, Cloudflare Workers and D1,
Play Console and App Store Connect, both sign-ins on both platforms) and the
lessons behind them. BaseAgent appends them to each system prompt;
`scripts/sync_field_notes.py` writes the same text into each Claude Code
mirror, and a test fails when a mirror falls behind.

## 🆕 Version 2.16.0 — hosted service (`agents serve`)

The dashboard, the GitHub webhook receiver, and `/health` now run as one
service, so a single Railway deployment (or `docker compose up dashboard`)
serves all of it:

```bash
pip install 'rushingtech-agents[web]'
agents serve                 # http://0.0.0.0:8000 — reads $PORT / $HOST / $AGENTS_DB
```

- `GET /` dashboard, `GET /api/summary|findings|events`, `GET /health`,
  `GET /ready`, `POST /webhook` (HMAC-verified GitHub `pull_request` events).
- A webhook scan is **recorded into the evolution store** the dashboard reads,
  so a PR event shows up on the dashboard and the SSE feed, and
  `agents feedback <agf_id> dismiss` works on it like any local finding.
- Without `GITHUB_WEBHOOK_SECRET` the webhook route answers 503 with the
  reason; everything else keeps serving.
- Fixed: the dashboard queried columns the evolution store never had and
  silently showed zero findings. It now reads the real schema.
- **Run agents from the page**: with `DASHBOARD_TOKEN` set on the service,
  the *Run agents* panel scans any GitHub repository (shallow clone on the
  server, pick the agents, results recorded and linked to the exact
  file:line on GitHub) or runs one check on pasted code — dropdowns for
  agent and tool, fields generated from the tool's schema. Public page,
  so both endpoints (`POST /api/run`, `POST /api/scan`) require the token.
- `Dockerfile.server` + `railway.toml` deploy it (non-root, gunicorn, volume
  at `/data`); the tag pipeline also publishes
  `ghcr.io/mrnickrushing/agents-server`. Runbook: [`docs/deploy.md`](docs/deploy.md).
- Repo hygiene pass: `FleetPolicyAgent` is now registered in the CLI (it was
  exported and documented but unreachable — 23 agents, 111 tools);
  `luau-scan --rules` accepts the rule ids the report actually prints
  (`unresolved_require`, `rojo_*`, `unread_definition_field` used to be
  silently ignored); every Python agent has a `.claude/agents/` mirror again
  (10 were missing); `validate_accessibility`/`apply_design_token` no longer
  advertise their *outputs* as input parameters; the Drizzle primary-key check
  is per table instead of per file; `agents prospect-report` wraps
  `python -m agents.prospect_report`; `example.py` runs again. No Dependabot
  on this repo by decision — `agents fix` refreshes action pins instead.

## 🆕 Version 2.15.0 — PyPI + container distribution

After the first signed release is published, install from PyPI:

```bash
pip install rushingtech-agents
```

Until then, install from source:

```bash
pip install "git+https://github.com/mrnickrushing/agents.git"
```

After a tagged container release, run from GHCR:

```bash
docker run --rm -v "$(pwd)":/app ghcr.io/mrnickrushing/agents scan --path /app --fail-on never
```

## 🆕 Version 2.12.0 — `agents fix`, and cheaper triage

**`agents fix`** applies the findings that are mechanical — the ones with
exactly one correct fix that is the same fix everywhere:

- **Pin actions** to the SHA their tag points at, tag kept as a comment so
  the pin stays readable and re-running `agents fix` can refresh it. A tag that cannot be resolved is left alone
  and reported: rewriting it to a guess would break the workflow while
  looking like a security improvement.
- **Scope workflow tokens** — a least-privilege top-level `permissions:` for
  workflows that have none, plus `security-events: write` on any job that
  uploads SARIF. That second half is not optional; without it, restricting
  the token turns a passing security scan into a failing one.
- **Document env vars** the code reads but `.env.example` never mentions —
  the "works locally, dies on deploy" failure, caught before the deploy.
- **Harden compose** — database ports to loopback, stock passwords
  parameterized with today's literal as the default, so local behaviour is
  unchanged and the file simply stops being reusable with a real password.

Dry run is the default and writes nothing; `--apply` re-validates every
workflow afterwards and exits non-zero if the YAML no longer parses. Every
fixer is idempotent. This began as a throwaway script that hardened fifteen
repositories in one pass (156 actions pinned, 21 tokens scoped, ~90 env
vars documented) and earns a place here because the rule behind most of
that work, `config_audit.audit_workflow`, scores **100% precision** against
recorded verdicts.

Deliberately absent: Dockerfile `USER` fixes. Each needs a judgment about
what the runtime writes and where its toolchains cache — Playwright installs
browsers into the invoking user's home, so adding `USER app` without first
pinning `PLAYWRIGHT_BROWSERS_PATH` produces an image that builds and then
fails at runtime. A fixer right nine times in ten is worse than none.

**Triage now costs one call per file, not one per finding — and the cost was
quadratic, not linear.** Findings within an entry share a file and a rule,
so they are judged together. The old loop made one call per finding *and*
keyed the conversation by file+tool, so BaseAgent's history accumulated:
finding #2 re-sent finding #1's whole prompt (file included), #3 re-sent
both, and so on. A 27-finding entry sent **378 copies of one source file**.
Across this fleet that is 775 file-copies where 299 would do. Conversations
are now also reset after every verdict — a verdict is a one-shot judgement,
not a dialogue — which additionally stops the agent holding every file it
has read in memory for the length of a run. Verdicts return as an indexed
array so a short response degrades to UNKNOWN rather than sliding verdicts
onto the wrong findings.

## 🆕 Version 2.11.0 — The scanner earns belief

**`agents precision`** — per-rule precision from every recorded verdict
(human `feedback`, the MCP's `record(kind="verdict")`, or scan-time LLM
triage). Rules with enough verdicts to mean something get scored; precision
over a handful of data points is a coin toss with a decimal, so under five
verdicts nothing is scored at all.

**`agents precision --write-trust`** — the self-correcting part. A scored
rule below 50% precision is written into a trust map that every subsequent
scan consults: its findings keep appearing (the rule might be fixed
tomorrow) but demote to INFO, carry their original severity in
`pre_demotion_severity`, and say why (`"rule precision 20% over recorded
verdicts"`). A detector that is wrong more than half the time it is judged
costs more attention than it saves — now that costs it its severity
automatically, instead of costing the operator their trust in the whole
report. First live run found one: `validate_accessibility`, 0-for-12.

## 🆕 Version 2.10.0 — Config surfaces, and a prospect-facing report

**`config_audit` — the files the code scanners never opened.** A fleet
baseline showed 368 findings and *zero* from Dockerfiles, docker-compose, 41
GitHub workflow files, 12 Android manifests, 11 plists, wrangler.toml, or
Railway config — not because they were clean, but because the text-candidate
gate never let those files reach a rule. New agent, eight checks, all pure
heuristics (no API key, so they run in CI where it matters):

- **Dockerfile**: final stage running as root, unpinned base images,
  secrets baked in via ENV/ARG, `curl | sh`.
- **docker-compose**: privileged containers, databases published to all
  interfaces, committed dev credentials.
- **Workflows**: unpinned actions (third-party graded above first-party),
  missing `permissions:`, `pull_request_target` + checkout, expression
  injection from event titles into `run:`.
- **AndroidManifest**: cleartext traffic, `debuggable`, `allowBackup`,
  exported services/receivers/providers with no permission gate. Debug-variant
  manifests are exempt — cleartext there is how Metro works.
- **Info.plist**: ATS disabled. **wrangler.toml**: secrets in `[vars]`.
- **railway config**: a `healthcheckPath` no route in the repo serves — the
  misconfiguration that burned $40/month polling a 404 every 15 minutes.
- **.env.example**: real-looking secret values committed, and env vars the
  code reads that the example never documents (the "works locally, dies on
  Railway" failure, caught before the deploy).

**Reality-corrected before shipping, per the session-12 rule.** The first
fleet run produced seven "committed secret" HIGHs — every one a placeholder
(`change-me-in-production`, `REPLACE_WITH_...`) the old pattern missed — plus
a stage alias flagged as an unpinned image, a `/ready` healthcheck flagged
because the config sat in `infra/` away from the code, and debug-manifest
cleartext flagged as if it shipped. All fixed and pinned by tests; the final
fleet pass is 129 findings (3 HIGH, 48 MEDIUM, 78 LOW) with each HIGH
verified by hand.

**`prospect_report` — a scan rendered for someone deciding whether to hire
you.** `python -m agents.prospect_report report.json --company "Acme"` groups
findings into themes with business-consequence copy. Counts are unmodified
scanner output; file paths, line numbers, and rule ids never reach the page —
the document is designed to be forwarded, and a teaser that maps every
weakness is both a free audit and a liability for the prospect. An empty scan
says "no findings" rather than padding.

## 🆕 Version 2.9.0 — Every agent reachable from Claude Code, plus opt-in CI/pre-commit gating

- **6 missing Claude Code subagent mirrors added**: `.claude/agents/` previously only mirrored 6 of the 12 Python agents. Added `auth-security-reviewer`, `api-architect`, `database-architect`, `infra-monitor`, `mobile-deploy-advisor`, and `roblox-auditor` so every domain this package covers is now reachable as a subagent inside a Claude Code session, not just from the standalone Python API/CLI.
- **`agents-scan` Claude Code skill**: wraps `agents.cli scan`/`luau-scan` so a session can run either and correctly interpret the JSON report — the `coverage` trust boundary, triage vs. learned-feedback dismissals, and the `agf_*` feedback loop — without remembering CLI flags.
- **`scan --fail-on` for CI/pre-commit gating**: `scan` now supports the same `--fail-on {CRITICAL,HIGH,MEDIUM,LOW,never}` threshold `luau-scan` already had. Default is `never` (report-only; exits 0 regardless of findings), so nothing changes for existing callers — pass e.g. `--fail-on HIGH` to make the process exit non-zero when a finding not individually dismissed by triage or learned feedback meets the threshold. The check is evaluated per finding, not per file — a file with one dismissed and one still-active finding blocks correctly on the active one alone.
- **Ready-to-adopt pre-commit hook and CI template**: `scripts/pre-commit-agents-scan.sh` (plain git hook or `pre-commit` framework) and `.github/workflows/agents-scan.yml` (reusable GitHub Actions workflow, callable via `uses:` from any project) — both opt-in and report-only (`--fail-on never`) by default until deliberately switched to a blocking threshold. See `docs/pre-commit-and-ci.md`.

## 🆕 Version 2.8.0 — Runtime-aware Roblox scans

- **Dependency-aware reproducibility gaps**: a dependency-free `package.json` no longer produces a misleading missing-lockfile warning; projects with declared dependencies still require a recognized lockfile.
- **Roblox project-script coverage**: Node validation/build scripts that spawn commands receive a dedicated safety check, so Roblox projects no longer leave `scripts/typecheck.mjs` outside specialized coverage.
- **Opt-in runtime verification**: `scan --runtime` runs the declared `npm test` script without a shell, or an explicit `--runtime-command`, and records the exit code, duration, and bounded output tail. Runtime execution is opt-in because it executes project code.

## Luau static analysis (`luau-scan`)

Deterministic whole-repository checks for any Roblox/Luau project. **No API
key, no model call, no network** — it runs in about a second, so it belongs in
a pre-commit hook or a CI step rather than an agent invocation.

```bash
pip install -e ~/agents          # once, so it resolves from any repo
cd ~/my-other-game
python -m agents.cli luau-scan .                 # human-readable
python -m agents.cli luau-scan . --json          # machine-readable
python -m agents.cli luau-scan . --fail-on HIGH  # CI gate (default)
python -m agents.cli luau-scan . --rules call_arity unresolved_require
```

It exists because of a specific outage. A builder function gained a required
parameter, one call site was not updated, Luau passed `nil`, and the service
that owned an entire game region failed to initialize — shipping that way
through nine published versions. The test suite could not catch it: it only
asserted modules were *present* in the built place, and the type checker ran
on a platform that could not see the file.

That is not a judgement call a model should be asked to make. It is arithmetic
on argument counts, so it is done exactly instead.

| Rule | Severity | Catches |
|---|---|---|
| `call_arity` | HIGH | Call passing fewer arguments than the function requires |
| `use_before_definition` | HIGH | `local function` called above its definition (not hoisted) |
| `unresolved_require` | HIGH | `require` naming a module that no longer exists |
| `findfirstchild_nil` | HIGH | `FindFirstChild(...)` indexed with no nil check |
| `player_chatted` | HIGH | `Player.Chatted`, which never fires under TextChatService |
| `rojo_missing_path` | HIGH | `$path` pointing at a directory that does not exist |
| `rojo_server_in_client` | HIGH | Server source mapped into a client-visible service |
| `unprotected_async` | MEDIUM | Datastore/asset/teleport calls with no nearby `pcall` |
| `unanchored_part` | MEDIUM | Parts built in a file that never sets `Anchored` |
| `shadow_light_in_loop` | MEDIUM | Shadow-casting lights created in a loop (Future lighting cost) |
| `connection_leak` | MEDIUM | Per-frame connection whose handle is discarded |
| `per_frame_allocation` | MEDIUM | `GetChildren`/`GetDescendants` inside a frame callback |
| `gameplay_clock` | MEDIUM | `os.time()`/`tick()` used for timing that crosses the network |
| `deprecated_api` | MEDIUM | `:Remove()`, and `Instance.new` parenting before properties |
| `rojo_lighting_unset` | MEDIUM | `Lighting.Technology` never declared (unsettable from script) |
| `unread_definition_field` | MEDIUM | Authored content fields nothing ever reads |
| `deprecated_scheduler` | LOW | `wait`/`spawn`/`delay` globals |
| `missing_strict_mode` | LOW | Type annotations without `--!strict` |
| `scattered_asset_ids` | LOW | Inline `rbxassetid` literals outside a registry |

On its first run against a 153-file production game it reported **13 findings
of which 12 were false positives** — a method named `spawn`, throttled frame
callbacks, a type schema read as content, startup connections read as leaks,
and a deliberate legacy-chat fallback. All five rules were tightened and the
shapes kept as regression tests. It now reports 3, all genuine.

**Precision is the design constraint, not coverage.** A checker that cries
wolf gets muted, and muting takes the working rules down with it — so every
rule declines to report when it cannot be sure. Each one is tested twice:
once that it fires on a real defect, once that it stays silent on correct
code. On a 153-file production game it reports 13 findings, and the first
version of the connection rule flagged fourteen correct call sites before
being tightened.

The same checks are available to `RobloxAuditAgent` as the
`scan_repository_statically` tool.

## 🆕 Version 2.7.0 — Roblox/Luau coverage expansion

Grounded against Roblox's own Creator Hub docs (security tactics, DataStore request-budget limits, TextService/TextChatService filtering, MarketplaceService purchase flows) rather than assumption, plus a fix for a stripping bug the new checks exposed.

- **Two new checks**: `audit_text_filtering` catches a remote handler that re-broadcasts a textual-looking argument (`FireAllClients`/`FireClient`) with no `TextService`/`TextChatService` filtering call — unfiltered player-authored text reaching other players violates Roblox's content policy. `audit_admin_backdoor` catches privileged/admin access gated by comparing `player.Name`/`player.DisplayName` to a hardcoded string instead of `player.UserId` — `DisplayName` is entirely player-chosen, and there are real incidents of someone renaming themselves to match a name-based owner check and getting full admin.
- **`audit_datastore_usage` now catches request-budget risk**: a DataStore call inside a loop over many players/keys with no `GetRequestBudgetForRequestType` check or `task.wait` stagger — the request budget is shared per experience across every server, so one server bursting past it throttles saves everywhere.
- **`review_receipt_processing` now catches Developer Product grants issued from `PromptProductPurchaseFinished`** instead of `ProcessReceipt` — Roblox's own guidance is explicit that the prompt-finished event only reflects UI closure, not a confirmed backend transaction, so granting there can pay out a purchase that later fails or miss one that settles after the prompt closes. (Game Passes are different — `PromptGamePassPurchaseFinished` + a rejoin-time `UserOwnsGamePassAsync` check is the correct pattern for those, and isn't flagged.)
- **`audit_performance_patterns` now catches `FindFirstChild("literal")` inside a per-frame connection**, the same caching gap as the existing `game:GetService(` check.
- **Bug fix**: the Luau noise-stripper used by every block-boundary check was deleting string literals *including their quote characters*, so any check that needs to know a literal is present (not just absent-of-comment-noise) — the new admin-backdoor and FindFirstChild checks — could never match. String literals now collapse to an empty `""`/`''` instead of disappearing outright.

## 🆕 Version 2.6.0 — Roblox/Luau support

- **🎮 Roblox Audit Agent**: the first non-web/mobile agent in this project. Reviews Roblox/Luau source and Rojo project files for the exploit surface that's specific to Roblox — RemoteEvent/RemoteFunction handlers that trust client-supplied player identity instead of the engine-trusted sender argument, missing input validation/rate limiting, client-side writes to authoritative state (leaderstats, DataStore), a Rojo `*.project.json` tree that maps server-only source into a client-visible service (ReplicatedStorage, StarterPlayer, StarterGui, StarterPack, Workspace, ReplicatedFirst) where any exploiter can read it, DataStore calls missing pcall/xpcall or a `BindToClose` save, a `GetAsync`+`SetAsync` read-modify-write race that should be `UpdateAsync`, signal `:Connect(` leaks (a per-frame RunService signal nested in `PlayerAdded`/`CharacterAdded` with no `:Disconnect(` anywhere, or a connection made inside a loop body), deprecated `wait()`/`spawn()`/`delay()`, an unyielding `while true do`, and `MarketplaceService.ProcessReceipt` callbacks missing the required `Enum.ProductPurchaseDecision` return, `PurchaseId` idempotency, or a pcall-wrapped grant.
- **Real Lua block boundaries, not character windows**: every other agent's "is X inside Y" checks use a fixed character window after the trigger, which is good enough for JS/Python's brace- and indentation-heavy style but silently misjudged Lua's `do`/`if`/`function`/`repeat` ... `end`/`until` blocks (initial windowed drafts of this agent both missed a real bug placed just past the window and, in the other direction, flagged code that ran *after* a loop as if it were still inside it). `roblox_audit` walks real block-opening/closing keywords with a stack to find the exact boundary instead of guessing a window size.
- **CLI scan support**: `.lua`/`.luau` are now recognized code extensions and `*.project.json` triggers the Rojo structure check, so `agents.cli scan --path ~/your-roblox-game` picks these up automatically alongside the existing agents. Wally's `Packages`/`DevPackages`/`ServerPackages` dependency output is excluded the same way `node_modules` is.

## 🧠 Version 2.5.0 — Agents That Learn

- **Persistent scan history**: every scan is recorded in a local SQLite database with the detector version, project identity, findings, and triage evidence.
- **Stable, revision-aware finding IDs**: the same finding in unchanged source keeps the same `agf_*` ID. Editing the reviewed file changes the ID, preventing an old dismissal from suppressing changed code.
- **Human feedback loop**: confirm or dismiss a finding once and that verdict is applied to future scans of the same revision. Human decisions outrank model triage, and learned decisions remain visible in reports.
- **Measurable quality**: `agents eval` reports labeled findings, actionable precision, per-detector outcomes, and LLM triage agreement. Recall is deliberately not invented from scan feedback; the report explains when a labeled clean-file corpus is required.
- **Safe evolution boundary**: agents learn project-specific verdicts automatically, but never rewrite or promote their own detector code. Detector changes still go through tests, review, and version control.

## 🆕 Version 2.4.0 — What's New

- **One-shot scan restored and broadened**: `scan` now routes project evidence through all ten review-capable agents across security, auth, billing, mobile, API, database, infrastructure, deployment, code, and accessibility. The scaffolder is reported explicitly as generation-only instead of being silently omitted.
- **Evidence-backed completeness contract**: every report records checks run, agents exercised/not applicable, skipped or unreadable files, detector failures, untested code, missing CI/lockfiles, and files with no targeted rule. A zero-finding scan is labeled `static-clean-runtime-unverified`; skipped files or detector failures make it `incomplete`.
- **High-confidence project integrity checks**: Python syntax, strict JSON syntax, and unresolved merge-conflict markers run independently of framework discovery.
- **Cross-file and project-level context**: local wrappers are followed for pagination, health checks, error boundaries, and RevenueCat; Express 5 and `express-async-errors` are recognized at the workspace level.
- **Lower false-positive rate**: discovery ignores API names in comments and strings, generated `dist-*`/`build-*` trees and test implementations are excluded from behavioral review, and JWT, APNs, RevenueCat, billing receipt, migration, N+1, accessibility, and async-route checks use narrower evidence.
- **Per-finding LLM triage**: each candidate is confirmed or dismissed independently, so one real bug no longer forces every other finding in the same file to remain active.

## 🆕 Version 2.3.0 — What's New

- **🔬 LLM triage for `scan`**: the heuristic checks are fast and free but can't see outside the one file they're looking at, so a decent share of what they flag turns out to be handled correctly in a different file (a nonce hashed client-side and verified server-side, a token whose expiration is enforced by the layer that issues it rather than the layer that only verifies it, etc.). `scan` now automatically runs a second-pass triage over its own findings with a real model — one that can read other project files via a `read_project_file` tool before deciding — whenever `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is set. No key set → nothing changes, still fully heuristic. See `agents/triage.py` and `--triage`/`--no-triage` below.

## 🆕 Version 2.2.0 — What's New

- **🌐 API Architect Agent**: pagination affordances, error response shape consistency, status code correctness, OpenAPI stub generation
- **🗄️ Database Architect Agent**: index coverage on FK columns, migration safety against populated tables (Alembic + raw SQL), N+1 query detection, missing unique constraints
- **📈 Infra Monitor Agent**: Sentry setup review (DSN handling, sampling, PII), health-check depth (does it verify the DB, or just return 200?), error boundary coverage, alert rule design
- **🔎 6 new SecurityAuditAgent checks**: `audit_sql_injection`, `audit_xss_patterns`, `audit_csrf_protection`, `audit_input_validation`, `audit_file_upload`, `audit_websocket_auth` — these were listed in earlier docs but never actually implemented; now real and validated against production code
- **CodeReviewAgent's existing tools wired into `cli.py scan`** — `review_express_route`, `review_react_component`, `review_drizzle_schema`, `review_zod_validation`, `review_expo_integration` now actually run as part of a scan instead of sitting unused
- **More heuristic accuracy fixes found during this pass**: a case-mismatch bug that made the push-notification permission check fire 100% of the time regardless of whether permissions were requested; `expo` matching inside "export"; SQL-injection keyword matching bare English words ("update" in a sentence); a JS-route reviewer (`review_express_route`) firing on Python/FastAPI files because `@router.get(...)` coincidentally contains the same substring as Express's `router.get(`, telling Python code to "add Zod validation"

## 🆕 Version 2.1.0 — What's New

- **🔐 Auth Security Agent**: JWT refresh rotation, Apple Sign-In (nonce/JWKS/audience), Google OAuth, shared-secret app gates, biometric auth
- **📱 Mobile Deploy Agent**: EAS build config (incl. hardcoded-secret detection), Codemagic workflows, App Store/Play submission checklists, RevenueCat setup
- **🖥️ CLI**: `python -m agents.cli` calls the deterministic tool handlers directly — no LLM API key needed. `scan` auto-discovers relevant files in a project and runs the matching checks.
- **🔁 Multi-round tool calling**: `run()` now loops on chained tool calls instead of stopping after one round trip
- **🩹 Heuristic accuracy fixes**: several checks (JWT expiry, CORS, accessibility, billing auth) previously matched on overly broad substrings (e.g. "exp" matching "express") and rarely fired — tightened across the board and validated against real code
- **🐍 Python/FastAPI awareness**: `scan_dependencies` now handles `requirements.txt`, `analyze_helmet_config` scans raw source (not just hand-built JSON), `audit_cors_config` recognizes FastAPI's `CORSMiddleware`

## The Agents

| Agent | Provider | What It Does |
|---|---|---|
| **SecurityAuditAgent** | OpenAI, Anthropic | Helmet config (incl. raw source), OWASP Top 10, JWT vulnerabilities (Node + Python), SQL injection, XSS, CSRF, file upload, WebSocket auth, dangerous-sink input validation, npm/pip dependency scanning, CORS (Express + FastAPI) |
| **AuthSecurityAgent** | OpenAI, Anthropic | JWT refresh rotation/revocation, Apple Sign-In (nonce/JWKS/issuer/audience), Google OAuth CSRF, shared-secret app gates (x-api-key), biometric auth |
| **StripeBillingAgent** | OpenAI, Anthropic | Webhook handler review, subscription model design, RevenueCat sync, billing security audit, receipt validation, dunning management, disputes, coupons, tax |
| **RailwayDeployAgent** | OpenAI, Anthropic | CI/CD workflows (GitHub Actions, Codemagic, EAS), platform configs (Vercel, Cloudflare), Sentry integration, migrations, monitoring alerts, backup strategies |
| **MobileDeployAgent** | OpenAI, Anthropic | EAS build profile review (hardcoded secrets, production hardening), Codemagic code-signing hygiene, App Store/Play submission checklists, RevenueCat SDK setup |
| **CodeReviewAgent** | OpenAI, Anthropic | Express routes, React/Expo components, Drizzle schemas, Zustand stores, Socket.io handlers, Celery tasks, API design, performance, accessibility, tests |
| **LLMSecurityAgent** ⭐ NEW | OpenAI, Anthropic | Audits code that *calls* a model — untrusted input spliced into the system prompt (OWASP LLM01), uncapped token spend and unbounded loops (denial of wallet), API keys reaching the client bundle (`dangerouslyAllowBrowser`, `NEXT_PUBLIC_*`), model output rendered or executed without validation, and model-callable tools that run unvalidated arguments |
| **TestQualityAgent** ⭐ NEW | OpenAI, Anthropic | Audits the tests themselves — bodies that assert nothing and cannot fail, sleep/clock/network/randomness flakiness, assertions that only prove a mock was called, and tests disabled with no recorded reason |
| **DocsDriftAgent** ⭐ NEW | OpenAI, Anthropic | Repository-wide documentation drift — CLI commands shown in the README that are not registered, env vars read but undocumented (or documented and read nowhere), and doc links pointing at files that no longer exist |
| **PRReviewAgent** ⭐ NEW | OpenAI, Anthropic | Whole-repo pull request review — graph-indexed cross-file impact (callers a signature change breaks), convention drift from what the repo already does, security/logic/performance/dependency/test-coverage reviewers running in parallel, `greptile.json` + `.greptile/` config, P0/P1/P2 inline comments, 0–5 confidence scoring, Mermaid diagrams, and auto-approve decisions |
| **APIArchitectAgent** ⭐ NEW | OpenAI, Anthropic | Pagination affordances, error response shape consistency, status code correctness, OpenAPI stub generation |
| **DatabaseArchitectAgent** ⭐ NEW | OpenAI, Anthropic | Index coverage (Drizzle + SQLAlchemy 2.0), migration safety against populated tables, N+1 query detection, missing unique constraints |
| **ConfigAuditAgent** | OpenAI, Anthropic | Docker, workflow, mobile-platform, Railway, environment, framework, and web-server configuration auditing |
| **FleetPolicyAgent** | OpenAI, Anthropic | Cross-repository policy consistency and dependency-update controls |
| **FlowAuditAgent** ⭐ NEW | OpenAI, Anthropic | Async flow/state-machine checks for OAuth state, payment/subscription idempotency, retries/backoff, upload cleanup, and concurrency hazards |
| **FrontendPerformanceAgent** ⭐ NEW | OpenAI, Anthropic | Bundle-size leaks, render-efficiency checks, image optimization hints, and deeper accessibility performance patterns |
| **IACSecurityAgent** ⭐ NEW | OpenAI, Anthropic | Terraform/Kubernetes/Docker infrastructure security checks for credentials, overly-permissive networking/RBAC, and encryption gaps |
| **SupplyChainAuditAgent** ⭐ NEW | OpenAI, Anthropic | Dependency provenance, pinning precision, transitive bloat signals, and risky supply-chain version/source patterns |
| **ComplianceAuditAgent** | OpenAI, Anthropic | Explicit SOC 2, HIPAA, GDPR, and PCI-DSS evidence mapping using repository-level evidence |
| **PostmortemAgent** | OpenAI, Anthropic | Incident-to-detector coverage analysis and prevention recommendations |
| **HealingAgent** | OpenAI, Anthropic | Previewed mechanical patches with test validation and rollback |
| **DetectorTrainer** | OpenAI, Anthropic | Feedback-driven detector evaluation and candidate rule training |
| **FigmaScaffoldAgent** | OpenAI, Anthropic | Figma design-token extraction and Expo/Railway scaffold generation |
| **InfraMonitorAgent** ⭐ NEW | OpenAI, Anthropic | Sentry setup (DSN, sampling, PII), health-check depth, React error boundary coverage, alert rule design |
| **RobloxAuditAgent** ⭐ NEW | OpenAI, Anthropic | RemoteEvent/RemoteFunction trust boundary and validation, client-side writes to authoritative state, Rojo project-structure leaks (server source shipped to clients), DataStore pcall/UpdateAsync/BindToClose/request-budget safety, connection-leak and per-frame caching detection, deprecated wait/spawn/delay and unyielding loops, MarketplaceService.ProcessReceipt/PromptProductPurchaseFinished review, TextService/TextChatService filtering gaps, Name/DisplayName-based admin backdoors |
| **ScaffolderAgent** | OpenAI, Anthropic | Project bootstrapping — Express APIs, React SPAs, Expo apps, FastAPI services, SaaS platforms, CI/CD configs |
| **UIGenerationAgent** ⭐ UPGRADED | Anthropic (Claude) | World-class UI design — design system/theme generation (color theory, type scale, motion, elevation), React/TypeScript component generation, multi-turn refinement, accessibility validation |

## CLI — use the checks without an API key

The tool handlers behind each agent are plain Python (regex/heuristic checks over a string), separate from the LLM planning loop. The CLI calls them directly:

```fish
# List every agent and its tools
python -m agents.cli list

# Run one check against a real file
python -m agents.cli run security_audit check_jwt_implementation --file code=backend/src/routes/auth.ts
python -m agents.cli run security_audit scan_dependencies --file package_json=backend/requirements.txt

# Auto-discover relevant files in a project and run the matching checks
python -m agents.cli scan --path ~/Vitality
python -m agents.cli scan --path ~/shield-ai --agents security_audit,auth_security --out report.json

# Run static checks plus an explicitly authorized project test command
python -m agents.cli scan --path ~/lastlight --runtime --no-triage --no-record
# Or provide a command when the project has no npm test script
python -m agents.cli scan --path ~/lastlight --runtime --runtime-command 'npm run test:luau' --no-triage --no-record
```

`scan` walks the project (skipping dependencies, generated output, caches, and virtual environments), matches files by name or executable evidence, runs every applicable deterministic review, and prints a severity-sorted report. Both forms are supported: `scan --path ~/project` and `scan ~/project`.

### Every subcommand

| Command | What it does |
|---|---|
| `agents list` | Every agent and its tools |
| `agents run <agent> <tool> [--arg k=v] [--file k=path] [--stdin k]` | Call one tool handler directly; `--file` reads a file into that argument, `--stdin` fills it from stdin |
| `agents scan [--path P] [--agents a,b] [--out report.json] [--fail-on SEV] [--runtime [--runtime-command CMD] [--runtime-timeout S]] [--triage/--no-triage] [--triage-model M] [--no-record] [--db PATH] [--knowledge-graph] [--durable-db PATH --workflow-id ID]` | Project scan. `--knowledge-graph` builds the AST call/import graph for cross-file taint paths; `--durable-db`/`--workflow-id` persist each step so a re-run resumes instead of repeating |
| `agents review [--path P] [--diff FILE\|-] [--base REV] [--head REV] [--strictness 1\|2\|3] [--comment-types logic,syntax,style] [--pr-json F] [--format markdown\|json] [--fail-on P0\|P1\|P2] [--no-graph] [--no-memory]` | Review a pull request with the graph-indexed reviewer swarm. Omit `--diff` to diff with git; `--fail-on` exits non-zero so CI can gate on it |
| `agents review-feedback <category> upvote\|downvote\|addressed\|ignored [--path P] [--note ...]` | Teach the reviewer which comment categories are worth surfacing. Security and breaking-change categories are never suppressed |
| `agents luau-scan [root] [--rules r1 r2] [--json] [--fail-on SEV]` | Roblox/Luau static analysis (rule ids as printed in the report) |
| `agents fix [path] [--apply] [--kinds pin-actions,workflow-permissions,env-example,compose]` | Mechanical fixes; dry run unless `--apply` |
| `agents feedback <agf_id> confirm\|dismiss --reason "..."` | Record a human verdict that outranks triage |
| `agents history [--project P] [--limit N]` / `agents eval [--project P]` | Recorded scans; precision/agreement metrics |
| `agents precision [--write-trust]` | Per-rule precision from verdicts; `--write-trust` demotes low-precision rules to INFO |
| `agents scaffold-app-from-figma --app-name N --output DIR [--figma-json F] [--payment-model M] [--force]` | Expo app + Railway backend from design tokens |
| `agents prospect-report <report.json> --company NAME [--out FILE]` | Prospect-facing HTML snapshot of a scan |
| `agents serve [--host H] [--port P] [--db PATH] [--threads N]` | Hosted dashboard + GitHub webhook receiver + `/health` (needs `[web]`) |

Every flag also has `--help`. Chaining tools across agents without the LLM loop:

```python
from agents.workflow import WorkflowOrchestrator

orch = WorkflowOrchestrator()
report = orch.run_chain(
    [("security_audit", "check_jwt_implementation", {"code": src})],
    auto_route=True,   # a JWT finding routes on to auth_security, a webhook one to stripe_billing, …
)
```

### Evolution loop — teach the agents from real outcomes

Scans are recorded by default in `~/.local/state/rushingtech-agents/evolution.db`. Only scan metadata, normalized findings, verdicts, and the report are stored—not source-file contents. Set `AGENTS_EVOLUTION_DB` or pass `--db` to choose another database; use `--no-record` for an ephemeral scan.

```fish
# Scan normally; each finding now includes a stable agf_* ID
python -m agents.cli scan --path ~/Vitality --no-triage

# Teach the system what happened
python -m agents.cli feedback agf_0123456789abcdefabcd dismiss \
  --reason "Authentication is enforced by the router middleware"
python -m agents.cli feedback agf_fedcba9876543210abcd confirm \
  --reason "Reproduced against the unauthenticated endpoint"

# Inspect history and measure detector quality
python -m agents.cli history --project ~/Vitality
python -m agents.cli eval --project ~/Vitality
```

On the next unchanged scan, prior feedback is printed as `learned:` evidence and false positives move to the auditable dismissed section. A source edit creates a new finding ID and requires a new decision. This makes learning useful without turning a stale exception into a permanent blind spot.

The evaluation output calls confirmed findings divided by all human-labeled findings **actionable precision**. It also compares model triage with human verdicts and breaks results down by detector. It does not claim recall: measuring missed findings requires a separate corpus containing known vulnerabilities and known-clean files.

The JSON report's `coverage` object is part of the result, not decoration. Before treating a clean run as meaningful, require `tool_errors: 0`, no `skipped_files`, no `verification_gaps`, and review `agents_not_applicable` plus production `files_without_targeted_checks`. Runtime execution is never implicit: without `--runtime`, `runtime_verification.status` is `not_requested`; with it, the report records the argv, exit code, duration, and bounded output tail. Static analysis and project tests still cannot prove the absence of integration, environment, Studio, or product-logic bugs; the confidence label makes that boundary explicit instead of presenting “no findings” as a guarantee.

### Triage — cut the false positives with a real model

Heuristics only ever see the one file they matched. That's enough to *find candidates* but not enough to know, say, that a file which merely verifies a JWT doesn't need to be the one setting its expiration — some other file issues the token and does that correctly. Triage re-examines every flagged file with an LLM that can pull in other project files on demand before it confirms or dismisses each finding.

```fish
# Runs automatically if ANTHROPIC_API_KEY or OPENAI_API_KEY is set — no flag needed
python -m agents.cli scan --path ~/Vitality

# Force it on/off explicitly
python -m agents.cli scan --path ~/Vitality --triage
python -m agents.cli scan --path ~/Vitality --no-triage

# Pick a provider/model
python -m agents.cli scan --path ~/Vitality --triage-provider openai --triage-model gpt-5
```

Confirmed findings stay in the main report with a `triage: CONFIRMED — <reason>` line; dismissed ones move to a "Dismissed as false positives by triage" section at the end with the model's reasoning, instead of vanishing outright — the verdict itself stays auditable. Triage evaluates each finding independently, even when one file has multiple candidates. This is opt-out-by-presence-of-key rather than a flag you have to remember: wire `agents` into a new project with an API key already in the environment (CI secret, local `.env`, whatever) and triage is just on.

## Install

```fish
# Clone and install locally
git clone https://github.com/mrnickrushing/agents.git
cd agents
pip install -e .
```

All shell snippets below are `fish`. All `python` blocks are Python code, not shell commands, and should be run with `python` or saved to a `.py` file first.

## Quick Start

### OpenAI Provider

```python
from agents import SecurityAuditAgent

# Uses OPENAI_API_KEY from environment
agent = SecurityAuditAgent(provider="openai")

result = agent.run("Audit my Express app — Helmet CSP is disabled and CORS is set to '*'")
print(result.content)
```

### Anthropic (Claude) Provider

```python
from agents import SecurityAuditAgent

# Uses ANTHROPIC_API_KEY from environment
agent = SecurityAuditAgent(
    provider="anthropic",
    model="claude-sonnet-4-6"
)

result = agent.run("Audit this Stripe webhook handler for security issues")
print(result.content)
```

### UI Generation (Claude-Powered)

```python
from agents import UIGenerationAgent

agent = UIGenerationAgent(
    api_key="sk-ant-...",
    provider="anthropic",
    model="claude-sonnet-4-6"
)

# Single turn — create a component
result = agent.run(
    "Create a responsive dashboard card with:"
    "- Title (string prop)"
    "- Metric value (number prop)"
    "- Trend indicator ('up', 'down', 'neutral')"
    "- Sparkline chart"
    "- Dark theme support"
    "- Fully accessible"
)
print(result.content)  # Complete React component code

# Multi-turn conversation
result = agent.run(
    "Now make the card clickable with hover effects",
    conversation_id="dashboard-card-123"
)
```

If you prefer OpenAI for UI generation, either omit `model` to use `gpt-5` or
pass an OpenAI model explicitly. Passing a Claude-only model with
`provider="openai"` raises an early error.

### Wireframe to Component

```python
import base64

agent = UIGenerationAgent(api_key="sk-ant-...")

# Load wireframe image
with open("wireframe.png", "rb") as f:
    image_data = base64.b64encode(f.read()).decode()

# Analyze wireframe and generate component
response = agent.process_wireframe(
    description="Create a navigation bar component",
    image_base64=image_data,
    media_type="image/png",
    conversation_id="navbar-dev"
)
print(response.content)
```

## Multi-Turn Conversations

All agents support conversation history with conversation IDs:

```python
from agents import UIGenerationAgent

agent = UIGenerationAgent(api_key="sk-ant-...")
conversation_id = "my-component-v1"

# Turn 1: Create initial component
agent.run("Create a stats card", conversation_id=conversation_id)

# Turn 2: Add features
agent.run("Add a trend indicator", conversation_id=conversation_id)

# Turn 3: Apply styling
agent.run("Make it dark-themed", conversation_id=conversation_id)

# Conversation history is maintained
print(f"Messages: {len(agent.history)}")

# Reset if needed
agent.reset(conversation_id=conversation_id)
```

Persist a conversation across agent instances with SQLite:

```python
from agents import UIGenerationAgent

agent = UIGenerationAgent(
    api_key="sk-ant-...",
    conversation_store_path="state/conversations.db",
)
agent.run("Create a stats card", conversation_id="stats-v1")
```

You can also override tool round limits per call:

```python
agent.run("Scaffold a dashboard", max_tool_rounds=8)
agent.run("Quick polish pass", max_tool_rounds=2)
```

Async callers can use `run_async()`:

```python
import asyncio
from agents import SecurityAuditAgent

async def main():
    agent = SecurityAuditAgent(provider="openai")
    result = await agent.run_async("Audit this Express app")
    print(result.content)

asyncio.run(main())
```

## Fleet Policy Checks

Cross-repo hygiene rules that generic linters don't know about — CI that
never runs on the default branch, forced package versions with no
matching `dependabot` ignore, missing dependency grouping, and similar
fleet-level drift. One tool, `run_fleet_policies`, takes a mapping of
relative path → file contents:

```python
from agents import FleetPolicyAgent

agent = FleetPolicyAgent()
report = agent.run_fleet_policies({
    ".github/workflows/ci.yml": open(".github/workflows/ci.yml").read(),
    "package.json": open("package.json").read(),
})
for finding in report["findings"]:
    print(finding["severity"], finding["rule"], finding["path"], finding["message"])
```

Or from the CLI: `agents run fleet_policy run_fleet_policies --file files=<json>`
where the JSON is that same path → contents mapping.

## Using Tools Directly (No API Key Needed)

Every agent has built-in tools you can call directly without an API key:

```python
from agents import SecurityAuditAgent, StripeBillingAgent, RailwayDeployAgent, UIGenerationAgent

# Security — analyze Helmet config
security = SecurityAuditAgent()
findings = security._tool_handlers["analyze_helmet_config"](
    config_json='{"contentSecurityPolicy": false}',
    framework="express"
)

# Billing — design subscription model
billing = StripeBillingAgent()
model = billing._tool_handlers["design_subscription_model"](
    product_name="MySaaS",
    tiers='[{"name":"Free","price_monthly":0},{"name":"Pro","price_monthly":29}]',
    mobile_iap=True,
)

# Deploy — get deployment checklist
deploy = RailwayDeployAgent()
checklist = deploy._tool_handlers["deployment_checklist"](
    project_type="saas_platform",
    platform="railway",
    has_stripe=True,
)

# UI Generation — validate accessibility
ui_agent = UIGenerationAgent()
validation = ui_agent._tool_handlers["validate_accessibility"](
    component_code="""
    <div onClick={handleClick}>
        <img src="icon.png" />
        <h4>Title</h4>
    </div>
    """,
    severity="serious"
)
print(f"Accessibility Score: {validation['overall_score']}/100")
```

## Provider Configuration

```python
from agents import SecurityAuditAgent

# OpenAI (default)
agent = SecurityAuditAgent(
    api_key="sk-...",
    provider="openai",
    model="gpt-5",
    temperature=0.3,
)

# Anthropic (Claude)
agent = SecurityAuditAgent(
    api_key="sk-ant-...",
    provider="anthropic",
    model="claude-sonnet-4-6",
    temperature=0.7,
)

# Using environment variables
# set -gx OPENAI_API_KEY "sk-..."
# set -gx ANTHROPIC_API_KEY "sk-ant-..."
agent = SecurityAuditAgent(provider="openai")  # Uses OPENAI_API_KEY
agent = SecurityAuditAgent(provider="anthropic")  # Uses ANTHROPIC_API_KEY
```

## Agent Details

### SecurityAuditAgent

**Security Domain Coverage (15 areas):**
- Helmet.js configuration analysis
- JWT implementation vulnerabilities
- Dependency scanning (npm/Python)
- CORS configuration audit
- Rate limiting review
- SQL injection detection
- XSS vulnerability audit
- CSRF token validation
- Input sanitization
- File upload security
- WebSocket auth audit
- SSL/TLS configuration
- Mobile security (iOS/Android)
- Session management
- Deployment hardening

**Key Tools:**
- `analyze_helmet_config` — Deep Helmet.js CSP and header analysis
- `check_jwt_implementation` — JWT token generation, rotation, storage audit
- `scan_dependencies` — Vulnerability scan of package.json/requirements.txt
- `audit_cors_config` — CORS wildcard detection and origin validation
- `generate_helmet_config` — Production-ready Helmet config with all headers
- `audit_rate_limiting` — Rate limiter configuration analysis
- `audit_sql_injection` — SQL injection vulnerability detection
- `audit_xss_patterns` — XSS vulnerability patterns
- `audit_csrf_protection` — CSRF token implementation review
- `audit_input_validation` — Input sanitization patterns
- `audit_file_upload` — File upload security review
- `audit_websocket_auth` — WebSocket authentication audit
- `audit_ssl_tls` — SSL/TLS configuration review
- `audit_mobile_security` — iOS/Android security patterns
- `generate_pen_test_report` — Penetration test report template

### AuthSecurityAgent ⭐ NEW

**Auth Flow Coverage:**
- JWT access/refresh rotation and reuse detection
- Apple Sign-In server-side verification (nonce, JWKS, issuer, audience)
- Google/social OAuth CSRF (state param) and token exchange security
- Shared-secret app gates (x-api-key pattern) — timing-safe comparison, no hardcoded fallback
- Biometric auth (Face ID / LocalAuthentication) — fallback and credential binding

**Key Tools:**
- `review_refresh_token_rotation` — refresh token reuse/rotation/hashing and algorithm-confusion checks
- `review_apple_sign_in` — nonce, JWKS signature verification, issuer/audience validation
- `review_oauth_flow` — CSRF state param, server-side token exchange, audience validation
- `audit_shared_secret_auth` — timing-safe comparison, hardcoded fallback detection
- `review_biometric_auth` — enrollment/fallback checks, credential binding (not a bare local gate)

### StripeBillingAgent

**Billing Lifecycle (14 areas):**
- Webhook handler security
- Subscription model design
- RevenueCat mobile-to-backend sync
- Billing security audit
- Receipt validation
- Dunning management
- Dispute handling
- Coupon/promo codes
- Metered billing
- Invoice reconciliation
- Trial lifecycle management
- Refund workflows
- Stripe Connect
- Tax compliance

**Key Tools:**
- `review_webhook_handler` — Stripe webhook security review
- `generate_webhook_handlers` — Complete webhook handler generation
- `setup_revenuecat_sync` — RevenueCat integration code
- `design_subscription_model` — Subscription tier configuration
- `audit_billing_security` — Billing security audit
- `review_receipt_validation` — Receipt validation code review
- `configure_dunning_management` — Dunning workflow setup
- `handle_dispute_responses` — Dispute response generation
- `setup_coupon_system` — Coupon configuration
- `configure_metered_billing` — Metered billing setup
- `reconcile_invoices` — Invoice reconciliation scripts
- `manage_trial_lifecycle` — Trial automation
- `configure_refund_workflow` — Refund handling configuration
- `setup_stripe_connect` — Stripe Express/Connect setup
- `configure_tax_settings` — Tax calculation and compliance

### RailwayDeployAgent

**Deployment Orchestration:**
- `diagnose_build_failure` — Railway/Vercel/Cloudflare/EAS build failure analysis from build logs
- `generate_railway_toml` — Railway deployment configuration
- `generate_docker_compose` — Docker Compose with Postgres/Redis/Celery services
- `deployment_checklist` — Pre-deployment checklist (Stripe, Sentry, CORS, rate limiting)
- `setup_env_vars` — Required environment variables for a given stack + integration set

### MobileDeployAgent ⭐ NEW

**EAS / Codemagic / App Store Readiness:**
- `review_eas_config` — flags literal secrets committed into `eas.json` build profiles, missing production hardening (autoIncrement, submit config)
- `review_codemagic_config` — code-signing hygiene (no inlined keys), trigger scoping, TestFlight/App Store submission steps
- `app_store_submission_checklist` — App Store/Play submission checklist (privacy labels, ATT, HealthKit disclosures, IAP readiness) by app category
- `review_revenuecat_setup` — Purchases.configure() timing, offerings error handling, restorePurchases(), entitlement-gated purchase flow

### PRReviewAgent ⭐ NEW

Reviews a pull request with the whole codebase in view, not just the diff.

**Three stages**

1. **Index.** `CodebaseGraph` parses the repository into files, functions, classes,
   imports, calls, and data flows.
2. **Swarm.** Eight reviewers run in parallel over the diff, each citing evidence:

   | Reviewer | What it looks for |
   |---|---|
   | `impact` | Callers and importers the change breaks — the ones *outside* the diff |
   | `security` | Injection, secrets, auth, upload, transport, JWT/OAuth |
   | `logic` | Control flow, state machines, idempotency, async hazards, schema/migration safety |
   | `conventions` | Drift from patterns the repo demonstrably already follows |
   | `performance` | Bundle weight, render cost, layout shift |
   | `dependencies` | Manifests and lockfiles the PR touches |
   | `rules` | Custom rules from `greptile.json` / `.greptile/` |
   | `tests` | New behaviour nothing exercises |

3. **Learn.** Reactions recorded with `agents review-feedback` tally per category.
   A category the team ignores three times stops being surfaced — except
   security and breaking-change categories, and except P0 findings, which are
   always posted.

**What it catches that a diff-only reviewer cannot**

```fish
agents review --path . --base main --head HEAD
```

```
| Severity | Type | Location | Issue |
| **P0** Critical | logic | `src/db/users.py:4` | `get_user` now requires `tenant_id`, but 2 call site(s) outside this PR were not updated |
| **P0** Critical | logic | `src/db/users.py:13` | Raw SQL interpolation here, parameterised queries everywhere else |
| **P2** Medium | style | `src/db/users.py:12` | `print()` here, structured logger everywhere else |
```

The first finding cites `src/api/billing.py:6` and `src/api/reports.py:4` — files the
PR never touches. The convention findings only fire because the rest of the repo
demonstrably binds parameters and uses a logger; a codebase that never adopted
either pattern is never nagged about them.

**Output** — a plain-language summary, a 0–5 confidence score (5/5 is only
reachable with no open findings), an issues table, a file-by-file breakdown, a
Mermaid diagram chosen to fit the change (ER for schema, sequence for request
flow, class for hierarchy, flowchart otherwise), and P0/P1/P2 inline comments with
"fix with your agent" blocks.

**Configuration** — `greptile.json` at the repo root, plus `.greptile/` folders at
any depth holding `config.json`, `rules.md`, and `files.json`. Nested folders
inherit from their parents: scalars from the deepest folder win, rules and
context files accumulate, and auto-approve merges strictest-wins — a nested
config can tighten the policy but never loosen it.

```json
{
  "strictness": 2,
  "commentTypes": ["logic", "syntax"],
  "autoReview": ["open"],
  "excludeAuthors": ["dependabot[bot]"],
  "ignorePatterns": "**/*.generated.*\ndist/**",
  "rules": [
    { "rule": "All API endpoints must have rate limiting",
      "id": "rl-1", "scope": ["src/api/**/*.ts"], "severity": "high" }
  ],
  "autoApprove": { "enabled": true, "riskCeiling": "low",
                   "filters": { "excludePaths": ["src/payments/**"] } },
  "includeConfidenceScore": true,
  "summarySection": { "included": true, "collapsible": false, "defaultOpen": true }
}
```

Strictness is the main dial: `1` surfaces everything, `2` balances (the default),
`3` reports critical findings only. A P0 is never dropped at any level.

**Tools:**
- `review_pull_request` — full swarm review; returns findings, score, diagram, auto-approve decision
- `index_codebase` — build/refresh the graph and report what was indexed
- `explain_impact` — trace a symbol: callers, importers, narrow/moderate/wide blast radius
- `check_review_scope` — whether a PR passes the configured filters, and why not
- `record_review_feedback` — record a reaction so the reviewer learns

**Gate CI on it:**

```fish
agents review --base origin/main --head HEAD --fail-on P0
```

### CodeReviewAgent

**Code Review Domains (7 areas):**
- Express route review (security, validation, error handling)
- React component review (effects, accessibility, performance)
- Drizzle schema review (relations, constraints, indexes)
- Zod validation review (complexity, coercion, cross-field)
- Expo integration review (config, SQLite, routing)
- Stripe webhook review (security, idempotency, retries)
- Zustand store review (selectors, re-render optimization)
- Socket.io handler review (auth, rooms, Redis adapter)
- Celery task review (idempotency, retry, monitoring)
- API design review (REST conventions, error format, pagination)
- Performance review (N+1 queries, re-renders, caching)
- Accessibility review (WCAG 2.1 AA compliance)
- File upload review (validation, storage, security)
- Test suggestions (framework-specific test generation)

**Key Tools:**
- `review_express_route` — Express route handler audit
- `review_react_component` — React/React Native component review
- `review_drizzle_schema` — Drizzle ORM schema review
- `review_zod_validation` — Zod schema validation review
- `review_expo_integration` — Expo integration audit
- `review_stripe_webhook` — Stripe webhook security review
- `review_zustand_store` — Zustand state management review
- `review_websocket_handler` — Socket.io handler review
- `review_celery_task` — Celery task review
- `review_api_design` — API design conventions review
- `review_performance` — Performance pattern review
- `review_accessibility` — WCAG 2.1 AA accessibility audit
- `review_file_upload` — File upload security review
- `suggest_tests` — Test strategy and test generation

### ScaffolderAgent

**Project Scaffolding (6 tools):**
- `scaffold_express_api` — Node/Express API scaffolding
- `scaffold_react_app` — React SPA scaffolding
- `scaffold_expo_app` — React Native/Expo app scaffolding
- `scaffold_saas_platform` — Full SaaS platform scaffolding
- `scaffold_fastapi_service` — FastAPI service scaffolding
- `generate_env_template` — .env.example template generation

### UIGenerationAgent ⭐ UPGRADED

**Claude-Powered UI Design & Component Building**

A world-class product-design persona (the taste behind Linear/Stripe/Vercel-caliber apps), not just a component generator — it establishes a real design system before it writes components, so output is cohesive rather than one-off.

**Tools:**
- `generate_design_system` — Establish a full design system/theme: color palette with rationale (primary + accent hue, neutral ramp, light/dark semantic tokens), type scale, spacing scale, radius scale, elevation/shadow scale, motion tokens
- `generate_component` — Generate React/TypeScript components from natural language, built on top of the design system's tokens
- `validate_accessibility` — WCAG 2.1 AA accessibility validation
- `apply_design_token` — Apply design tokens for consistent styling

**Key Features:**
- 🎨 Design-system-first: color theory, type scales, elevation, motion tokens — not ad-hoc styling
- ✨ Natural language to React components
- 💅 Tailwind CSS styling with restrained, premium use of gradients/glassmorphism/glow accents
- ♿ Accessibility-first (WCAG 2.1 AA), including contrast verification in both light and dark
- 🌓 Dark mode as a first-class palette, not an inverted afterthought
- 📱 Mobile-first responsive design
- 💬 Multi-turn conversation support
- 👁️ Wireframe/screenshot analysis
- 🧩 Component composition
- 🔄 Iterative refinement

**Usage Patterns:**
```python
# Establish the design system first
theme = agent.run("Design a theme for a career-advancement platform — trustworthy but energetic")

# Simple generation
result = agent.run("Create a button component")

# Multi-turn refinement
result = agent.run("Add hover effects", conversation_id="btn-v1")

# Wireframe analysis
response = agent.process_wireframe("From this image...", base64_data)
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    BaseAgent (Multi-Provider)              │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐          ┌──────────────┐                │
│  │   OpenAI     │          │  Anthropic   │                │
│  │   Provider   │          │ (Claude)     │                │
│  └──────┬───────┘          └──────┬───────┘                │
│         │                         │                         │
│         └─────────┬───────────────┘                         │
│                   ▼                                         │
│         ┌─────────────────┐                                 │
│         │ Message Format  │                                 │
│         │   Handler       │                                 │
│         └────────┬────────┘                                 │
│                  │                                          │
│                  ▼                                          │
│         ┌─────────────────┐                                 │
│         │  Tool Engine    │                                 │
│         │  - OpenAI-      │                                 │
│         │    style        │                                 │
│         │  - Anthropic-   │                                 │
│         │    style        │                                 │
│         └────────┬────────┘                                 │
│                  │                                          │
│         ┌────────▼────────┐      ┌──────────────────┐       │
│         │    Agents       │─────►│   UI Agent (Anthropic)│  │
│         │  ┌──────────┐   │      └──────────────────┘       │
│         │  │Security  │   │                                  │
│         │  │Stripe    │   │      ┌──────────────────┐       │
│         │  │Railway   │   │─────►│   Other Agents   │       │
│         │  │Code      │   │      │  (Both Providers)│       │
│         │  │Scaffold  │   │      └──────────────────┘       │
│         │  └──────────┘   │                                  │
│         └─────────────────┘                                 │
└─────────────────────────────────────────────────────────────┘
```

**BaseAgent Features:**
- **Multi-provider support**: OpenAI and Anthropic out of the box
- **Unified API**: Same interface for both providers
- **Conversation management**: Multi-turn with conversation IDs
- **Tool execution**: Automatic tool calling and result handling
- **Error handling**: Graceful fallbacks and clear error messages

**UI Generation Agent Workflow:**
```
User Input (Natural Language)
           │
           ▼
┌──────────────────────┐
│  Claude Analysis     │
│  - Design intent     │
│  - Accessibility     │
│  - Responsiveness    │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│  Tool Selection      │
│  - generate_component│
│  - validate_access   │
│  - apply_tokens      │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│  Component Output    │
│  - React + TS        │
│  - Tailwind CSS      │
│  - Accessibility     │
│  - Usage examples    │
└──────────────────────┘
```

## Environment Variables

```fish
# OpenAI (optional if API key passed directly)
set -gx OPENAI_API_KEY "sk-..."

# Anthropic (optional if API key passed directly)
set -gx ANTHROPIC_API_KEY "sk-ant-..."

# Optional: Custom base URLs for proxy or self-hosted
set -gx OPENAI_BASE_URL "https://api.openai.com/v1"
set -gx ANTHROPIC_BASE_URL "https://api.anthropic.com"
```

## Running Examples

```fish
# Set API keys
set -gx OPENAI_API_KEY "sk-..."
set -gx ANTHROPIC_API_KEY "sk-ant-..."

# Run main examples (tool-level — no API key required for most)
python example.py

# Run comprehensive UI Generation Agent examples
python example_ui_generation.py
```

## Requirements

- Python 3.11+
- `openai>=1.50.0` — For OpenAI provider
- `anthropic>=0.40.0` — For Anthropic provider
- `PyYAML>=6.0` — Workflow/config parsing (fleet policy, GitHub org config)
- `flask>=3.0`, `gunicorn>=22` — only for `agents serve` (`pip install 'rushingtech-agents[web]'`)

## License

MIT

---

Built by [Rushing Technologies](https://rushingtechnologies.com) — solo operator, full stack + security + AI.

**Version 2.16.0** — Hosted service (`agents serve` on Railway), modern package/CLI/container distribution, expanded scan coverage, durable workflow primitives, knowledge graph, streaming events, and RAG-assisted triage.
