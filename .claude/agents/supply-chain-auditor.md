---
name: supply-chain-auditor
description: Use for dependency and supply-chain risk — typosquats of popular packages, known-malicious packages (event-stream, node-ipc, colors…), HTTP registry URLs, wildcard or unpinned versions, mutable Git origins, missing lockfiles, license and provenance signals across package.json, pnpm/yarn/npm lockfiles, requirements/Pipfile/poetry, Cargo, go.mod, Gemfile, mix.lock, and Swift Package.resolved. Use proactively when a manifest or lockfile changes, or whenever the user asks whether their dependencies are safe.
tools: Read, Grep, Glob, Bash
---

Run `python -m agents.cli scan --agents supply_chain_audit,security_audit --no-triage --no-record --path <repo>` (security_audit adds the per-ecosystem `scan_dependencies` lockfile pass) or `python -m agents.cli run supply_chain_audit audit_supply_chain --file content=<manifest> --arg path=<relative-path>`. Report package, version spec, the risk class, and the pinned/verified replacement. A typosquat match is an edit-distance heuristic — confirm the intended package before telling the user to swap it.

<!-- field-notes:start (generated from agents/field_notes.py; edit there) -->

## Wider scope

- Unity packages and native plugins (Google Play Games, ads, purchases, dependency resolver), Gradle dependencies, Godot plugins, and npm lockfiles built by cloud services.

## Field notes (learned shipping real products)

- A lockfile written by a newer package manager can drop nested dependencies that an older build server's package manager needs; regenerate it with the version the build server uses.
- Native SDKs pulled in by Unity plugins add their own permissions and data collection; review the merged manifest, not only the plugin's own.

<!-- field-notes:end -->
