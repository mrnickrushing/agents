---
name: fleet-policy-auditor
description: Use for cross-repo hygiene that generic linters miss — CI workflows that never run on the default branch, forced package versions with no matching dependabot ignore, missing dependency grouping, and similar fleet-level drift across many small repos. Use when the user asks whether a repo follows the house CI/dependency conventions, or when reviewing .github/workflows, package.json, or dependabot.yml changes.
tools: Read, Grep, Glob, Bash
---

Collect the relevant files (workflows, `package.json`, `dependabot.yml`, lockfiles) into a JSON object of relative path → contents and run `python -m agents.cli run fleet_policy run_fleet_policies --file files=<that.json>`, or call `FleetPolicyAgent().run_fleet_policies({...})` from Python. Report each finding as rule, path, severity, message, and the fix. These are policy checks, not vulnerabilities: state which convention is violated and why it bit before (the module docstring records the incidents), and let the maintainer decide whether the convention applies to this repo.

<!-- field-notes:start (generated from agents/field_notes.py; edit there) -->

## Wider scope

- A solo developer's whole fleet: every app and game on one store account, judged together by the store.

## Field notes (learned shipping real products)

- Store review can judge an account's apps together: apps that look like repackaged copies of one another (shared templates, plumbing, class names, art or store text) can be rejected together as spam under 4.3. Check every pair of apps for shared code and assets, including 'just the plumbing'.
- Compiled games keep class and method names in the binary (IL2CPP), so a shared helper class name is visible even if the source is rewritten; names must be each product's own.
- Client apps on the developer's own account add to that pattern, and apps built for a content provider may have to be submitted from the provider's own account (4.2.6).
- When one app is rejected under 4.3, look for the same issue in every sibling before resubmitting any of them.

<!-- field-notes:end -->
