# Spec: flow import, flow library and suggested variations

Status: dropped (2026-12-16). The CLI half was built on `feat/aiprobe-support` and removed again before merge.

Reason: every AIProbe report already contains a ready GrantCentral project, and `aiprobe suite export` makes one aimed at a real server, so import has no AIProbe use left. AIProbe's catalog is now private and grows with every run (AIProbe ADR 0012), so nothing publishes a flow library from it. New attacks come from AIProbe's learning and from the user's Claude Code through `aiprobe mcp` (AIProbe ADR 0013), so `suggest` would be one more path that sends flows to a model. Reports no longer carry their flows, and draft flows are gone with `suggest`.

| Item | State |
|---|---|
| Import from a report | dropped |
| Flow library | dropped |
| Suggested variations | dropped |
| Binary size check in CI | dropped with the rest |

Three additive features for GrantCentral. They connect GrantCentral to GrantCentral AIProbe (see AIProbe ADR 0006), but each stands on its own for any GrantCentral user. None changes GrantCentral's scope: it stays a client, the UI stays local and served by the binary, and nothing runs a flow without the user starting it.

## Problem Statement

GrantCentral users write every flow by hand. Good negative tests (PKCE not required, redirect URI tricks, deprecated grants, code reuse) are known patterns, but each team reinvents them. Tools that generate flows elsewhere, such as AIProbe or a teammate's run, have no standard way to hand them to GrantCentral. And authors who want help exploring variations of a flow have to do it in their heads.

## Solution

1. **Import flows from a report.** `grantcentral import <report.json>` and an "Import" action in the UI copy the flows a report references into the current project (`flows/imported/<source>/`), with their tags and a link back to the report. Environment-specific values stay as template variables; secrets are never imported.
2. **Flow library.** `grantcentral library list|add <id>` and a "Templates" panel in the UI. A library is a versioned directory of flows plus an index (id, title, tags, spec references, what it expects the server to refuse). GrantCentral ships no library content itself; it reads libraries from configured paths or git URLs. AIProbe publishes its playbook seed flows as one.
3. **Suggested variations.** Behind a Cargo feature `suggest` (off in the default build) and a config switch (off by default). In the editor, "Suggest variations" sends the open flow, its last redacted report and the relevant spec references to a configured model endpoint (OpenAI-compatible API, for example a local Ollama), and saves the proposals as draft flows in `flows/drafts/`. The user reviews, edits and runs them like any other flow.

## User Stories

1. As a GrantCentral user, I want to import the flows from an AIProbe report, so that I can reproduce a confirmed finding in the UI.
2. As a GrantCentral user, I want to start from a library of negative-test templates, so that I don't write common attacks from scratch.
3. As a team lead, I want our own flows published as a library, so that every team uses the same tests.
4. As a flow author, I want suggested negative variations of my flow, so that I think of cases I would miss.
5. As a security-conscious user, I want suggestions to never run on their own and never include secrets, so that the feature cannot attack a server or leak data behind my back.
6. As a maintainer, I want the default binary unchanged in size and behaviour, so that users who don't want AI features don't carry them.

## Implementation Decisions

- **Report import format:** GrantCentral's existing `RunReport` JSON, extended with an optional `flows` array (path and TOML source) so a report can carry the flows it ran. Additive; existing reports stay valid.
- **Import safety:** imported flows are parsed and validated with the normal schema; anything that fails validation is skipped and reported. Secrets fields in imported content are dropped and replaced with references the user must fill.
- **Library format:** a directory with `library.toml` (name, version, source) and `flows/**.toml`, each flow carrying `[meta]` with `id`, `title`, `tags`, `spec` references and `refuses` (what a secure server must refuse). Libraries come from local paths or git URLs, using the existing git shell-out.
- **Suggestions feature gate:** Cargo feature `suggest`, not in `default`. Config: `[suggest] enabled = false`, `endpoint`, `model`. Only loopback endpoints are allowed unless `allow_remote = true` is set explicitly, with a warning that flow content and redacted reports are sent there.
- **Suggestions never run:** proposals are written as files under `flows/drafts/` with a `draft = true` marker; `grantcentral run` skips drafts unless `--include-drafts` is given. The UI shows them as drafts until the user removes the marker.
- **What is sent to the model:** the flow source and the last `RunReport::redacted()` output only. Environment files and secrets are never sent.
- **UI:** stays a single `index.html` with no build step; new panels use the existing API with token and Host checks. The suggestion endpoint call is made by the binary, never by the browser, so the page never talks to a model directly.

## Testing Decisions

- Import: round-trip a report with flows into a fresh project; invalid flows skipped; secrets dropped.
- Library: list and add from a local fixture library and from a git fixture.
- Suggestions: a fake OpenAI-compatible server returning fixed proposals; assert drafts are written, nothing runs, and the request body contains no secret values (reuse the redaction tests).
- Build: CI builds the default feature set and checks the binary size does not grow.

## Out of Scope

- Running suggested flows automatically, or any agent loop. That is AIProbe's job, in an isolated lab.
- Hosting or shipping library content in GrantCentral itself.
- A mock authorization server.
