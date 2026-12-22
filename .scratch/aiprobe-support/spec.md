# Spec: GrantCentral features that AIProbe needs

Status: in-progress (branch `feat/aiprobe-support`)

| Item | State |
|---|---|
| 1. Stable check ids | done: `Check.id`, `docs/reference.md` "Check ids", source-scanning test |
| 2. Run a flow from memory | done: `run_flow_with(FlowInput, ..)`; equivalence test with `run_flow` |
| 3. Flow import, library, suggestions | dropped (2026-12-16), see `.scratch/flow-library-and-suggestions/spec.md` for the reason |
| 4. Azure Pipelines task | not started: `.scratch/ci-tasks/` (needs release and pipeline access to test) |
| Added: browser session in flows | done: flow cookie jar, `request.cookies`, `browse` step, `token.headers` (AIProbe ticket 38: custom login flows) |

GrantCentral AIProbe (a separate project, see its ADR 0001) uses `grantcentral-core` as a library: an AI agent writes flows, GrantCentral runs and checks them, and findings are replayed by running the same flow again. These features would help AIProbe, but each is generic and useful to any GrantCentral user. None adds a mock server, orchestration or AI to GrantCentral.

## Problem Statement

Library users and CI users of GrantCentral need to compare results across runs and versions, and to run flows that are generated rather than stored in a project. Today a check is identified only by its human-readable name, which can change wording between releases, and `engine::run_flow` needs a project directory on disk.

## Solution

1. **Stable check identifiers.** Each built-in check gets a short, stable `id` (for example `pkce.required`, `iss.matches`) in addition to its `name`. Reports include it. Names stay free to change; ids change only with a breaking release.
2. **Run a flow from memory.** A library entry point that takes a parsed `Flow` and an environment (and secrets) directly, so callers can run generated flows without writing a project directory. `run_flow` keeps its current signature.
3. ~~**Flow import, flow library and suggested variations**~~ Dropped (2026-12-16): AIProbe reports already hold a ready project; see `.scratch/flow-library-and-suggestions/spec.md`.
4. **Azure Pipelines task.** The CI task already specified in `.scratch/ci-tasks/spec.md`, prioritised because our pipelines run on Azure DevOps.

## User Stories

1. As a CI user, I want check ids in JSON reports, so that I can track a failing check across GrantCentral upgrades.
2. As a library user, I want to run a flow I built in code, so that I don't have to write temporary project files.
3. As an Azure DevOps user, I want a pipeline task, so that I don't script the download and run myself.

## Implementation Decisions

- `Check` gains `id: String`; `run.check(...)` takes the id as its first argument. Ids are listed in `docs/reference.md` next to the specification coverage table.
- In-memory run: `engine::run_flow_with(flow: &Flow, env: &EnvironmentFile, secrets: Secrets, opts: &RunOptions, io: &Io) -> RunReport`, with `run_flow` delegating to it.
- No behaviour change for existing users; both are additive.

## Testing Decisions

- Unit test that every `run.check` call site passes a non-empty, unique id.
- Integration test that `run_flow_with` and `run_flow` produce identical reports for the same flow and environment.

## Out of Scope

- Anything AIProbe-specific: inventory, playbooks, labs, model access.
