# 01: Drop `import`, flow libraries and `suggest` from this branch

**What to build:** Remove three features from `feat/aiprobe-support` before it is merged: `grantcentral import` (821f4f3, the import half; reports that carry their flows can stay if anything else uses them), flow libraries (78af8ca: `library list/add/check`, `[[libraries]]`) and suggested variations (88aa9d3: the `suggest` feature and draft flows). Keep what AIProbe depends on: the `browse` step, flow cookie jar and `token.headers` (20473ea), stable check ids (9d73286), `run_flow_with` (f60155e).

Why (decided with the user, 2026-12-16): every AIProbe report already contains a ready GrantCentral project, and `aiprobe suite export` makes one aimed at a real server, so import has no AIProbe use left. AIProbe's catalog is now private and grows with every run (AIProbe ADR 0012), so nothing publishes a flow library from it. New attacks come from AIProbe's learning and from the user's Claude Code through `aiprobe mcp` (AIProbe ADR 0013), so `suggest` would be one more path that sends flows to a model.

**Blocked by:** None

**Status:** ready-for-agent

- [ ] Revert or remove the three features: code, CLI flags and subcommands, the optional Cargo feature, config keys, tests and docs (`docs/reference.md` "Importing flows from a report", "Flow libraries", "Suggested variations").
- [ ] Keep `draft = true` handling only if something else uses it; otherwise remove it too.
- [ ] Update `.scratch/flow-library-and-suggestions/spec.md` (status: dropped, with the reason above) and `.scratch/aiprobe-support/spec.md`.
- [ ] `cargo fmt`, clippy with `-D warnings`, the tests and the e2e tests pass; the CHANGELOG is left to release-plz.
