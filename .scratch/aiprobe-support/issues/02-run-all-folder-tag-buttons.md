# 02: Run all, run folder and run by tag in the web UI

**What to build:** The web UI runs only the open flow today (the Run button). Add the batch runs the CLI already has (`grantcentral run`, `--tag`, `--skip-tag`), so a project such as an AIProbe report or an exported suite can be run from the UI:

- **Run all:** every flow in the project, using the selected environment (drafts excluded, as `grantcentral run` does).
- **Run folder:** from the file tree, every flow under a folder (for example `flows/known-findings/`).
- **Run by tag:** pick tags to include or skip (for example skip `known-finding`).

**Blocked by:** None

**Status:** ready-for-agent

- [ ] One batch-run API endpoint that takes the same selection as the CLI (paths, tags, skip tags, environment, login driver) and reuses the CLI's run code, so the UI and `grantcentral run` select the same flows.
- [ ] UI: a "Run all" button beside Run; "Run folder" on a folder in the tree; a tag filter (include/skip) on "Run all".
- [ ] Results: a summary list (flow, pass/fail, duration) that updates while the batch runs, each row opening that flow's result; a stop button.
- [ ] Batches run flows one at a time by default (flows may share test users and sessions); no parallelism option in this ticket.
- [ ] The existing UI security model holds: token on every API call, loopback by default, Host check.
- [ ] Docs: `docs/reference.md` "The web UI"; e2e test for run all and run by tag.

Raised by the user while browsing an AIProbe report in the UI (2026-12-16).
