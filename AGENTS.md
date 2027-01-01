# 3ax-ui-monitoring

Project guide for AI assistants.

- Read `CONTEXT.md` first and use its vocabulary (mon-server, mon-client, target, path, probe account, tunnel probe, heartbeat, registration request, pairing code, client token, config revision, unverified cycle, admin UI). Terms shared with the panel repo (real server, proxy front, host override, tunnel subscription, and the chain terms chain, hop, edge front, inner front, active edge) are copied there from [SBKubric/3ax-ui-proxy/CONTEXT.md](https://github.com/SBKubric/3ax-ui-proxy/blob/main/CONTEXT.md); the panel repo is the source of truth for them.
- Specs live in `docs/spec/`: `mon-server.md`, `mon-client.md`, `mon-protocol.md`. The panel side (contract `/mon/v1/*`, panel tables and UI) lives in the panel repo under `docs/spec/monitoring-*.md`; decisions are recorded in the panel repo's `docs/adr/` (0003 for monitoring).
- Planning happens on the panel repo's issue tracker (wayfinder map #20); this repo holds the implementation once it starts.

## PR workflow

1. Use one `stack/issue-nnn` per parent issue in each affected repository (`nnn`
   is the positive decimal parent number). Reuse it or ask the coordinator to
   create it from current `main`. For Wayfinder #278 **reuse `feat-multiple-routes`**
   in all three repositories; do not create a second stack.
2. Branch from the stack. Open each working PR with `--base <stack>`. Run
   focused tests and check the merge candidate before integrating into the stack.
   No nested stacks, direct work PRs to `main`, or direct pushes to `main`.
3. With authorization, open one aggregate PR per repository from that stack to
   `main`. Full CI runs on opening and updates, not every tenth stack run or again
   on the merge push. Require successful full checks for the current merge tree
   before merging. See `docs/agents/testing.md`. CI does not authorize promotion,
   tag publication, live infrastructure changes or deployment.

## Testing

Legacy code stays untested; a fix in it ships with a unit test reproducing the bug; new functionality ships with unit tests and Playwright e2e tests against the repo's Docker image (mon-server's admin UI through the browser, mon-client and the protocol through Playwright's request context against a stub). See `docs/agents/testing.md` before writing or reviewing tests.
