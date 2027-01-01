# Testing policy

Applies to every change in this repository. Keep the shared stack policy in sync across panel, monitoring and orchestrator; the panel is the source of truth.

## The rule

- **Legacy code** (inherited from upstream, or fork code written before this policy) stays as it is: no retroactive coverage.
- **A fix in legacy code ships with a unit test that reproduces the bug**: red on the old code, green on the fix. Fixing without the test is not done.
- **New functionality** (a new feature, a new file, a new endpoint, a new page — the fork features such as tunnel subscription and monitoring included) **ships with unit tests and e2e tests**. A feature without both is not done.

## Which tests to run

- Work branch → `stack/issue-nnn` (one stack per parent issue; Wayfinder #278
  keeps `feat-multiple-routes`): run the affected tests locally, including
  consumers of changed contracts, migrations, deletes and renames. Add the
  regression before the fix. Run affected end-to-end scenarios where applicable.
  Use focused CI, not a full run per PR, local edit or workflow counter.
- Stack → `main`: open one aggregate PR per affected repository. Full CI runs
  on open, reopen, retarget and new commits, regardless of paths. Check the
  actual steps, not only a green job name. Missing or skipped required suites
  are not a pass. If the base moves, refresh the candidate and recheck it.
  Do not repeat the same full suite on the merge push.
- Never open a working PR directly into `main` or stack one stack on another.
  Record the base, head, merge tree and results. A stack pass is not approval
  for `main`, a release, a live lab or production. Keep live and recovery gates
  separate; CI uses only disposable fixtures.

Stack CI runs short package tests, panel client smoke and formatting. Full CI
runs build, vet, static analysis, race and integration tests with the test
images, and Docker/Playwright (`make e2e`).

## Unit tests

- Go tests beside the code (`foo_test.go` next to `foo.go`), table-driven where cases repeat.
- HTTP handlers through `net/http/httptest`; database through SQLite in a temp file; no network, no real xray, no real Telegram — fake the boundary.
- A bug-fix test names the bug in its name (`TestSubService_HostOverrideKeepsPort`) so the regression stays legible.

## E2E tests

- Framework: `@playwright/test` (Node + TypeScript), in the `e2e/` directory with its own `package.json`. The Go build stays Node-free; Node is a test-time dependency only.
- The app under test runs from **this repository's Docker image** via `e2e/docker-compose.yml`: fresh database per run, credentials from compose environment. Tests never touch a developer's or production instance.
- Entry point: `make e2e` — builds the image, starts compose, runs `npx playwright test`, tears down. The first e2e spec in a repo lands together with this harness.
- Every new user-facing feature adds at least one spec that walks the happy path through the UI; API-only features walk it through Playwright's request context. Select elements by role or `data-testid`, never by CSS structure.
