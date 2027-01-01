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

Stack CI runs lint, syntax checks, offline validators and affected role tests.
Full CI runs all role, playbook and offline lab test groups. Use isolated Python
and Ansible fixtures for unit and end-to-end coverage. There is no Playwright
target in this repository. Do not apply a playbook to real hosts for CI.

## Fixture discipline

Test the role with synthetic input and the mock API or local stand-in. Assert the resulting state, idempotency and expected refusal paths. Never use real credentials, production inventory for execution or a live deployment as a fixture.
