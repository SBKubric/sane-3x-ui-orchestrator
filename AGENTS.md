# 3ax-ui-orchestrator

Project guide for AI assistants. See the PR and testing policies below.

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

Legacy code stays untested; a fix in it ships with a unit test reproducing the bug; new functionality ships with unit tests and isolated end-to-end tests with local fixtures. See `docs/agents/testing.md` before writing or reviewing tests.

## Related repos

Panel and proxy front: [SBKubric/sane-3x-ui](https://github.com/SBKubric/sane-3x-ui) (glossary `CONTEXT.md`, ADRs, issue tracker conventions in `docs/agents/`). Monitoring: [SBKubric/3ax-ui-monitoring](https://github.com/SBKubric/3ax-ui-monitoring). Working branches are named `<issue number>-<name>`.
