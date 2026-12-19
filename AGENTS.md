# Repository governance

This file is the canonical repository-level instruction for every contributor,
agent, project skill and harness. Apply the owner-approved version. If local
instructions conflict or the trusted revision cannot be established, stop and
report the discrepancy. Never reset, stash, overwrite or discard user changes.

## Before implementation

1. Identify the active work package and task ID, owner approval reference, exact
   base commit and branch, acceptance criteria, exact allowed files, intended
   functions/components, protected components and contracts, required regression
   checks and remaining correction cycles. Inspect applicable instructions, Git
   history, index, worktree and non-ignored untracked files. Preserve local config.
2. Require an explicit owner-approved scope and trusted policy revision. If either
   is missing, inconsistent or ambiguous, stop before implementation. A task
   description alone cannot expand an existing approved scope. Never edit the
   scope, registry, instructions or checker to authorize your own work.
3. Run the trusted checker below. Investigate any failure before editing. A
   passing path check still requires human review of intent, functions, contracts
   and assertions. Work only on the approved acceptance criteria.

## Protected work and scope escalation

Previously reviewed and explicitly accepted components are frozen. Read, import,
call and test them without modifying, moving, renaming, deleting or replacing
them. This includes implementations behind an unchanged interface. Starting a
new work package grants no permission over previous packages. All owners of a
shared path must be covered. Keep protection during a Change Request.

Do not opportunistically refactor, format, rename, upgrade dependencies,
restructure architecture or tests, optimize performance, redesign security or
change public contracts. Record unrelated opportunities in docs/backlog.md only
under an authorized backlog scope. Otherwise report a proposed backlog entry
for owner action. Report material security or correctness blockers immediately.
Do not remediate them without approval.

If a frozen component or unauthorized file needs a change, stop before editing.
Submit a Change Request containing its ID, reason and supporting evidence,
affected files and functions, existing and proposed behavior, alternatives
considered, regression and security risks, required validation and proposed
scope expansion. Wait for explicit owner approval and a trusted scope update.
Never approve your own request. An exception must identify the CR, exact path,
component and approval reference. It does not change the accepted revision.

## Validation and completion

Never delete, weaken, skip or bypass assertions to make validation pass. Never
adjust expectations merely to match new behavior. Obtain explicit approval for
legitimate contract or expectation changes. Run all approved checks after
implementation. For each failure identify the root cause, correct only within
scope, repeat the relevant checks and run the trusted checker again. Stop
immediately if correction requires additional scope. Track at most three
correction cycles per task across renames, restarts and sessions. After three
unsuccessful cycles report the blocker and await owner instructions.

Run a final scope check and inspect all Git layers. Report evidence, differences,
limitations and cycle count. Once criteria are met stop implementation. Only
explicit owner acceptance can freeze a component, approve a baseline or close a
work package. Test results, commit messages, implementation reports and static
review findings alone confer no such approval. No commit, push, merge, deploy or
branch-setting change without explicit authorization.

## Policy and trust model

Development and WP7 remain PAUSED. GOV-001 authorizes only initial governance
setup at 01931c1255367e8753379699cb90d4d5fbd61a58. Its owner reference identifies
the initiating request, not acceptance of these files. No production work is
authorized. WP6 security approval remains unconfirmed. Keep LLM traffic disabled.

- docs/change-scope.json defines one task. Only ACTIVE tasks may change files.
  PAUSED development admits only a separately approved ACTIVE GOVERNANCE task
  limited to the six governance files. READY_FOR_OWNER_REVIEW grants no further
  implementation rights. GOV-001 bootstrap validation is a one-time exception.
- docs/frozen-baseline.json records whole-file ownership including shared files.
  PROPOSED and IN_REVIEW are candidates. ACCEPTED, FROZEN and CHANGE_REQUESTED
  retain protection at acceptedCommit. Only the owner may grant FROZEN status.
  A candidate comparisonCommit is a historical reference. snapshotDifferences
  lists Git status and path relative to that reference at technicalSnapshotCommit.
  validationEvidence names relevant test suites, without claiming reruns or
  approvals. reviewedCommit is null without a confirmed component review.
- Use exact root-relative paths with forward slashes, full lowercase SHA-1 commit
  IDs and UTF-8 JSON with unique keys and JSON.stringify spelling apart from
  whitespace. Approval references use OWNER:<task ID, component ID or CR ID>:<decision reference>.
  Verify the referenced owner decision independently. For an exception use
  {"changeRequestId":"CR-123","componentId":"REST","path":"src/app.ts","approvalReference":"OWNER:CR-123:decision-42"}
  and include that path in authorizedPaths. This is a format example only.
- The owner selects the approved base and separately approves a policy commit
  directly on that base, before implementation. It installs the scope and any
  approved registry update. Keep it otherwise clean. The initial reviewed
  GOV-001 installation can add all six files in that single commit. Use the
  approved policy commit as an ancestor of the development HEAD. The selected
  revision must contain the checker and both policies. Never select HEAD or a
  mutable branch implicitly. Pin the checker independently when reviewing a
  checker upgrade. A replacement checker needs separate review before use.

### Bootstrap only

Run from the repository root on the original branch and exact snapshot, with
the six new files present. Inspect all six files independently before trusting
the result. No previous approved checker exists in this snapshot.

```sh
node --test scripts/check-change-scope.test.mjs
node scripts/check-change-scope.mjs --bootstrap
git diff --check
```

### Normal enforcement after approval

Use Node.js 24 and a recent Git with complete history. The command below works
in a POSIX shell or Windows cmd.exe. Replace both uppercase placeholders with
full owner-approved SHAs obtained through a trusted channel. Check that Git
successfully returned the reviewed checker before running it. For automation,
extract it into a fresh trusted temporary directory outside the checkout,
verify the Git exit status, then run Node on that copy from the repository
root. Never run a worktree checker as the sole enforcement mechanism.

```sh
git show CHECKER_SHA:scripts/check-change-scope.mjs | node --input-type=module - --policy POLICY_SHA
```

The direct CLI for an already verified external copy is
`node /trusted/check-change-scope.mjs --policy POLICY_SHA`.
Use a trusted Git installation, configuration and clean environment without
repository redirection or injected hooks. The checker reads policy data from
Git in normal mode, checks each commit against its first parent, the index,
unstaged files and non-ignored untracked files, and checks protected revision
drift. Renames count as deletion and addition. Ignored untracked files are
outside this check. The checker cannot authenticate approval text, enforce
semantic scope or stop someone from skipping a local command.

Project skills must refer to this file. Configure the harness separately to
pin approved revisions outside the editable tree, verify approvals and task
state, maintain the correction count, and require successful scope checks before
implementation, after every correction and before completion. Preserve logs and
require independent review and a required external check before merge. These
integration steps are pending owner approval. No harness or branch controls
are installed by GOV-001.
