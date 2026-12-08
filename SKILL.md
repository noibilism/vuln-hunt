---
name: vuln-hunt
description: Run an authorized, agentic vulnerability hunt on one code repository (Recon, Hunt, Validate, Dedup, Report) with PoC-or-it-is-fake rules and a SQLite findings store. Use for security sweeps of payments, ledger, wallet and banking code before releases or after large changes.
---

# vuln-hunt

A single-repo vulnerability discovery harness modelled on Cloudflare's "build your own vulnerability harness" design. Models do the reasoning. Deterministic code (the scripts here) owns state, checks and reporting. A human owns every merge.

Use this only on code the user owns or is authorized to assess.

## Hard rules

1. **PoC or it is fake.** A finding without a runnable PoC test that fails against the untouched code is rejected. A proposed patch (git diff) is required too.
2. **Name the attacker and the trust boundary.** A hunter cannot file a finding until it states who the attacker is and which trust boundary they cross.
3. **Validators only disprove.** The validator never files, never edits code, never proposes new findings. If it spots something new, it writes a note in its verdict and the main agent queues a new hunt.
4. **Never grade your own work.** The agent that filed a finding never validates it. Use a fresh subagent for each validation. If the session can pick a different model for validators, do it.
5. **Sandbox only.** PoCs run against local test databases and mocked providers. No production credentials, no real customer data (BVN, KYC, account numbers), no live partner or chain endpoints, no outbound network from PoCs. If the repo cannot run without these, stop and tell the user what is needed.
6. **Never apply patches to the main branch.** Patches live as files and, if the user wants, on a branch. Before anything is committed, run the repo's quality gate. A human reviews every branch.
7. **Persist before parallelism.** Write each finding to the database the moment it is filed. Do not hold findings in conversation memory.
8. **Check API and tool results.** An error can arrive as plain text that looks like a clean finish. A hunt that ends fast with zero findings is flagged shallow and requeued once.

## Setup

Work from the repo root. Scratch and state go in `.vuln-hunt/` (add it to `.git/info/exclude`, not `.gitignore`).

```bash
S=<path to this skill>/scripts
python3 $S/vdb.py init
RUN=$(python3 $S/vdb.py run-new --repo "$(basename "$PWD")" --note "<why this run>")
```

Every stage is recorded with `stage-set`, so a crashed session can resume: run `python3 $S/vdb.py status --run $RUN` and continue from the first stage not marked `done`.

Confirm with the user, in one short message, only if something blocks you: no way to run tests, no test DB, repo not authorized. Otherwise state your assumptions and proceed.

## Stage 1: Recon

`python3 $S/vdb.py stage-set --run $RUN --stage recon --status running`

Spawn three subagents in parallel (prompts in `references/prompts.md`, "Recon"):

- **Architecture:** modules, entry points, data stores, external calls, build and test commands. Output `.vuln-hunt/recon/architecture.md`.
- **Trust boundaries:** who can call what, auth model, roles, multi-tenant edges, webhooks, admin and internal tools. Output `.vuln-hunt/recon/boundaries.md`.
- **Money and data flows:** where balances, ledger entries, settlements, FX, fees, KYC and PII move and are stored. Output `.vuln-hunt/recon/flows.md`.

Then you (the main agent) merge them into `.vuln-hunt/recon/threat-model.md` and pick attack classes:

- Start from `references/attack-classes.md`. Drop classes that do not apply to this repo.
- Add repo-specific classes the recon suggests. Name them and write a one-line definition each.
- Split the repo into 3 to 8 **areas** (directories or modules).

Queue the work, one cell per (area, attack class) that is relevant:

```bash
python3 $S/vdb.py hunt-add --run $RUN --area "src/payouts" --class "idempotency-double-spend"
```

Do not queue the full cross product blindly. A cell with no plausible path is noise and costs budget.

Better recon is the biggest quality lever. Cloudflare's validation rejection rate fell from 40% to 11% mainly from richer recon context, so give hunters the recon files.

## Stage 2: Hunt

`python3 $S/vdb.py stage-set --run $RUN --stage hunt --status running`

For each queued cell (`python3 $S/vdb.py hunts --run $RUN --status queued`), spawn a hunter subagent using the "Hunter" prompt. Run several in parallel, but keep the count modest (3 to 5) in a single session. Per hunter:

```bash
python3 $S/vdb.py hunt-start --id <hunt_id>
# ... hunter works ...
python3 $S/vdb.py hunt-done --id <hunt_id>
```

Hunters try to break the code, not review it. They write and run small tests and scripts in the sandbox. They file with:

```bash
python3 $S/vdb.py finding-add --run $RUN --hunt <hunt_id> \
  --title "..." --severity high \
  --attacker "authenticated merchant A" \
  --boundary "merchant tenant isolation" \
  --files "src/payouts/service.py:88,src/payouts/routes.py:41" \
  --poc .vuln-hunt/poc/F001_test.py \
  --patch .vuln-hunt/patches/F001.diff \
  --summary "..."
```

If a hunter needs something it lacks (a VM, a service, a credential it should not have, a library), it records it, and does not improvise around the sandbox:

```bash
python3 $S/vdb.py wish-add --run $RUN --hunt <hunt_id> --text "needs a Redis instance to test lock expiry"
```

`hunt-done` marks a hunt **shallow** if it produced zero findings in under 120 seconds. Requeue shallow hunts once with `hunt-requeue --id <id>` after checking whether a dependency crashed (missing package, failing test setup). A fast empty run is usually a broken environment, not clean code.

A hunter that finds a path outside its area may queue a new hunt cell with `hunt-add` rather than chase it.

## Stage 3: Validate

`python3 $S/vdb.py stage-set --run $RUN --stage validate --status running`

1. **Deterministic gate first:** `python3 $S/check_finding.py --run $RUN --all`. It verifies cited files exist, the PoC and patch files exist, the PoC parses (Python, via `py_compile`; other languages are checked for presence only), the patch applies cleanly with `git apply --check`, and attacker and boundary are non-empty. Failures are rejected with a reason.
2. **Adversarial validator:** for each finding with status `checked`, spawn a fresh subagent with the "Validator" prompt. It must:
   - run the PoC against the untouched code and report the real output,
   - try to disprove: wrong attacker model, unreachable in production, input already validated upstream, test passes for the wrong reason,
   - on a patch, apply it in a throwaway worktree and confirm the PoC flips from fail to pass and the existing test suite still passes.
3. Record the verdict:

```bash
python3 $S/vdb.py finding-set --id <fid> --status confirmed|rejected|needs-human --reason "..."
```

Use `needs-human` when reachability depends on production config or business context you cannot see. Separate **exploitable now** from **real but latent** in the reason.

## Stage 4: Dedup

Run `python3 $S/vdb.py dedup-candidates --run $RUN`. It lists clusters of findings sharing files or functions. For each cluster, decide by root cause (not by wording) and fold duplicates:

```bash
python3 $S/vdb.py dedup --keep <fid> --dupes <fid>,<fid> --root-cause "..."
```

Keep the finding with the cleanest PoC and patch.

## Stage 5: Gapfill (optional, once)

`python3 $S/vdb.py coverage --run $RUN` shows (area x class) cells with no hunt or only shallow ones. If the budget allows, queue one extra pass for the thinnest cells. Do not loop beyond one pass in a session.

## Stage 6: Report

```bash
python3 $S/make_report.py --run $RUN --out .vuln-hunt/report.md
```

Use the template in `references/report-template.md` for the summary you give the user: counts by status and severity, the confirmed findings in order of severity with PoC and patch paths, the needs-human list with the question for each, the wishlist, and coverage gaps. Say plainly what was not covered. Do not claim a false-negative rate. Nobody has labeled ground truth.

If the user wants patches on a branch: create one branch per confirmed finding, apply the diff, run the repo's quality gate, and stop. Do not merge or push without being asked.

## Keeping the run honest

- If a run ends with zero confirmed findings, say so and show the coverage, not a reassurance.
- Track new-finding yield across re-runs. If a re-run keeps finding new confirmed bugs, coverage is still growing.
- Log what agents actually used. If hunters ignore a tool you expected them to use, say so in the report.
- If this session's context is filling up, finish the current stage, record state with `stage-set`, and tell the user how to resume.

## Files

- `scripts/vdb.py`: the SQLite store and CLI for runs, stages, hunts, findings, wishes, dedup, coverage.
- `scripts/check_finding.py`: the deterministic gate.
- `scripts/make_report.py`: the report generator (no model).
- `references/attack-classes.md`: the default attack classes for payments, wallet, ledger and banking code.
- `references/prompts.md`: Recon, Hunter and Validator prompts.
- `references/report-template.md`: the final summary shape.
