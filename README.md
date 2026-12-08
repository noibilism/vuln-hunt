# vuln-hunt

An agent skill that runs an authorized vulnerability hunt on a single code repository. It is built for payments, wallet, ledger and banking code, but works on any backend.

It is a small, single-repo version of the design in Cloudflare's post [Build your own vulnerability harness](https://blog.cloudflare.com/build-your-own-vulnerability-harness). Models do the reasoning. Plain scripts own the state, the checks and the report. A human owns every merge.

> Use this only on code you own or are authorized to assess.

## What it does

It walks an agent through six stages:

| Stage | What happens | Who does it |
|---|---|---|
| 1. Recon | Three parallel subagents map the repo: architecture, trust boundaries, money and data flows. The main agent merges them into a threat model and picks attack classes and areas. | Agents |
| 2. Hunt | One hunter subagent per (area x attack class) tries to break the code by writing and running small tests in a sandbox. Findings are saved to the database the moment they are filed. | Agents |
| 3. Validate | A deterministic script checks each finding first. Then a fresh adversarial subagent tries to disprove it. | Script, then agent |
| 4. Dedup | A script groups findings that share files. An agent decides which share a root cause and folds the duplicates. | Script, then agent |
| 5. Gapfill (optional) | Shows (area x class) cells with no hunt or only shallow ones, and allows one extra pass. | Script, agent |
| 6. Report | A script writes a markdown report from the database. No model involved. | Script |

## The rules that keep false positives down

1. **PoC or it is fake.** Every finding needs a test that fails against the untouched code, plus a proposed patch as a git diff. No working PoC means the finding is rejected.
2. **Name the attacker and the trust boundary.** A hunter cannot file without stating who the attacker is and which boundary they cross.
3. **Validators only disprove.** They cannot file findings, edit code or propose new ones.
4. **No self-grading.** The agent that filed a finding never validates it. Use a different model for validation if your setup allows it.
5. **Sandbox only.** PoCs run against local test databases and mocked providers. No production credentials, no real customer data, no live partner or chain endpoints, no outbound network from PoCs.
6. **Never touch the main branch.** Patches are files, or branches if you ask. Run your quality gate before anything is committed. A human reviews every branch.
7. **Persist before parallelism.** Findings go into SQLite as they arrive, not into conversation memory.
8. **Shallow hunts get requeued once.** A hunt that finishes in under 2 minutes with zero findings usually means a crashed dependency, not clean code.

## Install

This repo is a skill folder. `SKILL.md` is the entry point.

- **Claude Code:** copy this folder to `~/.claude/skills/vuln-hunt/` (all users) or `.claude/skills/vuln-hunt/` inside a project.
- **Claude apps:** zip the folder so `SKILL.md` is inside it, and upload it as a skill, if your plan or organization allows custom skills.

Requirements: Python 3 (standard library only), `git`, and a way to run the target repo's tests against a local test database with mocked providers.

## Use

Open the repo you want to assess, start your agent, and ask for a vulnerability hunt. For example:

> Run vuln-hunt on this repo. Focus on payouts and ledger. Attack classes: idempotency-double-spend, race-condition-balance, tenant-isolation, webhook-integrity.

The agent follows `SKILL.md`. Scratch files and state go in `.vuln-hunt/` inside the target repo. Add it to `.git/info/exclude`, not `.gitignore`, so it is never committed.

### Running the scripts by hand

All commands print JSON, except `run-new`, which prints the run id. Set `S` to this repo's `scripts/` folder. The database defaults to `.vuln-hunt/vdh.db`, or set `VULNHUNT_DB`.

```bash
python3 $S/vdb.py init
RUN=$(python3 $S/vdb.py run-new --repo myrepo --note "pre-release sweep")

python3 $S/vdb.py hunt-add --run $RUN --area src/payouts --class idempotency-double-spend
python3 $S/vdb.py hunt-start --id 1
python3 $S/vdb.py finding-add --run $RUN --hunt 1 \
  --title "Payout replay credits twice" --severity high \
  --attacker "authenticated merchant" --boundary "payout idempotency" \
  --files src/payouts/service.py:88 \
  --poc .vuln-hunt/poc/F001_test.py --patch .vuln-hunt/patches/F001.diff
python3 $S/vdb.py hunt-done --id 1

python3 $S/check_finding.py --run $RUN --all          # deterministic gate
python3 $S/vdb.py finding-set --id 1 --status confirmed --reachability EXPLOITABLE_NOW
python3 $S/vdb.py dedup-candidates --run $RUN
python3 $S/make_report.py --run $RUN --out .vuln-hunt/report.md
```

## What is in the repo

```
SKILL.md                      Workflow, hard rules, exact commands per stage
scripts/vdb.py                SQLite store and CLI: runs, stages, hunts, findings, wishes, dedup, coverage
scripts/check_finding.py      Deterministic gate for findings (no model)
scripts/make_report.py        Markdown report generator (no model)
references/attack-classes.md  Default attack classes for payments, wallet and ledger code
references/prompts.md         Prompts for the Recon, Hunter, Validator and Dedup roles
references/report-template.md Shape of the final summary
```

### Finding statuses

`filed` (hunter wrote it) then `checked` (passed the script gate) then `confirmed`, `rejected` or `needs-human` (validator verdict). Duplicates become `duplicate` with a pointer to the kept finding. Reachability is recorded as `EXPLOITABLE_NOW`, `REAL_BUT_LATENT` or `UNREACHABLE`.

### What `check_finding.py` verifies

- Attacker and trust boundary are filled in.
- Every cited file exists in the repo.
- The PoC file exists. Python PoCs must also compile. For other languages only existence is checked.
- The patch file exists and `git apply --check` passes.

Failures are rejected automatically with the reason recorded.

### Default attack classes

Money movement (idempotency and double-spend, balance races, ledger invariants, amount and currency rounding, settlement and reconciliation), access control (object-level and function-level authorization, mass assignment, tenant isolation), authentication and secrets (session and token handling, webhook integrity, secrets in code), data and injection (injection, PII exposure, SSRF and file handling, unsafe parsing), and platform (dependencies, business-logic limits, fail-open error handling). Details and definitions are in `references/attack-classes.md`. Recon can add repo-specific classes.

## Limits

- This is a single-session skill. There is no worker pool, no overnight fleet runs and no cross-repo tracing. If it proves useful, the same prompts, schema and rules can be reused in a headless orchestrator.
- Validators may run on the same model as hunters unless your setup lets you choose another.
- It does not claim a false-negative rate. Zero findings in a cell means "not found in this pass", not "secure". The report states what was and was not covered.
- Quality depends heavily on the recon step and on the repo being runnable in a sandbox. If tests cannot run without production services, build that environment first.
- It finds and proposes. It does not merge, deploy or exploit live systems.

## Contributing

Issues and pull requests are welcome. Useful additions: attack classes for other domains, PoC checks for more languages, and a headless orchestrator that runs the same stages on a schedule.

## Licence

No licence has been chosen yet.
