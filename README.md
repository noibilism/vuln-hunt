# vuln-hunt

An agent skill for authorized, single-repo vulnerability hunting: Recon, Hunt, Validate, Dedup, Report. Findings need a failing PoC and a patch, validators only disprove, and state lives in SQLite so runs resume. Inspired by Cloudflare's "Build your own vulnerability harness".

Use only on code you own or are authorized to assess. Run PoCs in a sandbox with no production credentials or real customer data.

Layout: `SKILL.md` (workflow and rules), `scripts/` (vdb.py, check_finding.py, make_report.py), `references/` (attack classes, role prompts, report template).
