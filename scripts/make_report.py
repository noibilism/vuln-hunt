#!/usr/bin/env python3
"""Generate the markdown report from the DB. No model involved."""
import argparse
import os
import sqlite3
import time

DB = os.environ.get("VULNHUNT_DB", ".vuln-hunt/vdh.db")
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--out", default=".vuln-hunt/report.md")
    a = ap.parse_args()

    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    run = c.execute("SELECT * FROM runs WHERE run_id=?", (a.run,)).fetchone()
    if not run:
        raise SystemExit("no such run")
    fs = [dict(r) for r in c.execute("SELECT * FROM findings WHERE run_id=?", (a.run,))]
    hunts = [dict(r) for r in c.execute("SELECT * FROM hunts WHERE run_id=?", (a.run,))]
    wishes = [dict(r) for r in c.execute("SELECT * FROM wishes WHERE run_id=?", (a.run,))]

    def by(status):
        xs = [f for f in fs if f["status"] == status]
        return sorted(xs, key=lambda f: (SEV.get((f["severity"] or "").lower(), 9), f["id"]))

    counts = {}
    for f in fs:
        counts[f["status"]] = counts.get(f["status"], 0) + 1

    L = []
    L.append(f"# Vulnerability hunt report: {run['repo']} (run {a.run})")
    L.append(f"Generated {time.strftime('%Y-%m-%d %H:%M')}. Note: {run['note'] or '-'}\n")
    L.append("## Summary")
    L.append(f"- Hunts: {len(hunts)} ({sum(h['status']=='done' for h in hunts)} done, "
             f"{sum(h['status']=='shallow' for h in hunts)} shallow, "
             f"{sum(h['status'] in ('queued','running') for h in hunts)} not finished)")
    L.append("- Findings by status: " + (", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "none"))
    L.append("- No false-negative rate is claimed. Absence of findings means not found in this pass.\n")

    L.append("## Confirmed")
    for f in by("confirmed"):
        L.append(f"### F{f['id']:03d} {f['title']} [{f['severity']}]")
        L.append(f"- Attacker: {f['attacker']}")
        L.append(f"- Trust boundary: {f['boundary']}")
        L.append(f"- Reachability: {f['reachability'] or 'not recorded'}")
        L.append(f"- Files: {f['files']}")
        L.append(f"- PoC: `{f['poc']}`  Patch: `{f['patch']}`")
        if f["root_cause"]:
            L.append(f"- Root cause: {f['root_cause']}")
        L.append(f"- {f['summary']}\n")
    if not by("confirmed"):
        L.append("None.\n")

    L.append("## Needs a human")
    for f in by("needs-human"):
        L.append(f"- F{f['id']:03d} {f['title']} [{f['severity']}]: {f['reason']}")
    if not by("needs-human"):
        L.append("None.")
    L.append("")

    L.append("## Rejected and duplicates")
    L.append(f"- Rejected: {len(by('rejected'))}. Duplicates folded: {len(by('duplicate'))}.")
    for f in by("rejected")[:20]:
        L.append(f"  - F{f['id']:03d} {f['title']}: {f['reason']}")
    L.append("")

    L.append("## Coverage")
    for h in sorted(hunts, key=lambda h: (h["area"], h["attack_class"])):
        L.append(f"- {h['area']} x {h['attack_class']}: {h['status']}, {h['findings']} findings, "
                 f"{h['attempts']} attempt(s)")
    L.append("")

    L.append("## Wishlist (what the sandbox lacked)")
    for w in wishes:
        L.append(f"- {w['text']}")
    if not wishes:
        L.append("None recorded.")

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w") as fh:
        fh.write("\n".join(L) + "\n")
    print(a.out)


if __name__ == "__main__":
    main()
