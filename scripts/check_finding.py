#!/usr/bin/env python3
"""Deterministic gate for findings. No model involved.

Checks: attacker and boundary present, cited files exist, PoC and patch exist,
PoC parses (Python via compile; other languages presence only), patch applies
with `git apply --check`. Passing findings move filed -> checked; failures -> rejected.
"""
import argparse
import json
import os
import sqlite3
import subprocess
import sys

DB = os.environ.get("VULNHUNT_DB", ".vuln-hunt/vdh.db")


def check(f, root):
    problems = []
    if not (f["attacker"] or "").strip():
        problems.append("missing attacker")
    if not (f["boundary"] or "").strip():
        problems.append("missing trust boundary")

    files = [x.strip().split(":")[0] for x in (f["files"] or "").split(",") if x.strip()]
    if not files:
        problems.append("no cited files")
    for p in files:
        if not os.path.isfile(os.path.join(root, p)):
            problems.append(f"cited file not found: {p}")

    poc = f["poc"] or ""
    poc_path = os.path.join(root, poc)
    if not poc or not os.path.isfile(poc_path):
        problems.append(f"PoC missing: {poc or '(none)'}")
    elif poc.endswith(".py"):
        try:
            with open(poc_path, "rb") as fh:
                compile(fh.read(), poc_path, "exec")
        except SyntaxError as e:
            problems.append(f"PoC does not parse: {e}")

    patch = f["patch"] or ""
    patch_path = os.path.join(root, patch)
    if not patch or not os.path.isfile(patch_path):
        problems.append(f"patch missing: {patch or '(none)'}")
    elif os.path.isdir(os.path.join(root, ".git")):
        r = subprocess.run(["git", "apply", "--check", os.path.abspath(patch_path)],
                           cwd=root, capture_output=True, text=True)
        if r.returncode != 0:
            problems.append("patch does not apply cleanly: " + r.stderr.strip()[:200])
    else:
        problems.append("repo is not a git checkout; cannot verify patch applies")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--id")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--root", default=".")
    a = ap.parse_args()
    if not a.id and not a.all:
        sys.exit("give --id or --all")

    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    if a.id:
        fs = c.execute("SELECT * FROM findings WHERE id=? AND run_id=?", (a.id, a.run)).fetchall()
    else:
        fs = c.execute("SELECT * FROM findings WHERE run_id=? AND status='filed'", (a.run,)).fetchall()

    results = []
    for f in fs:
        problems = check(f, a.root)
        if problems:
            c.execute("UPDATE findings SET status='rejected', reason=? WHERE id=?",
                      ("deterministic check: " + "; ".join(problems), f["id"]))
        else:
            c.execute("UPDATE findings SET status='checked' WHERE id=?", (f["id"],))
        results.append({"id": f["id"], "ok": not problems, "problems": problems})
    c.commit()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
