#!/usr/bin/env python3
"""vuln-hunt state store. One SQLite file, keyed so any stage can resume.

DB path: $VULNHUNT_DB or .vuln-hunt/vdh.db (relative to cwd).
All commands print JSON (or plain run id for run-new) so agents can parse them.
"""
import argparse
import json
import os
import sqlite3
import sys
import time

DB = os.environ.get("VULNHUNT_DB", ".vuln-hunt/vdh.db")
STAGES = ["recon", "hunt", "validate", "dedup", "gapfill", "report"]
SHALLOW_SECONDS = 120

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  run_id INTEGER PRIMARY KEY AUTOINCREMENT, repo TEXT, note TEXT, created REAL);
CREATE TABLE IF NOT EXISTS stages(
  run_id INTEGER, repo TEXT, stage TEXT, status TEXT, updated REAL,
  PRIMARY KEY(run_id, repo, stage));
CREATE TABLE IF NOT EXISTS hunts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, area TEXT, attack_class TEXT,
  status TEXT DEFAULT 'queued', attempts INTEGER DEFAULT 0, findings INTEGER DEFAULT 0,
  started REAL, finished REAL);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, hunt_id INTEGER, title TEXT,
  severity TEXT, attacker TEXT, boundary TEXT, files TEXT, poc TEXT, patch TEXT,
  summary TEXT, status TEXT DEFAULT 'filed', reason TEXT, reachability TEXT,
  duplicate_of INTEGER, root_cause TEXT, created REAL);
CREATE TABLE IF NOT EXISTS wishes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, hunt_id INTEGER, text TEXT, created REAL);
"""


def conn():
    os.makedirs(os.path.dirname(DB) or ".", exist_ok=True)
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    return c


def out(obj):
    print(json.dumps(obj, indent=2, default=str))


def rows(c, sql, *a):
    return [dict(r) for r in c.execute(sql, a).fetchall()]


def repo_of(c, run):
    r = c.execute("SELECT repo FROM runs WHERE run_id=?", (run,)).fetchone()
    if not r:
        sys.exit(f"no such run {run}")
    return r["repo"]


def main():
    p = argparse.ArgumentParser(prog="vdb")
    sp = p.add_subparsers(dest="cmd", required=True)

    def add(name, *args):
        s = sp.add_parser(name)
        for a in args:
            kw = {}
            if a.endswith("!"):
                a = a[:-1]
                kw["required"] = True
            s.add_argument("--" + a, **kw)
        return s

    add("init")
    add("run-new", "repo!", "note")
    add("status", "run!")
    add("stage-set", "run!", "stage!", "status!")
    add("hunt-add", "run!", "area!", "class!")
    add("hunts", "run!", "status")
    add("hunt-start", "id!")
    add("hunt-done", "id!")
    add("hunt-requeue", "id!")
    add("finding-add", "run!", "hunt", "title!", "severity!", "attacker!", "boundary!",
        "files!", "poc!", "patch!", "summary")
    add("finding-show", "id!")
    add("finding-set", "id!", "status!", "reason", "reachability")
    add("findings", "run!", "status")
    add("wish-add", "run!", "hunt", "text!")
    add("wishes", "run!")
    add("dedup-candidates", "run!")
    add("dedup", "keep!", "dupes!", "root-cause")
    add("coverage", "run!")
    a = p.parse_args()
    c = conn()
    now = time.time()

    if a.cmd == "init":
        out({"db": os.path.abspath(DB), "ok": True})
    elif a.cmd == "run-new":
        cur = c.execute("INSERT INTO runs(repo,note,created) VALUES(?,?,?)",
                        (a.repo, a.note or "", now))
        run = cur.lastrowid
        for s in STAGES:
            c.execute("INSERT INTO stages VALUES(?,?,?,?,?)", (run, a.repo, s, "pending", now))
        c.commit()
        print(run)
    elif a.cmd == "status":
        repo = repo_of(c, a.run)
        out({
            "stages": rows(c, "SELECT stage,status FROM stages WHERE run_id=? AND repo=? ORDER BY rowid", a.run, repo),
            "hunts": rows(c, "SELECT status,COUNT(*) n FROM hunts WHERE run_id=? GROUP BY status", a.run),
            "findings": rows(c, "SELECT status,COUNT(*) n FROM findings WHERE run_id=? GROUP BY status", a.run),
        })
    elif a.cmd == "stage-set":
        if a.stage not in STAGES:
            sys.exit(f"stage must be one of {STAGES}")
        repo = repo_of(c, a.run)
        c.execute("UPDATE stages SET status=?, updated=? WHERE run_id=? AND repo=? AND stage=?",
                  (a.status, now, a.run, repo, a.stage))
        c.commit()
        out({"ok": True})
    elif a.cmd == "hunt-add":
        dup = c.execute("SELECT id FROM hunts WHERE run_id=? AND area=? AND attack_class=?",
                        (a.run, a.area, a.__dict__["class"])).fetchone()
        if dup:
            out({"id": dup["id"], "note": "already queued"})
        else:
            cur = c.execute("INSERT INTO hunts(run_id,area,attack_class) VALUES(?,?,?)",
                            (a.run, a.area, a.__dict__["class"]))
            c.commit()
            out({"id": cur.lastrowid})
    elif a.cmd == "hunts":
        if a.status:
            out(rows(c, "SELECT * FROM hunts WHERE run_id=? AND status=?", a.run, a.status))
        else:
            out(rows(c, "SELECT * FROM hunts WHERE run_id=?", a.run))
    elif a.cmd == "hunt-start":
        c.execute("UPDATE hunts SET status='running', started=?, attempts=attempts+1 WHERE id=?",
                  (now, a.id))
        c.commit()
        out({"ok": True})
    elif a.cmd == "hunt-done":
        h = c.execute("SELECT * FROM hunts WHERE id=?", (a.id,)).fetchone()
        if not h:
            sys.exit("no such hunt")
        n = c.execute("SELECT COUNT(*) FROM findings WHERE hunt_id=?", (a.id,)).fetchone()[0]
        dur = now - (h["started"] or now)
        shallow = n == 0 and dur < SHALLOW_SECONDS
        status = "shallow" if shallow else "done"
        c.execute("UPDATE hunts SET status=?, finished=?, findings=? WHERE id=?",
                  (status, now, n, a.id))
        c.commit()
        out({"status": status, "findings": n, "seconds": round(dur, 1),
             "advice": "requeue once after checking for a crashed dependency" if shallow else ""})
    elif a.cmd == "hunt-requeue":
        h = c.execute("SELECT attempts FROM hunts WHERE id=?", (a.id,)).fetchone()
        if h and h["attempts"] >= 2:
            out({"ok": False, "reason": "already retried once; do not requeue again"})
        else:
            c.execute("UPDATE hunts SET status='queued' WHERE id=?", (a.id,))
            c.commit()
            out({"ok": True})
    elif a.cmd == "finding-add":
        cur = c.execute(
            "INSERT INTO findings(run_id,hunt_id,title,severity,attacker,boundary,files,poc,patch,summary,created)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (a.run, a.hunt, a.title, a.severity, a.attacker, a.boundary, a.files, a.poc,
             a.patch, a.summary or "", now))
        c.commit()
        out({"id": cur.lastrowid})
    elif a.cmd == "finding-show":
        r = c.execute("SELECT * FROM findings WHERE id=?", (a.id,)).fetchone()
        out(dict(r) if r else {"error": "not found"})
    elif a.cmd == "finding-set":
        c.execute("UPDATE findings SET status=?, reason=COALESCE(?,reason), reachability=COALESCE(?,reachability) WHERE id=?",
                  (a.status, a.reason, a.reachability, a.id))
        c.commit()
        out({"ok": True})
    elif a.cmd == "findings":
        if a.status:
            out(rows(c, "SELECT * FROM findings WHERE run_id=? AND status=?", a.run, a.status))
        else:
            out(rows(c, "SELECT * FROM findings WHERE run_id=?", a.run))
    elif a.cmd == "wish-add":
        c.execute("INSERT INTO wishes(run_id,hunt_id,text,created) VALUES(?,?,?,?)",
                  (a.run, a.hunt, a.text, now))
        c.commit()
        out({"ok": True})
    elif a.cmd == "wishes":
        out(rows(c, "SELECT * FROM wishes WHERE run_id=?", a.run))
    elif a.cmd == "dedup-candidates":
        fs = rows(c, "SELECT id,title,files,status FROM findings WHERE run_id=? AND duplicate_of IS NULL"
                     " AND status NOT IN ('rejected')", a.run)
        index = {}
        for f in fs:
            for part in (f["files"] or "").split(","):
                path = part.strip().split(":")[0]
                if path:
                    index.setdefault(path, set()).add(f["id"])
        # union-find over shared files
        parent = {f["id"]: f["id"] for f in fs}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for ids in index.values():
            ids = sorted(ids)
            for i in ids[1:]:
                parent[find(i)] = find(ids[0])
        groups = {}
        for f in fs:
            groups.setdefault(find(f["id"]), []).append(f)
        out([g for g in groups.values() if len(g) > 1])
    elif a.cmd == "dedup":
        keep = int(a.keep)
        ids = [int(x) for x in a.dupes.split(",") if x.strip()]
        for i in ids:
            c.execute("UPDATE findings SET status='duplicate', duplicate_of=? WHERE id=?", (keep, i))
        if a.__dict__["root_cause"]:
            c.execute("UPDATE findings SET root_cause=? WHERE id=?", (a.__dict__["root_cause"], keep))
        c.commit()
        out({"kept": keep, "folded": ids})
    elif a.cmd == "coverage":
        out({
            "cells": rows(c, "SELECT area,attack_class,status,findings,attempts FROM hunts WHERE run_id=?"
                             " ORDER BY area,attack_class", a.run),
            "thin": rows(c, "SELECT area,attack_class,status FROM hunts WHERE run_id=?"
                            " AND status IN ('queued','shallow','running')", a.run),
        })


if __name__ == "__main__":
    main()
