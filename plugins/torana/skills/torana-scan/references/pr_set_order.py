#!/usr/bin/env python3
"""The merge order of a fix that spans repositories (a PR set), and keeping the dependents' PRs in step with it.

G4 (2026-12-06): one upgrade landed as four PRs. Two of them failed CI ("No solution found") until the PR of the
repository they depend on merged, because each dependent's CI resolved against that repository's main, which still
pinned the old version. Nothing said which PR goes first, and nothing re-ran the dependents' CI after it merged.

    order     the plan records (+ a checkout per target) → order.json: who provides what, who waits for whom
    annotate  order.json + each plan's PR → a "Merge order" block in every PR body; a dependent whose provider is
              not merged yet is put back to draft (only if it was ready)
    advance   for each dependent whose providers have ALL merged: re-run its failed CI on the current head, and mark it
              ready again if `annotate` was what made it a draft. `--watch` repeats until nothing waits

⭐ GENERIC: who waits for whom is read from the checkouts, never from repository names. Plan X waits for plan Y when
X's manifest declares a package that Y's project IS (pyproject `[project].name`, package.json `name`). Unrelated
plans of one set are independent (level 0 each): nothing is ordered that does not need to be.

⛔ IT NEVER MERGES, PUSHES OR CLOSES. A person merges; this script only re-runs CI that already ran and moves a PR
between draft and ready for review. Every `gh` call it makes is printed with `--dry-run` instead.

Usage:
    pr_set_order.py order --rec rec-a.json --rec rec-b.json --checkout repo:github.com/o/a=../a … --out order.json
    pr_set_order.py annotate --order order.json --pr PLAN_ID=https://github.com/o/a/pull/7 … [--dry-run]
    pr_set_order.py advance --order order.json [--watch SECONDS] [--dry-run]
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
for _whl in sorted(glob.glob(os.path.join(_HERE, "vendor", "*.whl"))):
    sys.path.insert(0, _whl)

SCHEMA = "torana.pr_set_order.v1"
BEGIN, END = "<!-- torana:pr-set-order -->", "<!-- /torana:pr-set-order -->"
_TRAILER = re.compile(r"^Torana-[A-Za-z-]+:", re.M)
_PR_URL = re.compile(r"^https://github\.com/(?P<repo>[^/]+/[^/]+)/pull/(?P<n>\d+)/?$")
_RERUN = ("failure", "cancelled", "timed_out", "startup_failure")

Runner = Callable[[List[str]], Tuple[int, str, str]]


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


def gh_runner(args: List[str]) -> Tuple[int, str, str]:
    p = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


# ── what each checkout provides and needs ────────────────────────────────────────────

def norm(name: str) -> str:
    """PEP 503 for pypi; npm names are already lowercase."""
    return re.sub(r"[-_.]+", "-", str(name or "")).lower().strip()


_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _toml(path: str) -> Dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return {}
    try:
        import tomllib
        return tomllib.loads(raw.decode("utf-8"))
    except ImportError:
        import tomlkit
        return tomlkit.parse(raw.decode("utf-8")).unwrap()
    except ValueError:
        return {}


def project_names(root: str) -> Tuple[List[str], List[str]]:
    """(the package names this checkout's project IS, the package names it DECLARES as dependencies)."""
    provides, needs = [], []
    py = _toml(os.path.join(root, "pyproject.toml"))
    proj = py.get("project") if isinstance(py.get("project"), dict) else {}
    if proj.get("name"):
        provides.append(norm(proj["name"]))
    reqs = list(proj.get("dependencies") or [])
    for extra in (proj.get("optional-dependencies") or {}).values():
        reqs += list(extra or [])
    for grp in (py.get("dependency-groups") or {}).values():
        reqs += [r for r in grp or [] if isinstance(r, str)]
    for r in reqs:
        m = _REQ_NAME.match(str(r))
        if m:
            needs.append(norm(m.group(1)))
    try:
        with open(os.path.join(root, "package.json"), encoding="utf-8") as fh:
            pj = json.load(fh)
    except (OSError, ValueError):
        pj = None
    if isinstance(pj, dict):
        if pj.get("name"):
            provides.append(str(pj["name"]).lower())
        for k in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            if isinstance(pj.get(k), dict):
                needs += [str(n).lower() for n in pj[k]]
    return sorted(set(provides)), sorted(set(needs) - set(provides))


def compute_order(plans: List[Dict[str, Any]], checkouts: Dict[str, str]) -> Dict[str, Any]:
    """`plans`: `{"plan_id", "repo"}` each. Raises ValueError for a missing checkout or a dependency cycle."""
    info = {}
    for p in plans:
        root = checkouts.get(p["repo"])
        if not root or not os.path.isdir(root):
            raise ValueError(f"no checkout for {p['repo']}: pass --checkout {p['repo']}=PATH")
        info[p["plan_id"]] = dict(zip(("provides", "needs"), project_names(root)))
    out = []
    for p in plans:
        waits, why = [], []
        for q in plans:
            if q["plan_id"] == p["plan_id"]:
                continue
            shared = sorted(set(info[p["plan_id"]]["needs"]) & set(info[q["plan_id"]]["provides"]))
            if shared:
                waits.append(q["plan_id"])
                why.append(f"{p['repo']} declares {', '.join(shared)}, which {q['repo']} provides: its CI resolves "
                           f"against {q['repo']}'s default branch, so it cannot pass until that PR merges")
        out.append({"plan_id": p["plan_id"], "repo": p["repo"], "provides": info[p["plan_id"]]["provides"],
                    "waits_for": waits, "why": why, "pr_url": p.get("pr_url"), "drafted_by_order": False,
                    "reran_for": []})
    level: Dict[str, int] = {}
    pending = {x["plan_id"]: set(x["waits_for"]) for x in out}
    n = 0
    while pending:
        ready = sorted(k for k, w in pending.items() if w <= set(level))
        if not ready:
            raise ValueError("the PR set's dependencies form a cycle: " + ", ".join(
                f"{k} waits for {sorted(w)}" for k, w in sorted(pending.items())))
        for k in ready:
            level[k] = n
            pending.pop(k)
        n += 1
    for x in out:
        x["level"] = level[x["plan_id"]]
    out.sort(key=lambda x: (x["level"], x["repo"]))
    return {"schema": SCHEMA, "plans": out,
            "levels": [[x["plan_id"] for x in out if x["level"] == i] for i in range(n)]}


# ── the PR bodies ────────────────────────────────────────────────────────────────────

def _short(repo: str) -> str:
    return repo.rsplit("/", 1)[-1]


def order_block(order: Dict[str, Any], plan_id: str) -> str:
    """The "Merge order" block for one PR of the set."""
    by = {x["plan_id"]: x for x in order["plans"]}
    me = by[plan_id]
    lines = [BEGIN, f"## Merge order (this fix spans {len(order['plans'])} repositories)"]
    for x in order["plans"]:
        where = x.get("pr_url") or "PR not opened yet"
        this = " ← this PR" if x["plan_id"] == plan_id else ""
        if x["waits_for"]:
            names = ", ".join(_short(by[w]["repo"]) for w in x["waits_for"])
            lines.append(f"{x['level'] + 1}. {_short(x['repo'])} ({where}): after {names} merges{this}")
        elif any(x["plan_id"] in y["waits_for"] for y in order["plans"]):
            lines.append(f"{x['level'] + 1}. {_short(x['repo'])} ({where}): merge first{this}")
        else:
            lines.append(f"{x['level'] + 1}. {_short(x['repo'])} ({where}): independent, merge any time{this}")
    if me["waits_for"]:
        lines += ["", "This PR waits: " + "; ".join(me["why"]) + ". It stays a draft until then; its CI is re-run "
                  "when that PR merges."]
    lines.append(END)
    return "\n".join(lines)


def with_block(body: str, block: str) -> str:
    """`body` with the order block replaced, or inserted before Torana's trailer lines (which stay last)."""
    if BEGIN in body and END in body:
        head, rest = body.split(BEGIN, 1)
        return head + block + rest.split(END, 1)[1]
    m = _TRAILER.search(body)
    if m:
        return body[:m.start()].rstrip() + "\n\n" + block + "\n\n" + body[m.start():]
    return body.rstrip() + "\n\n" + block + "\n"


def _pr(url: str) -> Tuple[str, str]:
    m = _PR_URL.match(url or "")
    if not m:
        raise ValueError(f"not a GitHub pull request URL: {url!r}")
    return m.group("repo"), m.group("n")


def _view(run: Runner, url: str, fields: str) -> Dict[str, Any]:
    repo, n = _pr(url)
    rc, out, err = run(["pr", "view", n, "-R", repo, "--json", fields])
    if rc != 0:
        raise RuntimeError(f"gh pr view {url}: {err.strip()[-300:]}")
    return json.loads(out or "{}")


def _act(run: Runner, args: List[str], dry: bool, done: List[str]) -> None:
    done.append("gh " + " ".join(args))
    if dry:
        return
    rc, _, err = run(args)
    if rc != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])}: {err.strip()[-300:]}")


def annotate(order: Dict[str, Any], prs: Dict[str, str], run: Runner, dry: bool = False) -> List[str]:
    """Write each PR's URL into the order, the order block into each PR body, and draft every dependent whose
    providers are not all merged. Returns the gh commands (run, or only listed with `dry`)."""
    by = {x["plan_id"]: x for x in order["plans"]}
    for pid, url in prs.items():
        if pid not in by:
            raise ValueError(f"{pid} is not a plan of this PR set")
        _pr(url)
        by[pid]["pr_url"] = url
    done: List[str] = []
    merged = {pid: _view(run, x["pr_url"], "state")["state"] == "MERGED"
              for pid, x in by.items() if x.get("pr_url")}
    for pid, x in by.items():
        if not x.get("pr_url"):
            continue
        repo, n = _pr(x["pr_url"])
        pr = _view(run, x["pr_url"], "body,isDraft,state")
        if pr.get("state") != "OPEN":
            continue
        body = with_block(pr.get("body") or "", order_block(order, pid))
        if body != (pr.get("body") or ""):
            _act(run, ["pr", "edit", n, "-R", repo, "--body", body], dry, done)
        waiting = [w for w in x["waits_for"] if not merged.get(w)]
        if waiting and not pr.get("isDraft"):
            _act(run, ["pr", "ready", n, "-R", repo, "--undo"], dry, done)
            x["drafted_by_order"] = True
    return done


def advance(order: Dict[str, Any], run: Runner, dry: bool = False) -> Tuple[List[Dict[str, Any]], List[str]]:
    """One pass: (each dependent's state, the gh commands). A dependent whose providers all merged gets its failed CI
    runs on the current head re-run (once per head), and goes back to ready if `annotate` drafted it and its checks
    are green."""
    by = {x["plan_id"]: x for x in order["plans"]}
    done: List[str] = []
    states = []
    for pid, x in by.items():
        if not x["waits_for"]:
            continue
        st = {"plan_id": pid, "repo": x["repo"], "pr_url": x.get("pr_url")}
        if not x.get("pr_url"):
            states.append({**st, "state": "no_pr"})
            continue
        prov = {w: _view(run, by[w]["pr_url"], "state")["state"] if by[w].get("pr_url") else "NO_PR"
                for w in x["waits_for"]}
        if any(s == "CLOSED" for s in prov.values()):
            states.append({**st, "state": "blocked", "why": "a PR it waits for was closed without merging: "
                           + ", ".join(by[w]["repo"] for w, s in prov.items() if s == "CLOSED")})
            continue
        if not all(s == "MERGED" for s in prov.values()):
            states.append({**st, "state": "waiting", "waits_for": [by[w]["repo"] for w, s in prov.items()
                                                                   if s != "MERGED"]})
            continue
        repo, n = _pr(x["pr_url"])
        pr = _view(run, x["pr_url"], "state,isDraft,headRefName,headRefOid,statusCheckRollup")
        if pr.get("state") != "OPEN":
            states.append({**st, "state": pr.get("state", "").lower() or "unknown"})
            continue
        head = pr.get("headRefOid")
        if head not in x["reran_for"]:
            rc, out, err = run(["run", "list", "-R", repo, "--branch", pr.get("headRefName", ""), "--json",
                                "databaseId,conclusion,headSha,status", "-L", "50"])
            if rc != 0:
                raise RuntimeError(f"gh run list {repo}: {err.strip()[-300:]}")
            for r in json.loads(out or "[]"):
                if r.get("headSha") == head and r.get("conclusion") in _RERUN:
                    _act(run, ["run", "rerun", str(r["databaseId"]), "-R", repo, "--failed"], dry, done)
            if not dry:
                x["reran_for"].append(head)
            states.append({**st, "state": "ci_rerun", "head": head})
            continue
        checks = pr.get("statusCheckRollup") or []
        green = bool(checks) and all((c.get("conclusion") or c.get("state")) in ("SUCCESS", "NEUTRAL", "SKIPPED")
                                     for c in checks)
        if x.get("drafted_by_order") and pr.get("isDraft") and green:
            _act(run, ["pr", "ready", n, "-R", repo], dry, done)
            if not dry:
                x["drafted_by_order"] = False
            states.append({**st, "state": "ready"})
            continue
        states.append({**st, "state": "ci_green" if green else "ci_running_or_red"})
    return states, done


# ── the script ───────────────────────────────────────────────────────────────────────

def _load(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _save(path: str, order: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(order, fh, indent=1)


def _pairs(items: Sequence[str], flag: str) -> Dict[str, str]:
    out = {}
    for it in items:
        if "=" not in it:
            raise ValueError(f"{flag} takes KEY=VALUE, got {it!r}")
        k, v = it.split("=", 1)
        out[k] = v
    return out


def main(argv: Optional[List[str]] = None, run: Runner = gh_runner) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("order", help="compute the merge order from the plan records and the checkouts")
    o.add_argument("--rec", action="append", required=True, help="`torana remediation-plan <id> get --format json`")
    o.add_argument("--checkout", action="append", default=[], metavar="REPO_KEY=PATH")
    o.add_argument("--out", required=True)
    an = sub.add_parser("annotate", help="write the order into each PR body; draft the dependents")
    an.add_argument("--order", required=True)
    an.add_argument("--pr", action="append", default=[], metavar="PLAN_ID=PR_URL")
    an.add_argument("--dry-run", action="store_true")
    ad = sub.add_parser("advance", help="re-run a dependent's CI once its providers merged; ready it again")
    ad.add_argument("--order", required=True)
    ad.add_argument("--watch", type=int, default=0, metavar="SECONDS", help="repeat every N seconds until nothing "
                    "waits (Ctrl-C to stop)")
    ad.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "order":
            plans = []
            for path in a.rec:
                r = _load(path)
                plans.append({"plan_id": r["id"], "repo": r["target_repository"], "pr_url": r.get("pr_url")})
            order = compute_order(plans, _pairs(a.checkout, "--checkout"))
            _save(a.out, order)
            for x in order["plans"]:
                print(f"{x['level'] + 1}. {x['repo']} ({x['plan_id']})"
                      + (f": waits for {', '.join(x['waits_for'])}" if x["waits_for"] else ": no wait"))
            return 0
        order = _load(a.order)
        if a.cmd == "annotate":
            done = annotate(order, _pairs(a.pr, "--pr"), run, a.dry_run)
            if not a.dry_run:
                _save(a.order, order)
            print(json.dumps({"gh": done, "dry_run": a.dry_run}, indent=1))
            return 0
        while True:
            states, done = advance(order, run, a.dry_run)
            if not a.dry_run:
                _save(a.order, order)
            print(json.dumps({"dependents": states, "gh": done, "dry_run": a.dry_run}, indent=1))
            if not a.watch or not any(s["state"] in ("waiting", "ci_rerun", "ci_running_or_red") for s in states):
                return 0
            time.sleep(a.watch)
    except (ValueError, RuntimeError, OSError, KeyError) as exc:
        log(f"ERROR: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
