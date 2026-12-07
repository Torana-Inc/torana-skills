#!/usr/bin/env python3
"""Discover how a checkout installs and tests itself. DISCOVERY ONLY: it returns commands, it runs nothing.

    a checkout  →  this script  →  per ecosystem: the install command and the test command, or why there is none

FIX_PR_DESIGN.md § "What runs before the PR opens" (gates 4 and 5 run the customer's OWN commands, discovered from
the repo rather than assumed) and REMEDIATION_BUILD.md § 2, phase 4 (gates 4 and 5 reuse the triage skill's ladder
rather than a second implementation). The ladder was prose in the triage skill, which a model
executes; this is the same ladder as code, so the apply job and the skill read one answer.

THE LADDER, v1 (uv and npm, as phase 2):

  pypi   install  a root Dockerfile that installs the project (`pip install .`, `uv pip install -e .`, …) and does
                  not read uv.lock         → the IMAGE's way (G5, 2026-12-06): a fresh `.torana-gate-venv`, the
                                             `-r` files the Dockerfile installs, then `-e .[test/tests/dev]` + pytest.
                                             unsupported when it needs what only the image build has (a git-ignored
                                             requirement file, a `name @ file:///app/...` wheel)
                  uv.lock                  → `uv sync --frozen`
                  poetry.lock              → unsupported (v1 runs uv only)
                  no lock, no Dockerfile, a `[project]` / setup.py → the PACKAGE's way: the same venv, `-e .[…]`
                  else                     → unsupported
         test     pytest configured        → `.torana-gate-venv/bin/python -m pytest` (venv routes) or
                                             `uv run --frozen pytest` (uv.lock); ⛔ NOT RUN when the install is not
                                             detected: a suite on whatever is installed here does not test the target
                  (pytest.ini, pyproject `[tool.pytest.ini_options]`, setup.cfg `[tool:pytest]`, tox.ini `[pytest]`,
                  a root conftest.py)
                  else a tox.ini with `[tox]` or `[testenv]` → `tox`
  npm    install  package-lock.json / npm-shrinkwrap.json → `npm ci`
                  yarn.lock / pnpm-lock.yaml / no lock    → unsupported
         test     `scripts.test`, unless it is npm init's placeholder → `npm test`
                  ... run by KARMA (see `karma_runner`)    → `npm test -- --watch=false --browsers=ChromeHeadless`
                                                             (`-- --single-run --browsers=ChromeHeadless` for a bare
                                                             `karma start`)
  make   test     a `test:` target in the root Makefile → `make test` (the old ladder's middle rung); not run in
                  a Python project (G5: its environment cannot be checked against the target)

  ⭐ Every DETECTED pypi install carries `python`: the argv that runs this environment's interpreter. Gate 4 asks it
  which version of each planned package it installed, and a version other than the plan's target is never tested.

⛔ A GATE COMMAND MUST END BY ITSELF AND NEVER OPEN A WINDOW. Karma's defaults are watch mode and a real browser:
on 2026-10-29 gate 5 on an Angular app (`ng test`) opened a visible Chrome on the developer's screen, finished its
suite in a minute (1 FAILED) and then sat watching until something killed it. That is why the karma rung adds
flags: they are not the customer's choice of what to test, only the way to run it unattended. The gate also sets
`CI=true` for every npm step (remediation_apply.py `GATE_ENV_EXTRA`), which many runners honour.

⭐ `not_detected` IS AN ANSWER, NOT AN ERROR. "No test suite found" is information a reviewer needs (FD § "What runs
before the PR opens"), so every step carries a status and a `why`: `detected` (with `cmd`), `not_detected` (nothing
found) or `unsupported` (found, but v1 does not run it). ⛔ A missing step is never reported as a passed one.

⚠️ WHAT RUNS, WHERE, AND WITH WHICH FLAGS IS NOT DECIDED HERE. The commands are the customer's own; whoever runs them
(gates 4 and 5) applies the bounds: their own compute only (Bhakta 2026-10-19), a time cap, a scrubbed environment.

⚠️ `--json` EMITS ONLY JSON on stdout.

Usage:
    python3 test_ladder.py --repo PATH [--json]
"""

from __future__ import annotations

import argparse
import configparser
import glob
import json
import os
import re
import shlex
import sys
from typing import Any, Dict, List, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
# ⭐ VENDORED PURE-PYTHON WHEELS are imported from the zip (`vendor/VENDORED.json`), as remediation_apply.py.
for _whl in sorted(glob.glob(os.path.join(_HERE, "vendor", "*.whl"))):
    sys.path.insert(0, _whl)

LADDER_VERSION = "1"
DETECTED, NOT_DETECTED, UNSUPPORTED = "detected", "not_detected", "unsupported"

#: What `npm init` writes into `scripts.test`. Running it fails by design, so it is not a suite.
_NPM_PLACEHOLDER = re.compile(r'echo\s+\\?"Error: no test specified\\?"\s*&&\s*exit\s+1')
_MAKE_TEST = re.compile(r"^test\s*:(?!=)", re.M)


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _step(status: str, why: str, cmd: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"status": status, **({"cmd": cmd} if cmd else {}), "why": why}


def _exists(root: str, name: str) -> bool:
    return os.path.isfile(os.path.join(root, name))


def _read(root: str, name: str) -> Optional[str]:
    try:
        with open(os.path.join(root, name), encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError):
        return None


def _toml(text: str) -> Optional[Dict[str, Any]]:
    try:
        import tomllib
        loads = tomllib.loads
    except ImportError:                                  # Python < 3.11: the vendored tomlkit
        import tomlkit

        def loads(t: str) -> Dict[str, Any]:
            return tomlkit.parse(t).unwrap()
    try:
        return loads(text)
    except ValueError:
        return None


def _ini_sections(root: str, name: str) -> List[str]:
    text = _read(root, name)
    if text is None:
        return []
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cp.read_string(text)
    except configparser.Error:
        return []
    return cp.sections()


# ── pypi ─────────────────────────────────────────────────────────────────────────────

def pytest_config(root: str) -> Optional[str]:
    """Where this checkout configures pytest, or None."""
    if _exists(root, "pytest.ini"):
        return "pytest.ini"
    py = _read(root, "pyproject.toml")
    if py is not None:
        data = _toml(py) or {}
        if "ini_options" in ((data.get("tool") or {}).get("pytest") or {}):
            return "pyproject.toml [tool.pytest.ini_options]"
    if "tool:pytest" in _ini_sections(root, "setup.cfg"):
        return "setup.cfg [tool:pytest]"
    if "pytest" in _ini_sections(root, "tox.ini"):
        return "tox.ini [pytest]"
    if _exists(root, "conftest.py"):
        return "conftest.py"
    return None


#: The scratch environment the Dockerfile route installs into, inside the applied copy (pytest skips a venv).
GATE_VENV = ".torana-gate-venv"
_RUN = re.compile(r"^\s*RUN\s+(?P<cmd>.*)$", re.I)
_COPY = re.compile(r"^\s*(?:COPY|ADD)\s+(?P<args>.*)$", re.I)
#: An install of THE PROJECT ITSELF: `pip install .`, `pip install -e .`, `uv pip install .[x]`, `uv-pip-install -e .`
_INSTALLS_PROJECT = re.compile(r"\b(?:uv[ -]pip[ -]install|pip3?\s+install|python3?\s+-m\s+pip\s+install)\b"
                               r"[^;&|]*?\s(?:-e\s+)?\.(?:\[[^\]]*\])?(?=\s|$|;|&|\|)")
_REQ_FILE = re.compile(r"\b(?:uv[ -]pip[ -]install|pip3?\s+install|python3?\s+-m\s+pip\s+install)\b[^;&|]*?"
                       r"\s(?:-r|--requirement)\s+(?P<f>\S+)")
_DIRECT_FILE = re.compile(r"@\s*file://(?P<path>/[^\s;\"']+)")


def _dockerfile_logical_lines(text: str) -> List[Tuple[int, str]]:
    """(first line number, instruction) with `\\` continuations joined and comment lines dropped."""
    out: List[Tuple[int, str]] = []
    cur, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if ln.startswith("#") and not cur:
            continue
        if ln.startswith("#"):
            continue
        if not cur:
            start = n
        if ln.endswith("\\"):
            cur += ln[:-1] + " "
            continue
        cur += ln
        if cur.strip():
            out.append((start, cur.strip()))
        cur = ""
    if cur.strip():
        out.append((start, cur.strip()))
    return out


def dockerfile_python_install(root: str) -> Optional[Dict[str, Any]]:
    """How the root `Dockerfile` installs this Python project, or None when it does not install it.

    `{"file", "line", "reads_uv_lock", "requirements": [files under root it installs with -r]}`. ⛔ G5 (2026-12-06):
    the image is what ships, so the gates install the way IT does. A repository can carry a `uv.lock` the image never
    reads (it installs `pyproject.toml` on a base image): `uv sync --frozen` on that lock tested litellm 1.74.15.post2
    while the plan's target was 1.100.4."""
    text = _read(root, "Dockerfile")
    if text is None:
        return None
    lines = _dockerfile_logical_lines(text)
    reads_uv_lock = any(re.search(r"\buv\s+sync\b", c) for _, c in lines if _RUN.match(c)) or any(
        re.search(r"(^|\s|/)uv\.lock(\s|$)", (m.group("args") if m else "")) for m in map(_COPY.match, (c for _, c in lines)))
    where, reqs = None, []
    for n, c in lines:
        m = _RUN.match(c)
        if not m:
            continue
        cmd = m.group("cmd")
        for r in _REQ_FILE.finditer(cmd):
            f = r.group("f").strip("'\"")
            f = f[2:] if f.startswith("./") else f
            if not os.path.isabs(f) and f not in reqs:
                reqs.append(f)
        if where is None and _INSTALLS_PROJECT.search(cmd):
            where = n
    if where is None:
        return None
    return {"file": "Dockerfile", "line": where, "reads_uv_lock": bool(reads_uv_lock), "requirements": reqs}


def _unreachable_direct_refs(root: str) -> List[str]:
    """`name @ file:///abs/path` dependencies in pyproject.toml whose path does not exist here (an image-only path such
    as `/app/deps/x.whl`): nothing outside that image can install them."""
    data = _toml(_read(root, "pyproject.toml") or "") or {}
    proj = data.get("project") or {}
    deps = list(proj.get("dependencies") or [])
    out = []
    for d in deps:
        m = _DIRECT_FILE.search(str(d))
        if m and not os.path.exists(m.group("path")):
            out.append(f"{str(d).split('@', 1)[0].strip()} from file://{m.group('path')}")
    return out


def _test_extras(root: str) -> List[str]:
    data = _toml(_read(root, "pyproject.toml") or "") or {}
    opt = (data.get("project") or {}).get("optional-dependencies") or {}
    return [k for k in ("test", "tests", "dev") if k in opt]


def _image_route(root: str, df: Dict[str, Any]) -> Dict[str, Any]:
    """The install step that mirrors the Dockerfile: a fresh venv, the requirement files the image installs, then the
    project (and pytest) on top — so the plan's edited manifest, not a lock the image never reads, picks versions.
    `df` None = the PACKAGE route (no lock, no Dockerfile): installed as `pip install .` would."""
    if df is None:
        df = {"file": None, "line": None, "requirements": []}
        where = "no lock and no Dockerfile: installed as a package, the way `pip install .` does"
    else:
        where = f"{df['file']}:{df['line']} installs the project"
    missing = [f for f in df["requirements"] if not _exists(root, f)]
    if missing:
        return _step(UNSUPPORTED, f"{where}, but the requirement file(s) it installs are not in the repository "
                                  f"({', '.join(missing)}): a build step outside it makes them")
    unreachable = _unreachable_direct_refs(root)
    if unreachable:
        return _step(UNSUPPORTED, f"{where}, but pyproject.toml takes {'; '.join(unreachable)}, a path only the "
                                  f"image build has: it cannot be installed outside the image")
    extras = _test_extras(root)
    target = "." + (f"[{','.join(extras)}]" if extras else "")
    reqs = " ".join(f"-r {shlex.quote(f)}" for f in df["requirements"])
    py = f"{GATE_VENV}/bin/python"
    script = (f"set -e; uv venv --quiet --allow-existing {GATE_VENV}; "
              f"uv pip install --quiet --python {py} {reqs} -e {shlex.quote(target)} pytest").replace("  ", " ")
    how = (f"{where} (not uv.lock): installed the same way into {GATE_VENV}" if df["file"] else
           f"{where}, into {GATE_VENV} (other versions resolve fresh; the plan's target is checked after the install)")
    return {**_step(DETECTED, how + (f", with {', '.join(df['requirements'])}" if df["requirements"] else ""),
                    ["sh", "-c", script]), "python": [py]}


def _installable_package(root: str) -> bool:
    """A PEP 621 `[project]` table or a setup.py: something `pip install .` can build."""
    data = _toml(_read(root, "pyproject.toml") or "") or {}
    return isinstance(data.get("project"), dict) or _exists(root, "setup.py")


def python_ladder(root: str) -> Optional[Dict[str, Any]]:
    if not any(_exists(root, f) for f in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")):
        return None
    uv = _exists(root, "uv.lock")
    df = dockerfile_python_install(root)
    venv = False                                    # installed into GATE_VENV (the image's or the package's way)
    if df and not df["reads_uv_lock"]:
        install, venv, manager = _image_route(root, df), True, "image"
    elif uv:
        install = {**_step(DETECTED, "uv.lock at the root" + (" (the Dockerfile installs it too)" if df else ""),
                           ["uv", "sync", "--frozen"]), "python": ["uv", "run", "--frozen", "--no-sync", "python"]}
        manager = "uv"
    elif _exists(root, "poetry.lock"):
        install, manager = _step(UNSUPPORTED, "poetry.lock at the root: v1 installs uv projects only"), None
    elif _installable_package(root):
        install, venv, manager = _image_route(root, None), True, "package"
    else:
        install, manager = _step(UNSUPPORTED, "no uv.lock, no Dockerfile that installs the project and nothing "
                                              "`pip install .` can build at the root"), None
    where = pytest_config(root)
    if where and install["status"] != DETECTED:
        # ⛔ G5: a suite run on whatever happens to be installed here does not test the plan's target, and its
        # verdict would be read as one that did. Not run, with the install's reason.
        test = _step(NOT_DETECTED, f"pytest configured in {where}, but not run: there is no install of this "
                                   f"project to run it on ({install['why']})")
    elif where:
        test = _step(DETECTED, f"pytest configured in {where}",
                     [f"{GATE_VENV}/bin/python", "-m", "pytest"] if venv else ["uv", "run", "--frozen", "pytest"])
    elif {"tox", "testenv"} & set(_ini_sections(root, "tox.ini")):
        test = _step(DETECTED, "tox.ini declares [tox] / [testenv]", ["tox"])
    else:
        hint = " (a tests/ directory exists, but nothing configures pytest)" if os.path.isdir(
            os.path.join(root, "tests")) else ""
        test = _step(NOT_DETECTED, "no pytest configuration (pytest.ini, pyproject [tool.pytest.ini_options], "
                                   "setup.cfg [tool:pytest], tox.ini [pytest], conftest.py) and no tox.ini" + hint)
    return {"ecosystem": "pypi", "manager": manager, "install": install, "test": test}


# ── npm ──────────────────────────────────────────────────────────────────────────────

#: The Angular test builders that run Karma (the old devkit name and the `@angular/build` one).
_KARMA_BUILDERS = ("@angular-devkit/build-angular:karma", "@angular/build:karma")
_NG_TEST = re.compile(r"(^|[\s;&|(])(npx\s+)?ng\s+test\b")
_KARMA_START = re.compile(r"(^|[\s;&|(])(npx\s+)?karma\s+start\b")
#: Flags that make each runner single-run and headless. ⚠️ Different spellings per CLI: `ng test` takes
#: `--watch=false`, while the karma CLI has no `--watch` and needs `--single-run`.
NG_KARMA_ARGS = ["--watch=false", "--browsers=ChromeHeadless"]
KARMA_CLI_ARGS = ["--single-run", "--browsers=ChromeHeadless"]


def _angular_karma_target(root: str) -> Optional[str]:
    """The karma builder an `angular.json` test target names, or None."""
    text = _read(root, "angular.json")
    try:
        projects = (json.loads(text) if text else {}).get("projects") or {}
    except (ValueError, AttributeError):
        return None
    for proj in projects.values() if isinstance(projects, dict) else []:
        targets = (proj or {}).get("architect") or (proj or {}).get("targets") or {}
        builder = ((targets.get("test") or {}) if isinstance(targets, dict) else {}).get("builder")
        if builder in _KARMA_BUILDERS:
            return builder
    return None


def karma_runner(root: str, pj: Dict[str, Any], script: str) -> Optional[Tuple[List[str], str]]:
    """(the args that make this suite single-run and headless, why), or None when Karma does not run it.

    ⚠️ The SCRIPT must invoke the runner the args are for. A karma dependency alone does not decide it: a
    `"test": "jest"` project that also lists karma would reject `--browsers`, turning a passing suite into a red
    gate. So: `karma start` in the script → the karma CLI's flags; `ng test` in the script with an angular.json
    karma builder or a karma dependency → `ng test`'s flags."""
    if _KARMA_START.search(script):
        return KARMA_CLI_ARGS, "scripts.test runs `karma start`"
    if not _NG_TEST.search(script):
        return None
    builder = _angular_karma_target(root)
    if builder:
        return NG_KARMA_ARGS, f"angular.json's test target uses {builder}"
    if any(isinstance(pj.get(k), dict) and "karma" in pj[k] for k in ("dependencies", "devDependencies")):
        return NG_KARMA_ARGS, "karma is a dependency"
    return None


def npm_ladder(root: str) -> Optional[Dict[str, Any]]:
    text = _read(root, "package.json")
    if text is None:
        return None
    try:
        pj = json.loads(text)
    except ValueError:
        pj = None
    lock = next((f for f in ("package-lock.json", "npm-shrinkwrap.json") if _exists(root, f)), None)
    if lock:
        install = _step(DETECTED, f"{lock} at the root", ["npm", "ci"])
    else:
        other = next((f for f in ("yarn.lock", "pnpm-lock.yaml") if _exists(root, f)), None)
        install = _step(UNSUPPORTED, f"{other} at the root: v1 installs npm projects only" if other else
                        "no package-lock.json at the root: an install without a lock re-resolves")
    if not isinstance(pj, dict):
        test = _step(NOT_DETECTED, "package.json is not a JSON object")
    else:
        script = ((pj.get("scripts") or {}) if isinstance(pj.get("scripts"), dict) else {}).get("test")
        if not script or not str(script).strip():
            test = _step(NOT_DETECTED, "package.json has no scripts.test")
        elif _NPM_PLACEHOLDER.search(str(script)):
            test = _step(NOT_DETECTED, "scripts.test is npm init's placeholder (it exits 1 by design)")
        else:
            karma = karma_runner(root, pj, str(script))
            if karma:
                args, why = karma
                test = _step(DETECTED, f"package.json scripts.test: {script} (Karma: {why}; run single-run and "
                                       f"headless)", ["npm", "test", "--", *args])
            else:
                test = _step(DETECTED, f"package.json scripts.test: {script}", ["npm", "test"])
    return {"ecosystem": "npm", "manager": "npm" if lock else None, "install": install, "test": test}


# ── make ─────────────────────────────────────────────────────────────────────────────

def make_ladder(root: str) -> Optional[Dict[str, Any]]:
    text = _read(root, "Makefile")
    if text is None or not _MAKE_TEST.search(text):
        return None
    return {"ecosystem": "make", "manager": "make",
            "install": _step(NOT_DETECTED, "make has no install step of its own"),
            "test": _step(DETECTED, "a test: target in the root Makefile", ["make", "test"])}


# ── the run ──────────────────────────────────────────────────────────────────────────

def discover(root: str) -> Dict[str, Any]:
    """Every ecosystem the root of `root` declares, with its install and test step. Only the root is read: a
    nested project is its own checkout to the gates."""
    root = os.path.abspath(root)
    found = [x for x in (python_ladder(root), npm_ladder(root), make_ladder(root)) if x]
    py = next((x for x in found if x["ecosystem"] == "pypi"), None)
    mk = next((x for x in found if x["ecosystem"] == "make"), None)
    if py and mk and mk["test"]["status"] == DETECTED and py["manager"] != "uv":
        # ⛔ G5: `make test` in a Python project runs the suite in an environment of its own choosing, typically
        # `uv run` on the root uv.lock. That is the environment gate 4 checked only when the pypi step installed that
        # same uv.lock; otherwise (the image's or the package's way, or no install) it may hold another version.
        mk["test"] = _step(NOT_DETECTED, "a test: target in the root Makefile, not run: it would run this Python "
                                         "project's suite in an environment this runner cannot check against the "
                                         "plan's target (the pypi step runs the suite where it can)")
    tests = [x for x in found if x["test"]["status"] == DETECTED]
    return {"ladder": LADDER_VERSION, "root": root, "ecosystems": found,
            "tests": DETECTED if tests else NOT_DETECTED}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".", help="the checkout to read")
    ap.add_argument("--json", dest="as_json", action="store_true", help="only JSON on stdout")
    a = ap.parse_args()
    if not os.path.isdir(a.repo):
        log(f"ERROR: not a directory: {a.repo}")
        return 2
    out = discover(a.repo)
    if a.as_json:
        print(json.dumps(out, indent=2))
        return 0
    if not out["ecosystems"]:
        print("no ecosystem detected at the root: no install step, no test suite")
    for x in out["ecosystems"]:
        for step in ("install", "test"):
            s = x[step]
            cmd = " ".join(s["cmd"]) if s.get("cmd") else "—"
            print(f"[{x['ecosystem']}] {step:7} {s['status']:12} {cmd}    ({s['why']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
