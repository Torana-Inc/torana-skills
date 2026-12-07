"""D-06 rule R1 (decision 2: a crisp review catch becomes code): does the IMAGE read the lock a fix edits?

⛔ WHAT IT PREVENTS. A1 (spec § 2.1) and § 11 pick 6: a lock-only fix edits `uv.lock`, but the service's Dockerfile
installs from `pyproject.toml` (`uv-pip-install … -e .`) and never reads the lock, so the PR merges and the version
that ships does not move. Twice an AI review caught it; the code said `provenance: unknown` and planned anyway.

⭐ CONSERVATIVE BY CONSTRUCTION. `not_used` only when ALL of these hold, else `unknown` (never a decline):
  - the lock's tree has at least one Dockerfile at its root, and every one is read;
  - no RUN reads the lock: names it, mounts it, or runs a tool that reads it implicitly (`uv sync`, `--frozen`,
    `--locked`, `npm ci`, `npm install`, `yarn`, `pnpm install`, `poetry install`, `pipenv`, `pip-sync`, `pdm install`);
  - no RUN runs something whose behaviour is not visible here (`make`, a shell script, a `$VAR` install argument);
  - at least one RUN installs FROM THE MANIFEST: `pip install`/`uv pip install`/`uv-pip-install` of `.` or `-e .`.
  - no manifest at the root names the lock (`setup.py`, `setup.cfg`, `pyproject.toml`): setuptools'
    `dependencies = {file = ["requirements.txt"]}` or a `setup.py` that opens it makes `pip install .` read it.
A COPY of the lock is NOT a read: a service's `Dockerfile.dev` copies `uv.lock` "for reference/tooling
only" and installs `-e .`, and the lock decides nothing that ships.

⭐ ONE ANSWER FOR THE SCANNER AND THE PLANNER (FIXPR_WORKFLOW_E2E G1). The planner declines a lock-only fix to a
lock the image never reads; the scan pack (`build_sarif.py`) asks the SAME function and does not report an SCA
finding whose file the build never reads, so the Inbox never shows a "shipped" finding that no fix can close.
`is_lock_file` names the files both sides judge; a manifest (`pyproject.toml`, `package.json`) is never one.

⭐ G9 (FIXPR_WORKFLOW_E2E): `installed_by_developers`. A requirements file the image never reads is still READ when
something in the repository installs it: another requirements file's `-r`/`-c` include, or an install line in a
README, Makefile, script or CI file (`requirements_readers`). agent-builder's root `requirements.txt` is reached by
`requirements-dev.txt:2 -r requirements.txt`, which README:54 tells developers to install. Its findings are real
repository findings that only an edit of the file closes, so neither the scanner nor the planner may call it unused.

Pure over file text; `lock_shipped` reads the tree's root, `requirements_readers` walks the tree's text files.
"""

from __future__ import annotations

import os
import re
import shlex
from typing import Dict, List, Optional, Tuple

USED, NOT_USED, UNKNOWN = "used", "not_used", "unknown"
#: G9: the image never reads it, but something in the repository installs it (a `-r` include, a README line).
INSTALLED_BY_DEVELOPERS = "installed_by_developers"

_DOCKERFILE = re.compile(r"^(Dockerfile(\..+)?|.+\.Dockerfile)$")
#: Tools that read a lock in the working directory without naming it.
_IMPLICIT_READERS = re.compile(
    r"\buv\s+sync\b|\buv\s+export\b|--frozen\b|--locked\b|\bnpm\s+(ci|install|i)\b|\byarn\b|\bpnpm\s+(install|i)\b"
    r"|\bpoetry\s+install\b|\bpipenv\b|\bpip-sync\b|\bpdm\s+(install|sync)\b")
_SEGMENT = re.compile(r"&&|\|\||;|\|")
_KEYWORDS = {"if", "then", "else", "elif", "do", "fi", "done", "!"}


def _opaque(cmd: str) -> Optional[str]:
    """The first command segment that RUNS something this parser cannot see into: `make`, a shell script, or
    `bash`/`sh` with a file. A script named only as an argument (`chmod +x x.sh`) is not run."""
    for seg in _SEGMENT.split(cmd):
        words = [w for w in seg.strip().split() if w]
        while words and (words[0] in _KEYWORDS or words[0].startswith("[") or "=" in words[0]):
            if words[0].startswith("["):
                while words and not words[0].endswith("]"):
                    words.pop(0)
            words.pop(0) if words else None
        if not words:
            continue
        w = words[0]
        if w == "make" or (w in ("bash", "sh") and len(words) > 1 and not words[1].startswith("-c")) \
                or w.endswith(".sh"):
            return seg.strip()
    return None
_INSTALLERS = ("pip install", "pip3 install", "uv pip install", "uv-pip-install")


def _logical_lines(text: str) -> List[Tuple[int, str]]:
    """(first line number, instruction) with `\\` continuations joined and comments dropped."""
    out: List[Tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if buf and line.startswith("#"):
            continue
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def _installs_from_manifest(cmd: str) -> bool:
    for seg in re.split(r"&&|;|\|\|", cmd):
        s = seg.strip()
        if not any(t in s for t in _INSTALLERS):
            continue
        try:
            words = shlex.split(s)
        except ValueError:
            continue
        if "." in words or "./" in words:
            return True
    return False


def dockerfile_verdict(text: str, lock_name: str) -> Tuple[str, str]:
    """One Dockerfile: (used | not_used | unknown, why with the line)."""
    installs: Optional[int] = None
    for n, ins in _logical_lines(text):
        op, _, rest = ins.partition(" ")
        if op.upper() != "RUN":
            continue
        if lock_name in rest:
            return USED, f"line {n} reads {lock_name}"
        if _IMPLICIT_READERS.search(rest):
            return USED, f"line {n} runs a tool that reads the lock ({_IMPLICIT_READERS.search(rest).group(0).strip()})"
        if _opaque(rest):
            return UNKNOWN, f"line {n} runs something this check cannot see into ({_opaque(rest)[:80]})"
        if re.search(r"-r\s+\$|\binstall\b[^;&]*\$\{?\w", rest):
            return UNKNOWN, f"line {n} installs from a variable ({rest[:80]})"
        if installs is None and _installs_from_manifest(rest):
            installs = n
    if installs is None:
        return UNKNOWN, "no RUN installs from the manifest (`-e .` / `.`)"
    return NOT_USED, f"line {installs} installs from the manifest and no RUN reads {lock_name}"


#: The lock and pin files a build may or may not read. A manifest the image installs FROM is never one.
_LOCK_FILE = re.compile(r"^(uv\.lock|poetry\.lock|Pipfile\.lock|pdm\.lock|package-lock\.json|npm-shrinkwrap\.json"
                        r"|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.(txt|lock))$")
#: Root manifests that can make an install from the manifest read a lock or pin file by name.
_MANIFESTS_THAT_READ = ("setup.py", "setup.cfg", "pyproject.toml")


def is_lock_file(rel: str) -> bool:
    """True for a lock / pin file (`uv.lock`, `requirements-dev.txt`, `package-lock.json`, ...) at any depth."""
    return bool(_LOCK_FILE.match(os.path.basename(rel or "")))


def _manifest_reads(tree: str, lock_name: str) -> Optional[str]:
    """`<manifest>: line N names <lock>` when a root manifest names the lock (so `pip install .` reads it)."""
    for m in _MANIFESTS_THAT_READ:
        try:
            with open(os.path.join(tree, m), encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if lock_name in line and not line.lstrip().startswith("#"):
                        return f"{m}: line {n} names {lock_name}, so the install from the manifest reads it"
        except OSError:
            continue
    return None


def lock_shipped(tree: str, lock_rel: str) -> Dict[str, object]:
    """`{state, why, evidence: [file:line words]}` for the lock at `lock_rel` inside `tree` (the tree's root holds
    the Dockerfiles). `not_used` only when every root Dockerfile says so."""
    lock_name = os.path.basename(lock_rel)
    if os.path.dirname(lock_rel) not in ("", "."):
        return {"state": UNKNOWN, "why": f"{lock_rel} is not at the tree's root", "evidence": []}
    try:
        names = sorted(n for n in os.listdir(tree) if _DOCKERFILE.match(n) and os.path.isfile(os.path.join(tree, n)))
    except OSError:
        return {"state": UNKNOWN, "why": "the tree could not be listed", "evidence": []}
    if not names:
        return {"state": UNKNOWN, "why": "no Dockerfile at the tree's root", "evidence": []}
    reads = _manifest_reads(tree, lock_name)
    if reads:
        return {"state": USED, "why": "a manifest the image installs from reads the lock", "evidence": [reads]}
    ev, verdicts = [], []
    for n in names:
        try:
            with open(os.path.join(tree, n), encoding="utf-8", errors="replace") as fh:
                state, why = dockerfile_verdict(fh.read(), lock_name)
        except OSError:
            state, why = UNKNOWN, "unreadable"
        verdicts.append(state)
        ev.append(f"{n}: {why}")
    if USED in verdicts:
        return {"state": USED, "why": "a Dockerfile reads the lock", "evidence": ev}
    if UNKNOWN in verdicts:
        return {"state": UNKNOWN, "why": "a Dockerfile could not be judged", "evidence": ev}
    why = f"every Dockerfile ({', '.join(names)}) installs from the manifest and none reads {lock_name}"
    readers = requirements_readers(tree, lock_rel) if _REQUIREMENTS.match(lock_name) else []
    gen = generated_header(tree, lock_rel)
    if gen:
        # ⭐ F9: a file that SAYS it is generated (from the image, for a dependency graph) is never the place a fix
        # is made, whoever reads it: an edit is overwritten at the next regeneration. Readers stay as evidence.
        return {"state": NOT_USED, "generated": gen,
                "why": f"{why}, and {lock_rel} says it is generated ({gen}): it closes when the image is rebuilt "
                       f"and the file regenerated",
                "evidence": ev + [f"{lock_rel}: {gen}"] + [_reader_ptr(r) for r in readers]}
    if readers:
        # ⚠️ WORDS, NEVER `{file: …}` OBJECTS: this verdict rides on planner rows to DF, whose path check
        # (`check_paths`) refuses any `file` value that is not a manifest, and `README.md` is not one.
        return {"state": INSTALLED_BY_DEVELOPERS, "why": f"{why}, but {reader_words(readers)}",
                "evidence": ev + [_reader_ptr(r) for r in readers], "readers": [_reader_ptr(r) for r in readers]}
    return {"state": NOT_USED, "why": why, "evidence": ev}


# ── F9: a file generated from somewhere else ─────────────────────────────────────────────────────────────────

_GENERATED = re.compile(r"\b(auto-?generated|generated\s+(from|by|with)|do\s+not\s+edit|dependency[- ]scanning"
                        r"|scanning[- ]only|not\s+used\s+by\s+the\s+(docker\s+)?build)\b", re.I)
#: A compiler's header: the file IS the lock a build reads, and it is fixed by recompiling (never "regenerated from
#: the image"): `lock_shipped`'s other rules judge it.
_COMPILER = re.compile(r"pip-compile|pip-tools|uv\s+pip\s+compile|uv\s+export|poetry\s+export|pdm\s+export|pipenv",
                       re.I)


def generated_header(tree: str, rel: str) -> Optional[str]:
    """The header line that says `rel` is GENERATED and not a build input, or None. Only the leading comment block
    is read (a `#` line before the first requirement). One service's requirements.txt: "Dependency-scanning
    manifest ONLY - not used by the Docker build … Generated from the running image". A compiler's header
    (`autogenerated by pip-compile`) is never this: that file is the lock, fixed by a recompile."""
    try:
        with open(os.path.join(tree, rel), encoding="utf-8", errors="replace") as fh:
            head = [fh.readline() for _ in range(40)]
    except OSError:
        return None
    block = []
    for line in head:
        t = line.strip()
        if not t:
            continue
        if not t.startswith("#"):
            break
        block.append(t.lstrip("#").strip())
    if any(_COMPILER.search(t) for t in block):
        return None
    hit = next((t for t in block if _GENERATED.search(t)), None)
    return f"`{hit[:120]}`" if hit else None


# ── G9: who installs a requirements file, other than the image ────────────────────────────────────────────────

_REQUIREMENTS = re.compile(r"^requirements[^/]*\.(txt|in)$")
#: `-r x`, `-rx`, `--requirement x`, `--requirement=x`, and the same for `-c` / `--constraint`.
_INCLUDE = re.compile(r"(?:^|[\s\"'`(])(?:-r|-c|--requirement|--constraint)(?:\s*=\s*|\s+|(?=[\w./]))"
                      r"[\"'`]?([^\s\"'`)]+)")
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", "site-packages", "dist",
              "build", ".mypy_cache", ".pytest_cache"}
_TEXT_NAME = re.compile(r"^(Makefile|GNUmakefile|justfile|Taskfile.*|Dockerfile.*|.*\.(txt|in|md|rst|sh|bash|py|cfg"
                        r"|toml|ini|ya?ml|mk|Dockerfile))$")
_MAX_FILES, _MAX_BYTES = 20000, 512 * 1024


def requirements_readers(tree: str, rel: str) -> List[Dict[str, object]]:
    """Every OTHER file in `tree` that installs `rel` by name: `-r`/`-c`/`--requirement`/`--constraint <path>`,
    the path read relative to the referring file's directory (a CI workflow's: the tree's root).
    `[{file, line, text}]`, in walk order. A file naming itself (its own usage comment) is not a reader.

    ⚠️ BY NAME ONLY: a `$VAR` path, an absolute path (`/tmp/x.txt` inside an image build) and a bare mention in
    prose ("already in requirements.txt") are not install lines, so they never count."""
    want = os.path.normpath(rel)
    out: List[Dict[str, object]] = []
    seen = 0
    for dirpath, dirnames, filenames in os.walk(tree):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in _SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            if not _TEXT_NAME.match(name):
                continue
            path = os.path.join(dirpath, name)
            seen += 1
            if seen > _MAX_FILES:
                return out
            here = os.path.relpath(path, tree)
            if os.path.normpath(here) == want or os.path.islink(path):
                continue
            try:
                if os.path.getsize(path) > _MAX_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            # A CI workflow runs from the checkout's root; anything else (a README, a Makefile, a script, an include)
            # is read from its own directory: `scripts/x/run.py`'s `pip install -r requirements.txt` is
            # scripts/x/requirements.txt, never the root one.
            base = "" if here.replace(os.sep, "/").startswith((".github/", ".gitlab", ".circleci/")) \
                else os.path.dirname(here)
            for n, line in enumerate(lines, 1):
                for m in _INCLUDE.finditer(line):
                    tok = m.group(1).rstrip(".,;:")
                    if "$" in tok or os.path.isabs(tok):
                        continue
                    if os.path.normpath(os.path.join(base, tok)) == want:
                        out.append({"file": here, "line": n, "text": line.strip()[:160]})
                        break
    return out


def _reader_ptr(r: Dict[str, object]) -> str:
    return f"{r['file']}:{r['line']} `{r['text']}`"


def reader_words(readers: List[Dict[str, object]]) -> str:
    shown = ", ".join(_reader_ptr(r) for r in readers[:3])
    more = f" and {len(readers) - 3} more" if len(readers) > 3 else ""
    return f"developers install it: {shown}{more}"
