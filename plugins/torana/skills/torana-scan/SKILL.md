---
name: torana-scan
description: >
  Scan a code repository for security vulnerabilities (SAST, SCA, IaC,
  secrets, container) and either print the findings locally or push them to
  Torana via the `torana` CLI. Claude is the SAST engine: it reads the source
  files directly. OSV.dev is the SCA engine, and `semgrep --sarif` can be
  merged as an extra engine. Trigger whenever the user wants to: scan a repo,
  scan this repo, scan a repository for vulnerabilities, find vulnerabilities
  in code, run a security scan, run a security review, source-code security
  scan, list vulnerabilities in a project, push scan results to Torana, ingest
  scan results, produce SARIF, check a repo for CVEs, scan dependencies, scan a
  Dockerfile, scan for hardcoded secrets, or any phrasing about "find security
  issues in this code". Produces a standard SARIF 2.1.0 document (Torana
  profile) that drops into the `vulnerabilities` / `repositories` sink tables
  under a source-neutral repository id.
metadata:
  version: "2.11.2"
  last_updated: "2026-12-10"
  platform_version_tested: "2026.1"
---

# Torana Scan — code-level vulnerability scanner (SARIF-native)

## ⛔ Step 0, ALWAYS: load `torana-skill` — it is how the `torana` CLI is learned

**Invoke `torana-skill` (the `Skill` tool) before the first `torana` command this skill runs.**
Its install/auth bootstrap, how to sign in and each verb's flags live there, not here — this
file names commands, it does not teach them, and a command used from memory is how a flag
drifts or a wrong verb runs.

- ⛔ **A working CLI is NOT evidence it is loaded.** `torana --version` succeeding only proves a
  binary exists — exactly how a run skipped `torana-skill` while everything "worked".
- ✅ **Loaded by a caller in this same session counts** — confirm it was actually invoked, and
  do not load it twice.
- ⛔ Where this file and `torana-skill` disagree about a command, **`torana-skill` wins**; say so.
- If `torana-skill` is not installed, stop and say so — ⛔ never run CLI commands from memory.


> Claude reads the code and emits findings; OSV handles SCA; `semgrep --sarif`
> can be merged as an extra engine. The skill assembles ONE **SARIF 2.1.0**
> document (one `run[]` per engine, Torana profile) and either prints findings
> or pushes via `torana ingest sarif`. Findings link to a **source-neutral**
> repository row, so they converge with the GitHub integration sync and the
> asset-inventory skill on the same `repositories` row.
> Standalone skill — needs no workspace setup.

---

## Dependencies and Precedence

**`torana-skill` must be loaded alongside this skill.** `torana-scan` does not
bootstrap the CLI or OAuth — it relies on `torana-skill` having installed the
CLI wheel, set `$TORANA`, configured the base URL, and (for push) authenticated.

```bash
"$TORANA" --version 2>/dev/null || echo "ERROR: no torana CLI — torana-skill's bootstrap has not run"   # proves a binary exists, NOT that torana-skill is loaded (Step 0)
```

List-only mode needs no CLI/auth. All CLI calls use `"$TORANA"` (quoted).

**Pairs with `torana-asset-inventory`.** Identity + governance (criticality,
owner, environment, SLA) come from that skill's asset document, NOT from the
scanner — no scanner can know them. The scan reuses an asset file when one exists and
offers to create one when it does not; it never waits on it.

---

<!-- ═══════════════════════════════════════════════════════════════
     DOMAIN KNOWLEDGE
     ═══════════════════════════════════════════════════════════════ -->

## Core Concepts

### Two modes — ask which one up front

| Mode | What it does | Auth needed |
|---|---|---|
| **A. List-only** | Walk the repo, print findings, write a local SARIF doc. No network except OSV.dev. Nothing leaves the machine. | No |
| **B. Scan + push** | Same scan, then `"$TORANA" ingest sarif <doc>`. Findings land in the canonical sink tables. | Yes — `torana-skill` already authenticated |

**Default to Mode A** if ambiguous; offer Mode B after showing the table.

### Scan surfaces

Five sub-scans driven by Claude reading files; each finding becomes a SARIF
`result` with a Torana `scan_type ∈ {SAST, SCA, IaC, Secret, Container}`.

| Sub-scan | Inputs | engine (SARIF run) |
|---|---|---|
| **SAST** | Source under `auth/`, `admin/`, `payment/`, `api/`, route handlers | `claude_review` |
| **SCA** | Manifests (`package.json`, `requirements.txt`, `go.mod`, `Gemfile`, `pom.xml`) → OSV | `osv` |
| **IaC** | `Dockerfile`, `terraform/*.tf`, `k8s/*.yaml`, `.github/workflows/*.yml` | `claude_review` |
| **Secrets** | Whole tree; Claude verifies each candidate isn't a placeholder | `claude_review` |
| **Container** | Public base-image manifest (no docker daemon) | `claude_review` |
| **(optional) semgrep** | `semgrep --sarif src` run by the user/CI | merged verbatim |

> **v2.1 (SC0) — the Scan Pack runs REAL engines, replacing Claude-plays-every-role
> where a real tool exists.** Run `references/scan_pack.py` (below): it auto-detects
> domains, runs the pinned engines that are installed (Trivy → IaC + container,
> Gitleaks → secrets, semgrep → SAST), and merges every engine's native SARIF
> through `build_sarif.py`. A missing engine is **skipped with a clear message**, so a
> partial toolchain still scans. Claude review remains a SAST engine and the fallback
> for any domain whose real engine isn't installed.
>
> **v2.2 — scan-type selection.** The user chooses **which scan types run** (one, several,
> or all): `SAST`, `SCA`, `Secret`, `IaC`, `Container`. There is exactly **one engine per
> type**, so this is a *scan-type* menu, not an engine menu — pass the choice with
> `--scan-types SAST,Secret` (default `all`). Within each selected type the engine is still
> chosen automatically (installed pinned engine, else Claude-review fallback for SAST).
> `SCA` runs via OSV in the skill (Step 2), not the Scan Pack; the other four map to
> Scan-Pack engines. List-only vs push is unchanged.
>
> **Provisioning the engines (any full shell — dev box / VM / CI / Claude Code in
> CLI or any IDE).** Run `references/install_engines.sh` once to download the pinned,
> checksum-verified engines into `~/.torana/scan-pack/` (Trivy/Gitleaks binaries in
> `bin/`; semgrep in an isolated venv; override the location with
> `$TORANA_SCAN_PACK_DIR`). It is outside the skill so that an update of the skill or
> plugin does not delete the engines. `scan_pack.py` prefers that local bin over PATH. Engines are
> **not** Python packages — a venv can't hold Trivy/Gitleaks — so do not try to
> `pip install` them. In a restricted sandbox (no egress / no binaries), skip the
> installer: scan_pack falls through to PATH, then to Claude review. (The skill's
> Procedure step 4 is where the install is offered to the user.)

### Key terminology

| Term | Definition |
|---|---|
| **SARIF** | OASIS-standard findings format (2.1.0). The skill emits one document with one `run[]` per engine. Any SARIF tool (GitHub, CodeQL, Trivy) can target the same `torana ingest sarif` endpoint. |
| **Torana profile** | Standard SARIF + a namespaced `properties.torana.*` bag carrying the ~12 fields with no native SARIF home (`scan_type`, `cve_id`, `package`, exploit intel). Conformant SARIF consumers ignore it. |
| **Source-neutral id** | `torana_repository_id = "repo:" + normalize(host/org/repo)`, derived server-side from the run's `versionControlProvenance.repositoryUri`. The scanner, the asset skill, and VCS sync all converge on this one id. |
| **Fingerprint (vuln PK)** | Computed server-side (the server-side SARIF ingestor) and scoped by `asset_key`. **SCA:** `sha256(sca|asset_key|manager|name|version|cve_id|advisory_id-if-no-CVE)` — the client `partialFingerprints` is deliberately ignored so OSV aliases (PYSEC/GHSA) of one CVE collapse, while distinct CVEs on one package version stay distinct. **SAST/other:** `sha256(asset_key|<first usable partialFingerprints value>)`, skipping placeholders (`"requires login"`) and git-blame keys; with none usable, `sha256(sast|asset_key|ruleId|uri|norm_snippet|occurrence)`. No line number is hashed. Stable across re-scans → upsert dedupes. |
| **`partialFingerprints`** | Client-side identity the skill stamps under `toranaSkill/v1`. Claude-review and OSV findings always get it. **SCA** results in engine-native runs merged verbatim (Trivy) get it too — keyed `(ecosystem, package, version, CVE)`, so the same CVE on the same version carries one id whether Trivy or OSV found it. ⛔ **SAST/IaC/secret results in merged native runs are deliberately NOT stamped**: the server prefers a usable client value as the row key for non-SCA results, so stamping them would re-key every existing row and strand what hangs off `torana_vulnerability_id` (controls, pentest verdicts, alerts) — for no gain, since the server's own synthesized key is already line-drift safe. Do not rely on an engine's own `fingerprints`: semgrep OSS emits the literal `"requires login"` for `matchBasedId` on every result (the server skips it as a placeholder). |
| **Pinned ruleset** | The rules `--config auto` would fetch, snapshotted ONCE at install (`install_engines.sh`) into `scan_pack/rules/` and frozen; semgrep then runs `--config <snapshot> --metrics off`. `auto` is **not** repo-aware — semgrep requests the bare URL `<semgrep_url>/c/auto` (`config_resolver.py`; a project URL is accepted but never sent), which 302-redirects to `/c/p/default` and returns the same ~1074 rules to every caller; rule-to-file selection happens locally from each rule's `languages:`. Pinning therefore reproduces `auto` exactly while removing the per-scan network call, the telemetry it forces, and the "which rules ran?" ambiguity. The endpoint is unversioned and **serves the same rules in a different order on each fetch** (measured: identical 1074 rule ids and byte count, 3704 lines of diff, same digest once sorted) — so no content digest is recorded; a raw one would report drift on every re-provision. Coverage records `ruleset_status` (`pinned` / `not-installed`), `ruleset_source` and `ruleset_fetched_at`. The snapshot is never packaged or committed; re-run `install_engines.sh` to move the pin. |
| **Coverage** | `run.properties.torana.coverage` — what the engine actually *looked at*, beside what it found: `files_scanned`, `files_unparsed`, `files_partially_parsed`, `rules_timed_out`, plus capped example lists. Per-run, because each engine covers a different file set. A count without it is not a result: "294 findings" and "294 findings, and 31 files the parser could not read" are different claims. Absent means *not measured*, never zero. |
| **File blob id** | `result.properties.torana.file_blob` — the flagged file's git blob id at the scanned commit, from the checkout the scan read (`git ls-tree <commit>`). Left out when the working tree differs from the commit for that file (`git hash-object` disagrees), and on container runs (no commit). The platform re-triages a code finding on a new scan only when this id changes; without it, the platform looks the id up on GitHub. An object id, never code. |
| **Severity casing** | Datalake stores Title Case: `Critical`/`High`/`Medium`/`Low`/`Info`. (The skill emits SARIF `level`, the scanner's own rating as `scanner_severity`, and `security-severity` only when the finding has a real CVSS score; the platform decides the stored severity.) |

### What this skill does NOT do

- Does not run the application, build containers, or modify the target repo.
- Does not set governance (criticality/owner/SLA) — that's `torana-asset-inventory`.
- Does not triage findings (true/false positive) — that's the triage skill.
- Does not open tickets / push WAF rules / create alerts — downstream playbooks.

---

<!-- ═══════════════════════════════════════════════════════════════
     EXECUTION MECHANICS
     ═══════════════════════════════════════════════════════════════ -->

## Inputs

| Input | Required | Default |
|---|---|---|
| `repo_path` | yes | current working directory |
| `commit_sha` | no | `HEAD` (auto via `git rev-parse HEAD`) |
| `output_path` | no | `./scan.sarif` |

The repo should have a git remote (`origin`) so code and dependency findings auto-link. If
a repo has no remote, pass `--asset-ref <host/org/repo>` at push time (keyless SARIF, see D7).

⛔ **Never pass `--asset-ref` for an image scan.** An image's identity is its digest, which
every image finding already carries (`properties.torana.image`). Naming a repository would
claim the image was built from it. Until the platform accepts image-only SARIF (tracker P9),
`torana ingest sarif` rejects an image scan with a 422 "keyless" error: report that to the
user as a platform limitation, and do not work around it.

---

## Procedure

### Invocation contract — use what you were given; ask only for what's missing

This skill runs in two situations, and the difference is **what information the request
carries**, NOT who is calling. There is no reliable "caller" signal — do not try to detect
one. Instead, read the request for these parameters and act on each independently:

| Parameter | Values | If PRESENT | If ABSENT |
|---|---|---|---|
| `surfaces` / scan-types | `SAST` · `SCA` · `Secret` · `IaC` · `Container` · `all` | run exactly those, don't re-ask | ask (question 2 below) |
| `depth` | `shallow` · `deep` | use it (only relevant when SAST in scope) | ask (question 3 below) — SAST only |
| `mode` | `list-only` (A) · `push` (B) | do that, don't re-ask | ask (question, "Two modes") |
| `base_sha` | a commit sha | **diff-scan** against it (post-fix delta) | full scan of the working tree |
| `image` | image ref | Container scan targets it | ask only if Container is in scope |

**The rule:** for every parameter the request already specifies, use it and do NOT re-ask.
Only interview the user for the ones that are missing. A request that carries all of them
runs silently end-to-end; a bare request (a human typing "scan this repo") is missing all of
them and gets the full interview below — same skill, same code, the questions just fall away
as the answers arrive.

**Why this shape, not "if a skill invoked me":** an orchestrating skill (e.g.
an orchestrating skill) asks the human *once* up front ("re-scan deep or shallow?") and then
passes `depth` down on each call so the loop isn't a Q&A gauntlet. It doesn't need to announce
itself — supplying the parameter *is* the signal. Equally, a parent that wants the human
consulted simply omits the parameter, and the interview fires here. The behaviour keys off
information you can actually see in the request, never off a caller identity you can't.

**Common parameterized calls** (all just subsets of the interview, pre-answered):
- SCA/advisory only: `surfaces=[SCA], mode=list-only` → run Step 2 (OSV) only, skip the rest.
- SAST before a fix: `surfaces=[SAST], depth=<chosen>, mode=list-only`.
- SAST after a fix: same + `base_sha=<pre-fix sha>` → diff-scan delta.

---

**Ask up front about scope, scan types, depth, engines, and mode** (in that order) — **for
any not already supplied per the contract above**. For the ones you must ask, these are
**required questions**, not hints — ask each one; don't silently pick a default.

**1. Scope — one repo or the whole fleet?** First look at the target path:

```bash
# How many git repos are at/under the target? (1 = single repo; >1 = a fleet)
find "${REPO_PATH:-.}" -maxdepth 2 -name .git -type d | wc -l
```

- If the target is a **single repo** (its own `.git`), scan it directly (Steps 0–6 below).
- If the target is a **directory containing several repos** (or the user says "all" /
  names an org), this is a **fleet scan** — **offer it explicitly** rather than making
  them pick one:

  > *"`<dir>` holds N repos — do you want me to scan (a) one of them, or (b) all N
  > (fleet)?"*

  For the fleet path, use `references/fleet_scan.py` (see "Fleet scanning" below):

  ```bash
  python3 "$SKILL_DIR/references/fleet_scan.py" --root "$REPO_PATH" \
      --out-dir ./fleet-out --concurrency 4   # add --push for Mode B
  ```

  When the target is clearly a set of repos, "scan all" is a first-class option —
  offer it rather than making the user pick one.

**2. Scan types — which to run?** Offer the five scan types and let the user pick one,
several, or all (default **all**):

> *"Which scan types do you want? `SAST`, `SCA` (dependencies), `Secret`, `IaC`,
> `Container` — pick one or more, or `all` (default)."*

There is exactly **one engine per type**, so this is the real selection lever — the user
picks *scan types*, not engines. Map the answer to what runs:

| Scan type | What runs | How it's driven |
|---|---|---|
| **SAST** | Claude review (Step 1) + `semgrep` | Claude-review findings + `--scan-types SAST` on the Scan Pack |
| **SCA** | OSV (Step 2) | run Step 2; OSV is **not** a Scan-Pack engine |
| **Secret** | `gitleaks` | `--scan-types Secret` |
| **IaC** | `trivy-config` | `--scan-types IaC` (only fires if IaC files exist) |
| **Container** | `trivy-image` | `--scan-types Container` **and** pass `--image <ref>` |

Carry the selection as a comma list into `scan_pack.py --scan-types <...>` (Step 4) — omit
it or pass `all` for everything. **Only run the sub-scans the user selected:** skip Step 1's
Claude review if SAST wasn't chosen, and skip Step 2 (OSV) if SCA wasn't chosen. A selected
type with no target in the repo (e.g. IaC but no `.tf`/Dockerfile) is skipped with a clear
message — that's expected, not an error.

**3. Depth — shallow (fast) or deep?** Whenever **SAST is in scope** (selected, or `all`), you
MUST ask which SAST depth to run — do not default silently:

> *"For SAST, do you want (a) a **shallow/fast** scan (semgrep + Claude review — quick, free),
> or (b) an additional **deep** agentic pass (VVAH — threat-model → taint → adversarial verify;
> slower and token-costly)? Deep is off by default."*

- If the user picks **shallow** (or SAST isn't in scope), skip the deep tier — nothing to do.
- If the user picks **deep**, the deep tier is VVAH (the Visa harness) — a stronger agentic SAST
  engine that layers on SAST (it is *not* a new scan type).

  > **⚠ The skill NEVER runs VVAH itself. You (the model) do NOT launch `vvaharness scan`.** VVAH
  > is LLM-driven: its `cli` backend shells out to `claude`, and running that from inside this
  > Claude session nests `claude` in `claude` with `stdin</dev/null` → it hangs forever; its `sdk`
  > backend needs an API key, which you must **never** ask the user to paste into the chat. So the
  > skill's job for the deep tier is only: **provision → estimate → hand the user a command they
  > run themselves → ingest the file they produce.** `vvah_run.py` guards the run path and will
  > refuse a `cli` run inside Claude Code, so don't try.

  Do these in order:

  1. **Provision VVAH** (self-install, safe — just pip, no LLM). If `vvah_run.py` reports it's
     absent: `bash "$SKILL_DIR/references/install_engines.sh" --engines vvah` (git clone a pinned
     ref + `pip install .` into the isolated venv). Never ask the user to install it.
  2. **Show the cost scope** (safe — no LLM spend):
     `python3 "$SKILL_DIR/references/vvah_run.py" --repo "$REPO_PATH" --estimate-only`
  3. **Ask the user how THEY will run it** (they run it, not you) — present exactly this:

     > *"You'll run VVAH's deep pass yourself in a separate terminal (it can't run inside this
     > session). How do you want to authenticate it?*
     > *(a) **Claude Code login** — no API key; uses your Claude subscription, or*
     > *(b) **API key** — you set `ANTHROPIC_SDK_API_KEY` in your terminal / a `.env` file (never
     > here)."*

  4. **Give them the ready-to-run command** for their choice (`--backend cli` for (a),
     `--backend sdk` for (b)) — relay its output **verbatim**:
     ```bash
     python3 "$SKILL_DIR/references/vvah_run.py" --repo "$REPO_PATH" --print-command --backend cli
     # or: --backend sdk
     ```
     It prints the exact `vvaharness scan … --stop-after s9` command (pointing at the installed
     venv, nothing else to install), the terminal-side auth step, and where the SARIF lands
     (`<repo>/security-scan/*_report.sarif`). Tell them it takes a few minutes.
  5. **When the user says it's done, locate the output file and show them the link:**
     ```bash
     ls -t "$REPO_PATH"/security-scan/*_report.sarif 2>/dev/null | head -1
     ```
     Print that absolute path back as the clickable output file. If none found, the run didn't
     finish — have them re-check the other terminal.
  6. **Ingest it** — fold that file into the scan as the `vvah` run (this is the skill's job):
     `scan_pack.py --repo . --scan-types SAST --deep-sarif <that_report>.sarif` (add `--findings`
     for the Claude review + `--osv` as usual), then list (or push) as in Step 5/6.

  Invariants:
  - **Never paste an API key into the chat.** For the key path, auth happens only in the user's
    terminal (`export ANTHROPIC_SDK_API_KEY=…` or a `.env` VVAH auto-loads).
  - **Detection-only** — the handoff command always carries `--stop-after s9`; a plain VVAH scan
    edits source (S10 fix mode), which must never happen.
  - **You never launch or background `vvaharness scan`.** Provision, estimate, hand off, ingest.
    It merges as a `vvah` run (scan_type SAST) into the same document/scan_id.

**4. Engines — offer to install missing ones.** Run the preflight — it reports exactly
which engines resolve (the scanner's own local-bin → PATH order) and which are missing,
so the offer is driven by a command result, not a guess:

```bash
python3 "$SKILL_DIR/references/scan_pack.py" --preflight
```

If its output ends with an `ACTION:` line, something is missing — follow it. There are **two**
kinds: an **engine** (a binary; its domain falls back to Claude review) and a **library** (imported
in-process by a reference script, so `--preflight` lists it separately). The library today is
tree-sitter, which only the call graph needs (the code half of the reachability answer) — the package half and
every scan type above work without it.

⭐ **The scan carries its own reachability answer.** `build_sarif.py` measures, on this checkout at the repository
root, whether each SAST finding's code is reachable from an entry point and whether each SCA finding's package is
imported, and writes it on the result (`properties.torana.reachability`: verdict, commit, time, evidence). That
answer is what Torana's ranking reads: only a proven "not reachable" or "not imported" sets a finding aside as "Not
used by the code"; anything unproven ranks as reachable. IaC, secret and container findings get no answer. A
working tree with uncommitted source or lock-file changes is not measured (it is not the commit), so commit first
if you want the answer. Without tree-sitter the code answers are inconclusive.

⛔ The reachability pass's engine is the vendored library in `references/lib/torana_reachability/`, pinned by its
`VENDORED.json`. Never edit that copy: it is regenerated from its source package, and a hand edit fails the
skill's own test.

**If any engine is missing, you MUST offer to install it before scanning.** The only
two reasons to skip silently: every engine is already present, or you're in the
no-shell Claude **Desktop** sandbox (can't run binaries). Anywhere you can run the
check above and download a file — including **Claude Code (CLI or any IDE)** — counts
as a full shell, so the offer applies. Repo contents are never a reason to skip: the
user may want the engines for the next scan, and that's their call.

Make it a real choice, not just a mention of the script:

> *"Trivy and Gitleaks aren't installed, so IaC / secret / container scanning would
> fall back to Claude review. Install the pinned engines now (`install_engines.sh`,
> ~1 min, checksum-verified) for real-engine results, or proceed with the fallback?"*

- On install: run `bash "$SKILL_DIR/references/install_engines.sh"` (optionally
  `--engines trivy,gitleaks`), confirm they resolve, then continue.
- Otherwise: proceed; Claude review covers the uninstalled domains.

**5. Mode — list-only or push?**

> *"Do you want me to (a) scan and just list findings locally, or (b) scan and
> push the results to Torana?"*

If unspecified, default to **(a) list-only** and offer (b) at the end. Mode applies
to both single and fleet scans (fleet honors it via `--push`).

---

### Step 0b (both modes). Reuse the asset record — or offer to create it (never blocks the scan)

Identity + governance come from the asset path, not the scanner. The scan itself needs no asset
record to push: findings link to the source-neutral `repo:<host>/<org>/<repo>` row the server derives
from the repository's git remote.

```bash
ls asset-inventory.json 2>/dev/null   # local asset file?
```

- **Present:** reuse it (pass it to `build_sarif.py --asset`). The scan then keys to the asset's
  `asset_ref` rather than the raw git remote.
- **Absent:** **offer** to create one with the `torana-asset-inventory` skill (it derives identity
  from the git remote + `gh`, asks for the governance a scanner cannot know, and writes
  `asset-inventory.json`). If the user declines, or does not answer, scan anyway — do not fabricate
  governance and do not hold the scan back. Criticality, owner and SLA then stay unset until an asset
  record exists.

### Step 1. Walk the repo and build findings

Claude reads the relevant files directly. For each finding, build a dict (these
are normalized into SARIF `results` by `build_sarif.py`):

- `rule_id` — stable rule slug, e.g. `claude.xss.reflected`
- `title`, `description`
- `severity` — Title Case: `Critical`/`High`/`Medium`/`Low`/`Info`
- `scan_type` — `SAST` / `IaC` / `Secret` / `Container` (`SCA` for OSV)
- `cwe` — e.g. `CWE-79` (when known)
- `cve_id` — (when known; usually SCA)
- `file`, `line`, `code_snippet`
- `remediation` — one sentence (optional)
- `package` — SCA only: `{name, version, fixed_in, manager, dependency_type}`

Collect into `/tmp/findings.json` (a JSON list).

### Step 2 (optional). SCA via OSV

```bash
echo '[{"name":"libexample","version":"1.2.3","ecosystem":"npm",
        "manifest":"package.json","manifest_line":15,"dependency_type":"direct"}]' \
  | python3 "$SKILL_DIR/references/osv_lookup.py" > /tmp/sca.json
```

`osv_lookup.py` emits finding dicts (same shape as Step 1, `scan_type=SCA`,
carrying `cve_id` + `package`). Saved separately and passed via `--osv`.

### Step 3 (optional). Merge a semgrep run

If the user/CI ran `semgrep --sarif src --output semgrep.sarif`, pass it via
`--semgrep-sarif` — `build_sarif.py` merges that run verbatim and enriches it
with the repo link + scan id so it is no longer keyless.

### Step 4. Assemble the SARIF document

**Preferred (v2.1) — run the Scan Pack, which runs real engines AND merges for you:**

```bash
python3 "$SKILL_DIR/references/scan_pack.py" \
    --repo "$REPO_PATH" \
    --findings /tmp/findings.json \
    --osv /tmp/sca.json \
    --output "${OUTPUT_PATH:-./scan.sarif}" \
    --scan-types "${SCAN_TYPES:-all}"      # user's Step-2 choice: SAST,SCA,Secret,IaC,Container | all
    # --asset ./asset-inventory.json     # add when Step 0b found one (put a backslash on the line above)
    # --deep                             # add when the user chose DEEP in Step 3 (VVAH agentic SAST)
    # --deep-config sdk.yaml             #   optional: backend/budget config (default cli backend, no key)
    # --max-input-tokens 2000000         #   optional: cheap deep-tier cost pre-gate
    # --image registry/repo@sha256:...   # required when Container is selected (Trivy image)
    # --engines semgrep,gitleaks         # optional: finer ENGINE subset (below scan-types)
```

Only pass `--findings` (Claude review) when **SAST** was selected, and only pass `--osv`
when **SCA** was selected — `--scan-types` gates the binary engines, but OSV and Claude
review are separate inputs the skill controls.

`scan_pack.py` auto-detects domains, runs every installed pinned engine
(Trivy IaC/container, Gitleaks secrets, semgrep SAST), prints a per-engine
ran/skipped/failed summary, then calls `build_sarif.py` to merge all engine SARIF
**plus** the passed-through Claude `--findings` and OSV `--osv` into one document.
Secret-engine output is redacted at the write boundary. A missing engine is skipped
with a clear message — Claude review still covers SAST and any uninstalled domain.

Each engine line also reports its **coverage** when the engine can measure it:

```
✓ semgrep        293 finding(s)  [1500 files, 31 unparsed, 11 partial, 3 rule timeouts]
```

The same numbers land in `run.properties.torana.coverage`, so what the scan *missed*
travels with what it found instead of being reconstructable only by hand afterwards.

For `trivy-fs` the block also lists the dependency files it examined (`targets`) and, for a scan
of the repository root, `tree`: every tracked dependency file at the scanned commit. A finding
from a lock file that was later DELETED or moved is then closed by the next full scan
(`torana ingest sarif --scan-scope full`), since its file is provably gone at that commit.

> ⚠️ **`rules_timed_out` is not stable across runs.** Semgrep's per-rule limit is
> wall-clock, so the same repo, ruleset and engine yield different counts under
> different machine load (observed: 3 on one run, 1 on the next, with
> `files_scanned` / `unparsed` / `partial` identical). Read it as *"at least this
> much was skipped on this run"* — never diff it between scans as though a code
> change caused the difference. A timeout means one RULE was abandoned on one file;
> every other rule still ran, so the file is covered and that rule is not.

> ⚠️ **Counts vary ±2 between identical runs, and pinning does not fix that.** Measured on
> one repo with the SAME frozen ruleset and the same commit: 292 then 294 findings, the
> difference being two `avoid-sqlalchemy-text` hits in one 4,900-line file. semgrep-core
> runs with `--timeout 5 --timeout-threshold 3` (its defaults, which this skill does not
> override): a rule near the 5s boundary finishes or doesn't depending on machine load, and
> once 3 rules time out on a file semgrep skips *the remaining rules on that file entirely*.
> Neither shows up in `rules_timed_out`. So a small count delta is not evidence of a code
> change — check `ruleset_status` first (an unpinned run used whatever the registry served
> that day), then expect engine noise. `--timeout 0 --timeout-threshold 0` would remove it,
> at unbounded wall-clock cost.

> ⚠️ **If the ruleset snapshot is missing, semgrep falls back to `--config auto`** and the
> console says `ruleset UNPINNED (auto)`. `--metrics off` is dropped with it — semgrep exits
> 2 on `auto` + `--metrics off`, because the registry call IS the metrics call — so an
> unpinned scan still runs, but it contacts semgrep.dev and sends telemetry.

> ⚠️ **Trivy picks its dependency parser by FILENAME.** Only `requirements.txt` matches pip,
> so a lock file named anything else (`requirements/requirements_lock.txt`) is never opened —
> not even when trivy is pointed straight at it. `trivy-fs` therefore declares
> `--file-patterns 'pip:.*requirements_lock\.txt'`, which reads those files in place.
> Measured: a repo whose only real dependency description was a 38-pin
> `requirements_lock.txt` stored 0 SCA findings — a zero indistinguishable from "we did not
> look". Widen the pattern when a new naming convention appears; the durable fix is to
> discover manifests in the repo and declare them.

> ⚠️ **`dependency_type` (`direct` / `transitive`) comes from Trivy's `Packages[]`, not its
> vulnerabilities.** Trivy puts `Relationship` on the package record (populated by
> `--list-all-pkgs`); `trivy_to_sarif.py` joins it per Result by `PkgID`, falling back to
> `name@version` (one package can be direct in one lock file and indirect in another). It
> stays **empty for pip `requirements*.txt` targets by design** — Trivy reports no
> relationship for them at all. Only true lock files (`uv.lock`, `poetry.lock`,
> `package-lock.json`, …) populate it. Do not chase those NULLs as a bug.

> ⛔ **A lock the build never reads is not reported** (`build_sarif.py`, FIXPR_WORKFLOW_E2E G1). When every
> Dockerfile at the scan root installs from the manifest (`uv-pip-install -e .`, `pip install .`) and none reads
> the lock (names it, mounts it, `uv sync`, `--frozen`, `npm ci`, …), and no `setup.py`/`setup.cfg`/
> `pyproject.toml` names it, the lock's SCA results are left out: they describe nothing that ships, and the
> fix-PR planner declines every fix to them (`lock_not_shipped`), so they could never be closed. The decision is
> the planner's own function (`lock_provenance.lock_shipped`), never a second copy. Anything unclear (no
> Dockerfile, a nested lock, `make`, a script, a `$VAR` install) keeps every result. The console says
> `NOTE: N SCA result(s) in uv.lock not reported: …` and the run carries `properties.torana.not_shipped_files`
> (file, why, the Dockerfile lines). The file stays in `coverage.targets`, so the server retires the findings an
> earlier scan raised from it (`disappeared`). Image scans still report what the image ships.
> ⛔ **A test-fixture manifest is not reported** (`build_sarif.py`, FIXPR_WORKFLOW_E2E G12). SCA results from a file
> under a `fixtures/`, `__fixtures__/` or `testdata/` DIRECTORY (exact path segments: `tests/`, `test_data/` and
> `sample-data/` are deliberately not included) are left out: nothing builds or ships a fixture. Each such file is
> listed in `coverage.excluded` as `{path, reason: "test fixture", results_left_out}` and printed as a NOTE, so the
> skip is visible, and it stays in `coverage.targets`, so the server retires the rows an earlier scan raised from it
> (`disappeared`). Kept: a fixture `requirements*.txt` that a file outside every fixture tree installs by name (CI,
> a Makefile, another requirements file).
> ⭐ **A requirements file developers install is still reported** (G9): when another file in the repository
> installs it by name (`-r`/`-c` in another requirements file, `pip install -r …` in a README, Makefile, script or
> CI workflow, read from that file's own directory), `lock_shipped` answers `installed_by_developers`, not
> `not_used`. Its findings are real and close only by editing the file: the planner plans that edit as a
> `stale_pin` a person accepts (`approve --accept-stale-pin`).
> ⭐ **An upper bound below the fix is planned as a lift a person accepts** (C2): when the declaration the scanned
> lock reads (`base-image/requirements.in` `<1.0`) excludes the fix, `remediation_plan.py` edits it in the
> manifest's own style (`>=<target>,<next major>`) in the lock's class-3 group, and the row carries `upper_bound`
> (`lifts`, `stated_reason`, `crosses_major`). `remediation_apply.py` writes the edit and the re-lock in one commit.
> Only a person accepts it (`approve --accept-bound-lift`). An exclusion of the fix itself (`!=<target>`) or a bound
> the scanned lock does not read stays `edit_needs_human`. Planning from the repository whose lock every image
> builds FROM takes the services' image members (C1).

> ⚠️ **`--out-dir` is per-user (`/tmp/scanpack-<uid>`) and is cleared per engine
> before each run.** It used to be a fixed shared `/tmp/scanpack`: on a multi-user
> host the first account to scan owned it, later accounts could not write, their
> engines failed silently, and the leftover SARIF was reported as their result. An
> engine that cannot clear its own output (report or sidecar) now FAILS rather than
> inheriting someone else's answer. If you see `cannot clear stale output ... Pick a
> writable --out-dir`, that guard is doing its job.

**Manual fallback — call `build_sarif.py` directly** (e.g. you ran engines yourself):

```bash
python3 "$SKILL_DIR/references/build_sarif.py" \
    --findings /tmp/findings.json \
    --osv /tmp/sca.json \
    --merge-sarif semgrep=./semgrep.sarif \
    --merge-sarif trivy-config=./trivy-iac.sarif \
    --merge-sarif gitleaks=./gitleaks.sarif \
    --repo "$REPO_PATH" \
    --output "${OUTPUT_PATH:-./scan.sarif}"
    # add  --asset ./asset-inventory.json  (before --repo) when Step 0b found one
```

(`--merge-sarif ENGINE=PATH` is repeatable for any native-SARIF engine;
`--semgrep-sarif <path>` remains a back-compat alias. `--osv` / `--asset` are
optional; at least one of `--findings` / `--osv` / `--merge-sarif` is required.
`--coverage ENGINE=PATH` is repeatable too — it attaches that engine's coverage
JSON to its run; `scan_pack.py` passes it automatically, so you only need it when
driving `build_sarif.py` by hand.)
The script derives the repo
URI + commit from git, stamps `versionControlProvenance` + `automationDetails`
(scan id) + `invocations` on every run, and prints the scan id. The document
carries **no tenant_id** — the server takes it from the caller's JWT.

If the script warns the SARIF is **keyless** (no git remote / asset_ref), push
with `--asset-ref <host/org/repo>` in Step 6. ⛔ **Not for an image scan:** its NOTE says the
image digest is the identity. Do not add `--asset-ref` (see Inputs above).

### Step 5. Show the findings (Mode A stop point)

```bash
python3 -c "
import json
doc = json.load(open('${OUTPUT_PATH:-./scan.sarif}'))
rows = []
for run in doc['runs']:
    eng = run['tool']['driver']['name']
    # Semgrep states its rating once per rule, not per result.
    rule_level = {x['id']: (x.get('defaultConfiguration') or {}).get('level') for x in run['tool']['driver'].get('rules', [])}
    for r in run.get('results', []):
        loc = (r.get('locations') or [{}])[0].get('physicalLocation', {})
        where = f\"{loc.get('artifactLocation',{}).get('uri','-')}:{loc.get('region',{}).get('startLine','-')}\"
        props = r.get('properties') or {}
        # The scanner's own rating; SARIF level as the fallback. Score only when a real one exists.
        sev = (props.get('torana') or {}).get('scanner_severity') or r.get('level') or rule_level.get(r['ruleId']) or '?'
        score = props.get('security-severity', '-')
        rows.append((eng, r['ruleId'], sev, score, where, r['message']['text'][:60]))
print(f'{len(rows)} finding(s):')
for eng, rid, sev, score, where, msg in rows:
    print(f'  [{eng:<13}] {sev:>8} {score:>4}  {where:<40}  {msg}')
"
```

Then ask: *"Want me to push these to Torana?"* If no → stop; the SARIF is at
`./scan.sarif`.

---

### Fleet scanning — many repos at once (v2.1, SC1)

To scan a whole set of repos (e.g. the `<org>-*` organisation) instead of one, use
`references/fleet_scan.py`. It runs the Scan Pack per repo (real binary engines —
Claude review is single-repo only, not run at fleet scale), writes one
asset-tagged SARIF per repo, and a `batch_summary.json` roll-up.

```bash
python3 "$SKILL_DIR/references/fleet_scan.py" \
    --github-org torana-security \        # or: --root <dir> | --repos a,b,@file
    --out-dir ./fleet-out \
    --concurrency 4 --timeout 1800 --max-repos 100 \
    --scan-types "${SCAN_TYPES:-all}" \    # same choice as single-repo; per-repo binary engines
    --push                                 # omit to just produce SARIFs locally
```

One bad repo is skipped, not fatal; `batch_summary.json` records per-repo status,
engines, finding counts, and push receipts. Group-by-service rollup and scheduled
sweeps are deferred (need the asset graph / scheduler).

---

### Diff-scan — `--base <sha>` (post-fix delta, v2.4)

When a developer has just fixed a vulnerability and wants to know **before
merge** — *did my change close the target finding, and did it introduce a new
one?* — run a **surgical diff-scan** instead of a full re-scan:

```bash
python3 "$SKILL_DIR/references/scan_pack.py" \
    --repo "$REPO_PATH" \
    --base <base_sha> \                    # e.g. the branch point: git merge-base origin/main HEAD
    --findings /tmp/findings.json \        # Claude SAST review of HEAD (as usual)
    --osv /tmp/sca.json \                  # OSV/SCA of HEAD (as usual)
    --output "${OUTPUT_PATH:-./scan.sarif}" \
    --delta-output ./scan-delta.json \     # optional; defaults to scan-delta.json next to --output
    --scan-types "${SCAN_TYPES:-all}"
    # --base-findings /tmp/base-findings.json   # optional: Claude SAST re-run against the base worktree
    # --base-osv /tmp/base-sca.json             #           (so Claude/OSV findings participate in the delta)
```

What it does:

1. Computes the **changed-file set** `git diff --name-only <base>..HEAD` (+ changed manifests for SCA).
2. Scans **HEAD** restricted to that set (each engine's SARIF is post-filtered by URI; `--findings`/`--osv` are filtered too).
3. Scans **`<base>`** restricted to the **identical** set **in an isolated `git worktree`** — the developer's in-progress fix is **never** checked out, stashed, or disturbed.
4. Emits a **fixed / new / unchanged delta** by set operations on `partialFingerprints` (no new fingerprint scheme) to `scan-delta.json`:

   ```json
   { "base_scanned": true,
     "fixed":     [ { "ruleId": "...", "uri": "auth/login.py", "message": "..." } ],
     "new":       [],
     "unchanged": [],
     "counts": { "fixed": 1, "new": 0, "unchanged": 0 } }
   ```

   The target finding moving to `fixed[]` is the machine-checkable proof the fix
   worked; an empty `new[]` is the "introduced nothing" answer.
5. Stamps `run.properties.torana.base_revision = <base>` (run-level) into the HEAD SARIF, so a
   later `"$TORANA" ingest sarif` carries the base marker.

**Why both scans are restricted to the *same* changed set:** a finding in an
**unchanged** file must never falsely appear as `fixed`. Restricting both sides
means only changed-file findings enter the delta; everything else is never
evaluated.

**base Claude/OSV findings:** `--findings`/`--osv` are HEAD-only inputs the skill
supplies. To let Claude-SAST / OSV findings participate in the delta (not just
the binary engines), re-run Claude review / OSV against the base worktree and
pass them via `--base-findings` / `--base-osv`. Without them, the base delta is
computed from the binary engines only, so a HEAD Claude finding in a changed
file classifies as `new`.

> **Local artifact only (T3 scope).** The diff-scan produces a correct local
> `scan-delta.json` and stamps the SARIF `base_revision`. **Server-side
> persistence of the delta, the PR Check-Run gate, and the rendered Fix-Impact
> delta panel are owned by a downstream task (T6)** — the ingestor does not read
> `run.properties.torana.base_revision` yet. T3 ships the client-side stamp + the
> local delta; the server read is deliberately not part of this skill.

### Mode B — Push to Torana

`torana-skill` already established `$TORANA` and an authenticated session. **Do
not re-run install or `auth login`.**

#### Step 6. Push the SARIF

```bash
"$TORANA" ingest sarif "${OUTPUT_PATH:-./scan.sarif}" --format json --raw
# keyless fallback, code or dependency scan with no git remote: add --asset-ref github.com/<org>/<repo>
# never for an image scan: it is rejected until the platform accepts image-only SARIF (tracker P9)
```

Expected receipt:

```json
{
  "scan_id": "sarif:01HXY...",
  "source": "sarif",
  "received_at": "2026-06-16T...Z",
  "counts": { "repositories": 1, "vulnerabilities": 5 },
  "scan_scope": "full"
}
```

Push requires `integrations:write`. Re-POSTing the same scan is idempotent
(returns the existing receipt) once a push has loaded in full. When some records fail to load, the
response shows `counts.dlq`, the command prints a warning and exits 1: that push retires nothing and
saves no receipt, so `ingest receipts` does not find it. Push the same file again; each failed record
and its error: `torana etl dlq list --since 1h`. Verify a full load with:

```bash
"$TORANA" ingest receipts "<scan_id>" --format json --raw
```

The receipt's `state` says where the scan is: `done` (ingested), `in_progress` (another
writer, e.g. Torana's pull of the same CI artifact, is ingesting it right now: look again
in a minute) or `failed` (not in: push it again). ⛔ Only `done` means the findings are
in; never report an `in_progress` or `failed` receipt as accepted.

The receipt also carries `scan_scope`: `full` (closes absent findings) or `changed`
(closes nothing) — `null` on a non-SARIF receipt (asset, trivy, image_evidence,
entity_edges, manifests, build_provenance). EM S-07b m2.

In CI, also pass the run: `--run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT"`
(both or neither, exit 2 otherwise). It orders default-branch scans, so an older run
never overwrites a newer one's results.

---

### Fix PRs for dependency findings — `remediation_plan.py` and `remediation_apply.py`

Model-free and read-only on your checkouts: the planner classifies each package (class 2 lock only, class 3 manifest
edit, **class 4 the upgrade changes an API this repository calls**, or a decline with its reason); apply edits SCRATCH
COPIES, runs the resolver and gates 1-3.

⛔ **These two scripts are the ONLY way a dependency is fixed.** Asked to fix, patch, upgrade or remediate a dependency
finding, an alert or an Inbox **Upgrade** entry (also "fix them", "fix the <package> ones", "upgrade X to Y"),
never edit a manifest or a lock file yourself and never run `uv lock`, `uv pip compile`, `pip-compile`, `pip install`,
`npm install` or `npm update` to change a version, in a checkout or a copy: a version you picked, or a lock entry
written by hand (hashes copied from a registry), is an unproven change in a repository other people build from. The
planner decides the version, the file and the line; when it declines, its reason is the answer.
⛔ After a fix PR is open, its CI is read by Torana: `torana remediations list --pr-url <URL>`, then
`torana remediation <ID> refresh --format json` (or `ci get`), and say `.ci.answer.words`; never `gh` or memory.

⛔ **A decline is never a guess and never a class, and one decline is a question for a person: `edit_needs_human`.**
It means a declaration BLOCKS the fix in a way that cannot be rewritten mechanically — almost always an upper
bound (`<1.0`), which records a judgement someone made deliberately. The planner names the file and line and
leaves the new value EMPTY on purpose: a floor has one sensible new value, a ceiling has many, and which one is
right depends on what has been tested. ⚠️ Do not pick one, and do not edit that line yourself.

⛔ **`decline: "runtime_floor"`: the fix needs a newer runtime than this project promises.** The target's own
`requires_python` (PyPI) or `engines.node` (npm), read from its API diff when one is in hand and otherwise from the
package index, is above the lowest runtime that installs it. That runtime is read from the RESOLVING LOCK first
(its compile command, `--python-version 3.13` / "pip-compile with Python 3.13", then a Dockerfile beside a lock in a
subdirectory, e.g. a base image's `FROM python:3.13…`), and only then from the tree's declared range
(`requires-python`, `python_requires`, poetry's `python`, `engines.node`); the row's evidence names which file said
it. Example `why`: "pyjwt 2.15.0 needs Python >=3.9; this
project declares >=3.8, so a fix by upgrade would drop Python 3.8 support". Read before any resolve, and on npm
it is the ONLY check: `npm install` merely warns on `engines`. ⚠️ Relay the `why`; dropping the old runtime is
the project's decision, never the fix's. Each class-2/3 row carries `runtime_floor {target_requires,
project_declares, admits, basis}`; `admits: "unknown"` (a side undeclared, the index unreachable) is recorded and
never a refusal. Offline: `--package-metadata-file`; off: `--runtime-floor off`.

⛔ **`decline: "dependency_pinned"` (npm): the target needs a newer dependency than an `overrides` pin allows.**
The target's own `dependencies` / required `peerDependencies` (registry metadata, or a `--package-metadata-file`
record carrying `dependencies`) are judged against the copy the lock gives it; when one does not admit it and a
package.json `overrides` entry pins it, npm keeps the pin and the tree would be invalid. Example `why`: "engine.io
6.6.13 needs ws `^8.23.0`, but the lock gives it 8.21.0, pinned by package.json `overrides.ws` = 8.21.0 … Move ws
first". ⚠️ Relay it: fix that dependency first (its own alert), then re-plan. When the same plan also moves the
dependency to an admitted version, the two move together and nothing is declined; an unpinned dependency is left to
npm. The applier's **gate 1 tree check** (`gate_1_tree`, status `failed_gate_1_tree`) refuses any change that leaves
a dependency edge unsatisfied that the base lock did not already have; edges already invalid in the base are listed
as `pre_existing` and never block.

⭐ Such a row carries a **`brief`**, and you should relay it rather than only the one-line reason:
`blocking` (the file, line and text in the way), `stated_reason` (the comment the author left directly above
that line, quoted from the commit the plan was built on — usually the fastest way to see what judgement is
being overruled), `imports_directly` (whether this tree names the package itself, with its certainty) and
`not_established`. ⛔ **Always relay `not_established` too.** Everything else in the brief is about declared
text; none of it says the software runs, the resolve is unattempted, and a reader who is not told so will
take the brief for approval.

⭐ **To answer the brief's three unattempted questions, MEASURE — `--probe-bound`.** The planner runs no
resolver, so it cannot say whether lifting the bound even works. The applier can, read-only:

```bash
python3 references/remediation_apply.py --plan plan.json --apply --work "$WORK" --probe-bound
#   [starlette 0.52.1 → at least 1.3.1] resolves
#       probe  base-image/requirements.in:23  `<1.0` → `>=1.3.1`
#       LANDS  starlette 0.52.1 → 1.10.0   ⚠ above the published fix
#       also   google-adk 1.37.0 → 1.39.1
```

⛔ **It is a MEASUREMENT and you must relay it as one.** It writes a provisional `>=<target>` into a scratch
copy only, names that value in its output, changes no verdict, and leaves the real declaration alone. Report
`landed` (⚠️ usually ABOVE the published fix — the single most useful number, and never what the finding
asks for), `also_moved`, and `not_established`. Never present it as approval to make the edit.

⚠️ Two statuses are answers, not errors. **`does_not_resolve`** means no combination satisfies the lifted
bound — that is the real blocked case, and valuable. **`not_probeable`** means no lock in the plan is
compiled from the manifest the edit changes, so recompiling anything would measure a file the edit cannot
affect; one package can be probeable in one place and not another, and the refusal is correct both times. Neither holds a GitHub token. A PR opens one of two ways once the plan is approved (by the system, or by a person when the tenant
turned plan approval on): the platform's App (`--open-pr`), or **the laptop lane** (`--commit --push-pr`), where
the developer's own `git push` / `gh pr create` open it and the platform verifies and records it.

```bash
"$TORANA" alerts reachability-queue --repository "$KEY" --include-measured --as-findings > findings.json
python3 references/remediation_plan.py --repo .@origin/main --with ../deploy/base-image@origin/main \
    --findings findings.json --json > plan.json             # @REF: plan (and probe) what origin has, not your tree
python3 references/remediation_apply.py --plan plan.json --apply --work "$W" --json > probe.json
# every package the recompile moved that nobody asked for (gate 2 `moved`): how it got to its version (git
# history), why it moves (the fixed package's requirement), who imports or declares it, and a verdict. Relay it.
python3 references/moved_context.py --plan plan.json --probe probe.json
# class 4: the planner reads API diffs BY DEFAULT (--api-diff request) and reports what an upgrade would break
# instead of fixing it. Offline, or with no credential (the GitHub Action), hand it the API diffs in a file instead:
python3 references/remediation_plan.py --repo . --findings findings.json --api-diff-file api_diffs.json --json > plan.json
"$TORANA" remediation-plans propose --plan plan.json --findings findings.json --probe probe.json --repo-key "$KEY"
# once approved — the laptop lane, from the TARGET repository's checkout (your working tree is never touched):
python3 references/remediation_apply.py --plan-id <ID> --repo ../deploy --apply --work "$W" --commit --json
git -C "$W/clone" show torana/alert-<ALERT_ID>              # look at it (the lane's own clone); after a yes:
python3 references/remediation_apply.py --plan-id <ID> --repo ../deploy --apply --work "$W" --commit --push-pr \
    --vet "$W/vet.json" --json                              # after the developer's review of the diff
# or the platform's App opens it (a runner with a lease):
python3 references/remediation_apply.py --plan-id <ID> --repo . --repo-key "$KEY" --with ../deploy \
    --apply --work "$W" --open-pr --holder-run "$RUN"
```

| Mode | What it does |
|---|---|
| `--api-diff request\|read\|off` (planner) | which rows ask the API question: every class-3 bump, and every class-2 (lock-only) move that crosses a major version or a 0.x minor (that row carries `api_question: true`; an unparseable move is `not_requested`/`version_undecidable`, still asked, never fetched). `request` (**the default**) asks the platform to compute a missing API diff (the tenant's daily cold-pair quota); `read` takes only cached API diffs; `off` asks nothing. A lock that resolved the package from a NON-public index is never sent (`api_diff: declined`). The JSON always lists `api_diffs_wanted[]`: every pair a `request` run would read, whatever `--api-diff` says |
| `--api-diff-file FILE` (planner) | the API diffs from a file instead of the platform: a JSON array (or `{"api_diffs": […]}`, or one object) of bare `torana.api_diff.v1` API diffs and/or API diff VIEWS `{key: {ecosystem, package, from, to}, state, document?, failure_reason?\|reason?}` (`api-diff get --json` plus the pair key). A non-ready view is recorded as a live read would be (`pending`; `failed`/`unavailable` → `unavailable` + reason); a pair the file does not mention is `not_requested`. An API diff is read only when BOTH ends match the row's `installed` → `target`; an API diff may only RAISE the class, never lower it. ⛔ Not with an explicit `--api-diff` (exit 2) |
| `--lock-check on\|off` (planner and apply) | **on by default.** Before a fix is resolved into a lock, re-lock the UNMODIFIED tree with no upgrade (`uv lock --check` for uv; the header's command for pip-compile; `npm install --package-lock-only` for npm), in a scratch copy. A lock that changes is declined `lock_stale` (planner: the row; apply: the group, before any write or push) with `would_move[]` and a `remedy`: the lock was already out of date with its manifest, and a fix would ship that. A resolver that fails or times out here is never `lock_stale`: the planner records `lock_check: unjudged`, apply proceeds (a timeout declines `resolver_timeout`). `off` skips it |
| `--plan FILE` (no `--apply`) | dry run: every edit and resolver call it would make |
| `--plan FILE --apply --work DIR` | the probe: edit copies, resolve, gates; `probe.json` for `propose` |
| `--plan-id ID --apply --work DIR --probe` | re-prove a server plan from its stored rows (the highest target any subject needs, overrides, dropped packages left out), then `propose --refresh-plan-id ID` |
| `--plan-id ID --apply --work DIR --open-pr` | an APPROVED plan: lease → apply → `torana remediation-plan ID open-pr` → release. `plan_stale` / `content_outside_lane` → re-probe; `base_moved` → re-run once; `pr_pending` → the next run records it; a held lease → skip (exit 0) |
| `--plan-id ID --repo <TARGET checkout> --apply --work DIR --commit` | the laptop lane: GitHub readiness first (B22; for `--commit` alone too, so a not-ready GitHub exits 6 with each check's words and who fixes it, and nothing is committed), then fetch `origin/<base>`, gate the plan ON IT, commit exactly the gated files on a new branch `torana/alert-<id>` whose parent is `origin/<base>` (commit message = `pr-text`'s, with the trailers). ⛔ The working tree, its branch, its uncommitted edits and its refs are never touched: the base is fetched, and the branch made, in the lane's own clone `--work/clone` (`git clone --shared --no-checkout`; `.clone` in the result; F11). A rerun with the same result is `already_committed`; THIS plan's own unpushed branch from an earlier run on an older base is replaced by the new gated commit (compare-and-swap); any other branch of that name with other content (in the clone or on origin) is refused, never replaced or forced |
| `--plan-id ID --repo <TARGET checkout> --apply --work DIR --follow-up --check` | EM D-22: a follow-up commit for the plan's OPEN fix PR. Refused first (exit 2, nothing written) unless the plan is approved, the PR is open, Torana's stored CI read is of the PR's current head, and a failed check is attributed `caused_by_fix` (`--anyway` to build without one). Then gates the plan **as approved now** on the PR's own base (where its head meets `origin/<base>`) and builds the commit: tree = that base + the gated files, parent = the PR's head, so the PR's diff stays exactly the plan's lane. Pushes nothing. `nothing_to_add` = the plan is already on the branch (a corrected fix needs an `override` first) |
| `… --follow-up --push` | the developer's yes: push the commit to `refs/torana/follow-up/<alert>/<sha7>` (outside refs/heads, so no workflow runs) → `torana remediation-plan ID verify-follow-up` (GitHub's diff, the plan's lane) → only on a pass `git push origin <sha>:refs/heads/torana/alert-<id>`, a plain fast-forward. `not_fast_forward` = someone pushed meanwhile: reported, never forced. The side ref is deleted (sha-matched) on every path. ⛔ Ask the developer first; a free-form source edit never goes through this mode |
| `… --commit --push-pr` | then (gates 4-5 are NOT run again when an earlier `--commit` in the same `--work` gated the identical tree and they passed: the report and the PR say "ran at commit <sha>; tree unchanged, not re-run"; anything different runs them, F13): `reserve-pr` → `git push -u origin <branch>` (YOUR credentials, never `--force`) → `gh pr create --title … --body-file … [--draft]` → `record-pr --pr-number N --claim-id C`. A failed push or `gh` hands the reservation back (`release-pr`) and says what to do. ⛔ Ask the developer before running it: it pushes and opens a PR under their GitHub identity |

**Gates 4-5 install the way the image does (G5, 2026-12-06).** `test_ladder.py` follows a root `Dockerfile` that
installs the project (not `uv.lock`) into a scratch `.torana-gate-venv`; `uv.lock` is used only when the image reads it
or there is no Dockerfile; a package with no lock installs as `pip install .`. Gate 4 reads back each planned package's
installed version: any other than the target makes gates 4-5 `not_run` ("not run: the install put X a, not the plan's
target b"), never a pass. Only-in-the-image inputs (`name @ file:///app/…`, git-ignored requirement files) are
`unsupported` with the reason; a suite is never run on whatever this machine has installed.

**A PR set's merge order (G4).** `references/pr_set_order.py order | annotate | advance`: which plan of a set waits for
which (from the checkouts' manifests), a "Merge order" block in every PR, dependents drafted while they wait, their
failed CI re-run once the provider merges. The triage skill's D5b runs it.

**Laptop lane exit codes** (`--json`: `{plan_id, mode, status, branch, commit, base_sha, draft, pushed, pr, claim_id,
why, next}`): 0 `committed` / `already_committed` / `recorded` · 2 `refused` before any write (not approved, already
has a PR, `--repo` is not the target, branch conflict, `origin/<base>` unfetchable), or the platform refused the pushed
branch: no PR is opened and the run removes its own branch from origin (`branch_removed: true`), so a rerun starts clean ·
4 `busy` (lease held, or another PR on these files: wait) · 6 `github_not_ready` (each check names who fixes it;
`gh` missing or logged out is one of them, `gh_cli`; a check with `admin_detail` prints it on its own line, "For your
Torana administrator: …") ·
1 `not_ready` (the gates did not pass on `origin/<base>`) or `error`. Show `why` and `next` to the developer verbatim.

#### Class 4 — the upgrade needs a code change

With an API diff in hand (fetched, or from `--api-diff-file`), each class-2/class-3 row (and a row declined `edit_needs_human`, which the API diff supersedes)
is intersected with the own imports of **every tree in scope** (`--repo` and each `--with`), one answer per tree,
merged: the worst class wins, each hit carries its `repo`, and `api_diff.trees` names every tree checked with its
own counts (the PR body prints them). A tree that could not be read makes the answer `unavailable`
(`tree_unavailable`, "unavailable for <repo>"), never a silent 3; `not_imported_directly` is said only when no tree
imports the package. A changed symbol any of these repositories actually reaches makes the
package **class 4**: its own group, keyed by package and never by lock, with **no resolver command and no edit**.
The declaration edit it would have needed is kept as `blocked_edits`. Apply reports such a group
(`status: code_change_required`) without copying a tree or running a resolver, and **gate 3's lane is empty** — a
class-4 PR is a document, so any changed file means the classification was wrong.

⚠️ Three outcomes are NOT a clean bill of health, and each says so rather than passing: an incomplete API diff
(`unavailable: incomplete: <reason>`), a package this tree never imports directly (`not_imported_directly` — an
inherited or re-exported symbol is invisible to an import scan, e.g. FastAPI subclassing Starlette), and an npm
subpath outside the API diff's `exports` scoping (`uncovered_subpath`). All three stay class 3; gates 4 and 5 are what
will cover them. A `dynamic_fallback` symbol (served by a runtime `__getattr__` shim) is `deprecated`, not touched.

⛔ **A `PATH@REF` plan is probed at that commit**, not the working tree: the scratch copy is extracted from the
plan's recorded `scope[].commit`, so a dirty or behind checkout cannot pass or fail the gates for the wrong reason.

With `--plan-id`, `--repo` is this runner's own checkout (`--repo-key` or its `origin` remote) and `--with
ROOT[=KEY]` adds another checkout, e.g. the plan's target repository; a target with no local root exits 2
(`scope_missing`). Gate 3 then allows exactly the plan's `allowed_files`. Set `TORANA_TOKEN_CMD` in CI so each
platform write takes a fresh token (a CI token lives 900 s, a resolve can take longer); every `torana` call apply
makes, its first read included, uses it. The resolvers (uv, pip-compile, npm can run third-party build code) get an
environment without `ACTIONS_ID_TOKEN_REQUEST_*`, `TORANA_TOKEN`, `TORANA_TOKEN_CMD` or `GITHUB_TOKEN`. Pass the
target's default branch with `--base-branch` (`main` when omitted). Removal of an unused
no-fix dependency is switched off for now (`REMOVALS_ENABLED`).

## OAuth scopes this skill needs

| Action | Scope |
|---|---|
| Push SARIF | `integrations:write` |
| Look up receipts | `integrations:read` |

`integrations:*` covers both.

---

## Error handling

| Symptom | Root cause | Fix |
|---|---|---|
| `build_sarif.py` warns "KEYLESS" | A code or dependency scan with no git remote, no `--asset-ref` and no asset `asset_ref` | Push with `--asset-ref <host/org/repo>` (D7) |
| `ingest sarif` returns 422 "keyless" on an image scan | The platform does not yet accept image-only SARIF (tracker P9) | Report it to the user as a platform limitation. Never add `--asset-ref` for an image |
| `ingest sarif` returns 422 "keyless" on a code or dependency scan | SARIF had no `versionControlProvenance` and no `asset_ref` | Add `--asset-ref` |
| `ingest sarif` returns 422 schema error | A finding produced an out-of-profile value | Read the JSON pointer; fix the offending field |
| `ingest sarif` returns 401 | OAuth scope missing `integrations:write` | Re-auth with the right scope |
| Findings land but no governance (criticality/owner) | Asset record not created | Run the `torana-asset-inventory` skill (Step 0b) |
| Receipt arrives but `vulnerabilities` empty | Server in dark-write mode (no `datalake_client` wired) | Dev-stack config; confirm the service booted with a datalake client |

---

## Files in this skill bundle

| File | Purpose |
|---|---|
| `SKILL.md` | This file. |
| `INSTALL.md` | Build + install instructions. |
| `references/osv_lookup.py` | OSV.dev SCA helper (emits SARIF-ready finding dicts) |
| `references/build_sarif.py` | Multi-run Torana-profile SARIF assembly + native-SARIF merge + secret redaction |
| `references/scan_pack.py` | Scan Pack router — runs pinned OSS engines, merges via `build_sarif.py` |
| `references/scan_pack.json` | Pinned engine manifest (Trivy, Gitleaks, semgrep) + install metadata |
| `references/install_engines.sh` | Bootstrap the pinned engines into `~/.torana/scan-pack/` (checksum-verified) |
| `references/fleet_scan.py` | Fleet scanner — runs the Scan Pack across many repos → per-repo SARIF + `batch_summary.json` |
| `references/vvah_run.py` | Deep-tier runner (SC2) — runs VVAH agentic SAST detection-only (`--stop-after s9`), cost-gated, returns SARIF for merge as the `vvah` run |
| `references/tests/test_diff_scan.py` | Offline unit tests for the `--base` diff-scan + fixed/new/unchanged delta (fixture git repo; no live platform) |
| `references/trivy_to_sarif.py` | Converts Trivy's native JSON (`trivy-fs`, `trivy-image`) to Torana-profile SARIF, including the scanner's rating and each CVSS score with its vector and source |
| `references/remediation_plan.py` | Fix-PR planner: per package, class 2 / class 3 / class 4 / not declared here / declined, grouped per lock (class 4 per package) |
| `references/api_diff_intersection.py` | Does an API diff touch THIS tree? The class-4 engine, and a CLI of its own (`--repo --diff --package`) for reading one API diff against one checkout |
| `references/remediation_apply.py` | Fix-PR applier: scratch-copy edits, resolver, gates 1-3; `--plan-id` probe and open-pr through the platform |
| `references/semgrep_enrich.py` | Semgrep `post_process`: copies each rule's confidence, impact, likelihood and subcategory from Semgrep's JSON output onto its SARIF results |
| `wheels/torana_cli-*.whl` | Bundled CLI (added when the plugin is built) |

---

## Changelog

- **v2.11.1 (2026-12-10)** — **An npm fix must leave a valid dependency tree (FIXPR_WORKFLOW_E2E.md G22).** The
  applier's gate 1 gains a tree check (`gate_1_tree`): every declared dependency/peer range in the resulting
  package-lock must admit the copy npm's nesting gives it; an edge the change introduces or worsens fails the group
  `failed_gate_1_tree`, an edge already unsatisfied in the base lock is reported `pre_existing`, and the plan's own
  forced override is `forced_by_plan`. The planner declines a target whose dependency an `overrides` pin holds below
  its range (`dependency_pinned`), unless the same plan moves that dependency.
- **v2.10.4 (2026-12-07)** — **Plan pointers name the repository, not the checkout folder (FIXPR_WORKFLOW_E2E.md
  F14).** Evidence `file:line` pointers read `<repository>/<file>:<line>` (the `origin` remote's name, plus the
  tree's path inside it), so a PR body no longer says `p2-fe-fasturi/package-lock.json:9276`; the folder is used
  only when the tree has no remote. Each `scope[]` entry gains `repository` (that name). `scope[].repo` and every
  `repo` key stay the folder label.
- **v2.10.3 (2026-12-07)** — **Gates 4-5 run once per tree (FIXPR_WORKFLOW_E2E.md F13).** `--commit --push-pr` in the
  same `--work` as an earlier `--commit` reuses that run's gate 4-5 results when it gates the identical tree
  (`gates_45_fingerprint`: plan, base commit, changed bytes, discovered commands); their `why` says "ran at commit
  <sha>; tree unchanged, not re-run". A moved base, other commands, or any result other than passed runs them again.
- **v2.10.2 (2026-12-07)** — **Test-fixture manifests are not findings (FIXPR_WORKFLOW_E2E.md G12).** `build_sarif.py`
  leaves out SCA results from files under a `fixtures/`, `__fixtures__/` or `testdata/` directory (a repository's
  sample repos re-raised 100 Trivy rows per scan), lists each file in `coverage.excluded` (`reason: "test fixture"`)
  and keeps it in `coverage.targets`, so the server retires the old rows (`disappeared`). `tests/` alone is not a
  fixture tree, and a fixture `requirements*.txt` that a file outside the fixture installs by name stays reported.
- **v2.10.1 (2026-12-07)** — **A deleted or moved lock file's findings can close (FIXPR_WORKFLOW_E2E.md G11).** A
  `trivy-fs` run of the repository ROOT now also carries `coverage.tree`: the commit, and every tracked dependency
  file at that commit (`git ls-tree`, filtered by the file-name `patterns` it lists). The server retires a finding
  whose file is not a scanned target only when the upload is `--scan-scope full`, the run's `revisionId` is that
  commit and the file is absent from the listing. A subdirectory scan, a diff scan or an unreadable git tree sends
  no listing, and the server holds as before.
- **v2.10.0 (2026-12-06)** — **Fix-PR workflow end to end (FIXPR_WORKFLOW_E2E.md G4, G5, G7, G8).** Gates 4-5 install
  the way the image does and never test a version other than the target (`test_ladder.py`, `target_mismatch`).
  `pr_set_order.py` orders a PR set. `vet_case.py` takes the plan record as documented (`record_group`). The
  target-line claim names the target the plan takes; `pr-text --probe` carries the run's gates 4-5.

- **v2.9.0 (2026-11-05)** — **Follow-up commits on an open fix PR (EM D-22).** `remediation_apply.py --follow-up
  --check | --push`: the plan as approved now, built on the PR's head, verified by the platform over GitHub's diff
  before the PR's branch fast-forwards to it. Never forced; the waiting ref is outside refs/heads.
- **v2.8.4 (2026-10-21)** — **One answer for a logged-out `gh` (walkthrough I-33).** `--commit --push-pr`
  ran its own `gh auth status` before the readiness pre-flight and refused first, in other words ("gh is not logged
  in: …") and with no who-fixes. That check is gone: the pre-flight's `gh_cli` check answers, exit 6
  `github_not_ready`, "The GitHub CLI is not logged in on this machine. Run `gh auth login`. Who fixes it: developer".
  A readiness check's `admin_detail` (setting names, for a Torana administrator) prints on its own line (I-21).

- **v2.8.3 (2026-10-21)** — **`requirements*.lock` is a dependency surface.** A repo whose
  only Python dependency file is a pip-compile lock named `requirements.lock` (a
  base image's, `uv pip compile … -o requirements.lock`) got no SCA: the domain gate knew only
  `requirements*.txt`, and Trivy's pip parser never opens a file not named `requirements.txt`.
  The gate now admits `requirements*.lock`, and trivy-fs adds `--file-patterns
  'pip:.*requirements[^/]*\.lock'`. Measured with `trivy fs --format cyclonedx`: 0 packages
  from such a lock before, every pin after (including `pkg==v \ --hash=…` continuations).
  The planner (`remediation_plan.py --alert`) also plans an Inbox entry's placeable members
  when another member cannot be placed, naming the rest in `not_planned` (walkthrough I-6).

- **v2.8.2 (2026-09-23)** — **v2.8.1 over-stripped YAML-language rule ids.** Caught before
  any push, by the scan session itself. Semgrep emits `<dotted rules dir>.<the rule's OWN
  id>`, and a YAML-language rule's own id legitimately BEGINS with `yaml.` — so
  `…scan_pack.rules.` + `yaml.kubernetes.security.run-as-non-root…`. v2.8.1 read that
  `yaml.` as a filename token and stripped it too, yielding
  `kubernetes.security.run-as-non-root…`: a DIFFERENT id from the registry form the server
  already stores, which would have re-keyed the 34 GitHub Actions / Kubernetes /
  docker-compose rules — the same defect v2.8.1 existed to fix, on a smaller set. The
  prefix is now the ruleset's DIRECTORY and nothing else. ⚠️ v2.8.1's own test passed
  because the repo it scanned hit no YAML-language rules; every id began `python.` or
  `dockerfile.`, so the bad candidate never matched. Re-verified on a live pinned scan of
  k8s and GitHub Actions files: ids come out `yaml.kubernetes.…` and `yaml.github-actions.…`,
  zero path-prefixed, every result still resolving to its rule entry.

- **v2.8.1 (2026-09-23)** — **Pinning the ruleset renamed every rule, re-keying every
  SAST finding.** A regression from v2.7.0's pin, found on one tenant. Semgrep names a rule
  after where it was LOADED FROM: with `--config <file>` the id becomes
  `<path with / -> .>.<rule id>`, so ids went from
  `github-actions.security.github-actions-mutable-action-tag` to a 222-character string
  beginning `home.<user>..claude.plugins.cache.torana-skills.torana.0.3.1.…`. Only a
  REGISTRY config yields the bare form. Three failures at once, none loud: the server's
  SAST fingerprint hashes the ruleId, so **every finding was re-keyed and duplicated** —
  `tenant-manager` went **34 -> 68 rows at an unchanged commit**, same findings,
  two identities, both Open; the id embeds the plugin VERSION, so each release would
  re-key them again; and it embeds the operator's HOME DIRECTORY and username in a stored,
  customer-visible identifier, making rule identity differ between operators scanning the
  same repo. `semgrep_enrich.py` now strips the file-derived prefix from both
  `result.ruleId` and `tool.driver.rules[].id` (rewriting one alone orphans findings from
  their rule metadata), with `scan_pack.py` passing `--ruleset`. The prefix is built from
  the ruleset's DIRECTORY, not its filename: semgrep rendered `rules/semgrep-default.yaml`
  as `rules.yaml`, dropping the stem and keeping the extension. Verified on a live scan —
  bare registry ids across all 1,074 rules, every result still resolving to its rule entry,
  coverage line still `ruleset pinned`. ⚠️ Existing duplicate rows do not
  self-heal; a re-scan converges on the pre-v2.7.0 ids and strands the v2.7.0 set.

- **v2.8.0 (2026-09-22)** — **Lock files Trivy skipped are read; direct/transitive no
  longer dropped.** (CF-1) Trivy selects its parser by filename and only `requirements.txt`
  matches pip, so `requirements/requirements_lock.txt` was never opened: one repo stored 0
  dependency findings while its only real dependency description (38 pins) went unread.
  `trivy-fs` now passes `--file-patterns 'pip:.*requirements_lock\.txt'` (in place, no
  staged copies). Measured: 7 → 45 packages evaluated on that repo; 18 → 24 findings on
  another. (CF-6) `dependency_type` was empty on every row: `trivy_to_sarif.py` read
  `Relationship` off the vulnerability record, but Trivy puts it on the package in
  `Results[].Packages[]` — the data was one array over. Now joined per Result by `PkgID`,
  falling back to `name@version`. Measured on a `uv.lock` repo: 119 findings went from
  all-NULL to 30 `direct` / 89 `transitive`. pip `requirements*.txt` targets stay NULL by
  design (Trivy reports no relationship for them).
- **v2.7.0 (2026-09-22)** — **Pinned semgrep ruleset; no per-scan registry call.**
  `--config auto` re-resolved the ruleset through semgrep.dev on every scan. It is not
  repo-aware: `config_resolver.py` requests the bare `<semgrep_url>/c/auto` (no project
  parameter), which 302-redirects to `/c/p/default` — the same ~1074 rules for everyone,
  with rule-to-file selection done locally from `languages:`. So `auto` bought no per-repo
  curation, only a network round trip per scan, forced telemetry, and no record of which
  ruleset produced a document. `install_engines.sh` gains an `http_snapshot` method: fetch
  `/c/p/default` once (`curl -L` — both URLs 302), check size and content, smoke-test it
  through semgrep BEFORE publishing it (semgrep aborts the whole config load on one malformed
  rule, so that must fail the install, not every later scan), and record source + fetch time
  in `<snapshot>.provenance.json`. Rulesets follow `--engines`. semgrep now runs
  `--config {rules} --metrics off`; `scan_pack.py` substitutes `{rules}` and stamps
  `ruleset_status` / `ruleset_source` / `ruleset_fetched_at` into the coverage block.
  **Deliberately no content digest**: the endpoint reorders the same rules on every fetch, so
  a raw hash reports drift that did not happen. A missing snapshot is not fatal — it falls
  back to `auto`, drops `--metrics off` with it, and prints `ruleset UNPINNED (auto)`.
  `scan_pack/rules/` is git-ignored and never packaged. **Not fixed:** reproducible counts —
  that is semgrep's `--timeout 5 --timeout-threshold 3` on large files, not the ruleset (same
  frozen ruleset and commit gave 292/294/293/292). *(Requires a plugin update, then
  re-run `install_engines.sh`.)*
- **v2.6.0 (2026-09-22)** — **Result identity on merged runs, coverage in the document,
  and a stale-output guard.** Found auditing a live scan whose numbers could not be
  reproduced. (1) **Merged SCA runs had no identity.** `_enrich_run` gave merged native runs
  provenance, a scan id and a `scan_type` but never a fingerprint, so only Claude-review
  and OSV findings were keyed (measured `osv 14/14`, Trivy `0`).
  `build_sarif._stamp_fingerprints` now stamps `toranaSkill/v1` on every merged **SCA**
  result with the same key as `_result_from_finding`. It is inert server-side (the
  ingestor ignores client fingerprints for SCA) and does not change any row id. Merged
  SAST/IaC/secret results are intentionally left unstamped — see the `partialFingerprints`
  row: the server already keys them line-drift-safe, and a client stamp would re-key every
  existing row. (2) **Coverage now ships**: `run.properties.torana.coverage`
  via the new repeatable `--coverage ENGINE=PATH`, fed from semgrep's native sidecar, with
  per-engine counts on the console. Parse errors already survived in
  `invocations[].toolExecutionNotifications`; *scope* (`paths.scanned`) did not, so a
  finding count could not be interpreted without re-deriving it by hand. Rule timeouts,
  previously invisible because semgrep exits 0 and the run stays `executionSuccessful`,
  are now reported. (3) **Stale output is no longer accepted as a result**: `--out-dir`
  defaulted to a fixed shared `/tmp/scanpack` and success meant "a parseable SARIF exists",
  with no check that this run wrote it — three consecutive scans reported
  `✓ semgrep 293 finding(s)` while semgrep was exiting non-zero and failing to write,
  each re-serving another user's day-old SARIF with a byte-identical finding set. The
  runner now clears the report AND its sidecars first (a stale `.semgrep.json` sidecar
  would otherwise feed `semgrep_enrich.py` and the coverage block) and fails loudly if it
  cannot, and `--out-dir` is `/tmp/scanpack-<uid>`. (4) `_SCA_MANIFESTS` gains `uv.lock`,
  `pdm.lock`, `requirements_lock.txt` and the `requirements*.txt` family — a uv-managed
  repo carries only `uv.lock` files, so the SCA domain never switched on and was skipped
  with no finding to be wrong about. (5) `trivy-image` gains `--list-all-pkgs`, so
  `dependency_type` resolves instead of being `None` on every container finding.
  **Not done:** `--metrics off` on semgrep — it cannot ship while `--config auto` is in
  place (semgrep hard-fails: the registry call IS the metrics call), so silencing
  telemetry requires pinning the ruleset first; a `_metrics_comment` in `scan_pack.json`
  records this. *(Requires a plugin update.)*
- **v2.5.0 (2026-09-15)** — **Severity/CVSS contract, release 1, and Semgrep false-positive
  signals.** Implements the skill side of tracker issues P10, P3 and P9
  (the platform bug record) against the contract
  `docs/sarif_severity_cvss_contract_2026-09-15.md`.
  - **Trivy** (`trivy_to_sarif.py`): each finding carries Trivy's raw rating and its source,
    and each CVSS score with the vector and source from the same Trivy entry: v3 and v4
    separately, and v2 only when there is neither (so a v2-only CVE keeps its score).
  - **OSV** (`osv_lookup.py`): sends the advisory's own rating word, never the band computed
    from the score, and each published vector with its source.
  - **Claude review** (`build_sarif.py`): its rating travels as `scanner_severity` with source
    `claude_review`. The new fields pass through into `properties.torana`.
  - **Semgrep** (`scan_pack.json`, new `semgrep_enrich.py`): one run writes SARIF and JSON;
    confidence, impact, likelihood and subcategory are copied onto each result. No severity,
    score or CVSS field is added to Semgrep results.
  - **Image scans** (`SKILL.md`): never add `--asset-ref`; a keyless 422 on an image scan is
    a platform limitation until P9 is fixed.
  - **No placeholder scores** (release 2, shipped only after the platform's ingest change was
    deployed): `build_sarif.py` writes `security-severity` only from a real v3 or v4 score.
    A finding with no real score carries none, instead of a band constant (9.5/8.0/5.5/3.0/0.0)
    that ingest used to store as Medium and as a CVSS score. *(Requires reinstall.)*

- **v2.4.0 (2026-07-16)** — **Diff-scan (`--base <sha>`) + fixed/new/unchanged delta (T3).**
  `scan_pack.py` gains `--base`: it computes the changed-file set (`git diff <base>..HEAD`),
  scans HEAD and `<base>` restricted to the *identical* set (the base scan runs in an isolated
  `git worktree` — the dev's working tree is never touched), and writes a `scan-delta.json` with
  `fixed[]`/`new[]`/`unchanged[]` computed by set-ops on `partialFingerprints` (no new fingerprint
  scheme). `build_sarif.py` gains `--base` and stamps `run.properties.torana.base_revision`
  (run-level, beside `scan_id`) so a later ingest carries the base marker. Optional
  `--base-findings`/`--base-osv` let Claude/OSV findings participate in the delta. **Local artifact
  only** — server-side delta persistence + the PR Check-Run gate + the Fix-Impact panel are a
  downstream task (T6); the ingestor does not read `base_revision` yet, and this skill ships no
  server code. Offline unit tests in `references/tests/test_diff_scan.py`. *(Requires reinstall.)*
- **v2.3.2 (2026-07-08)** — **Deep tier is handoff-only: the skill never runs VVAH.** Following the
  `cli`-hang and the fact that an API key must never be taken in chat, the deep-tier flow is now
  **provision → estimate → hand the user a command they run themselves → ingest their output file**.
  Step 3 asks how the user will auth *their* run — **(a) Claude Code login** (no key) or **(b) API
  key** (set in their terminal / a `.env` VVAH auto-loads, **never in chat**) — then
  `vvah_run.py --print-command --backend cli|sdk` emits the exact `vvaharness scan … --stop-after s9`
  (pointing at the installed venv, with backend-appropriate terminal-side auth) and the SARIF output
  path; `scan_pack.py --deep-sarif <file>` ingests it. The skill does **not** launch `vvaharness scan`
  (guard still refuses a nested `cli` run). *(Requires reinstall.)*
- **v2.3.1 (2026-07-08)** — **Deep-tier `cli`-backend hang fixed (guard + run-outside path).**
  Live dogfood on juice-shop-extensions: a `--deep` run **hung at stage 1** — VVAH's `cli` backend
  shells to `claude`, and running it from inside the skill nests `claude` in `claude` with
  `stdin=/dev/null`, so the nested `claude -p` never gets input and wedges. **Fix:** `vvah_run.py`
  now **guards** — if the backend is `cli` and we're inside a Claude Code session, it refuses fast
  with an actionable message instead of hanging (`--allow-nested-cli` overrides). Added the
  **run-outside workflow**: `vvah_run.py --print-command` emits the exact `vvaharness scan …
  --stop-after s9` to run in a separate plain terminal, and `scan_pack.py --deep-sarif <path>` folds
  the produced SARIF back in as the `vvah` run. SKILL.md Step 3 rewritten: the reliable paths are
  **(A) `sdk` backend + API key** (runs in-skill) or **(B) run-outside + ingest** (no key, uses the
  subscription); the `cli` backend is never run from inside the skill. *(Requires reinstall.)*
- **v2.3 (2026-07-07)** — **VVAH deep tier (SC2), opt-in.** Adds an optional deep SAST pass
  via the Visa harness (VVAH), off by default. New `references/vvah_run.py` runs VVAH
  **detection-only** (`--stop-after s9` — never edits source), cost-gated (shows
  `vvaharness estimate` scope + a `--max-input-tokens` pre-gate; dollar caps via the config's
  per-stage `max_budget_usd`), default `cli` backend (Claude Code login, **no API key**), and
  returns SARIF that merges as a `vvah` run (SAST) into the same scan_id. `scan_pack.py --deep`
  invokes it (only when SAST is in scope); `fleet_scan.py --deep` threads it per repo.
  Depth is a **first-class up-front question** (Procedure Step 3, "shallow/fast vs deep") —
  the skill asks it whenever SAST is in scope, not a buried note; engines→4, mode→5.
  **Self-provisioned** like every engine: `install_engines.sh --engines vvah` source-installs a
  pinned commit into the isolated venv (VVAH isn't on PyPI). `build_sarif._NATIVE_ENGINES` gains
  `vvah→SAST`. Live-validated against vvaharness 1.1.0 (source install, estimate, corrected
  `--config`/`--repo-name` flags, all `--deep` gate paths). *(Requires a plugin update.)*
- **v2.2 (2026-07-07)** — **Scan-type selection.** The user now picks **which scan types
  run** (one, several, or all): `SAST`, `SCA`, `Secret`, `IaC`, `Container`. Since there is
  one engine per type, this is a scan-type menu, not an engine menu. `scan_pack.py` gains
  `--scan-types` (gates the binary engines by their manifest `scan_types`; `all`/omitted =
  every domain, i.e. prior behavior); `fleet_scan.py` passes it through per repo. `SCA` (OSV)
  and Claude-review SAST are gated by the skill, not the Scan Pack. Procedure adds a Step 2
  "Scan types" question (engines→3, mode→4). Engine *selection within* a chosen type stays
  automatic (pinned engine, else Claude-review fallback for SAST).
- **v2.1.1 (2026-06-27)** — **Deterministic engine preflight.** `scan_pack.py --preflight`
  (+ `--json`) reports engine availability via the scanner's own local-bin→PATH
  resolution and prints an `ACTION:` line when engines are missing; Procedure step 2
  runs it as the engine check, so the install offer is driven by a command result.
- **v2.1 (2026-06-26)** — **Scan Pack (SC0) + fleet scanning (SC1) + engine
  provisioning.** Adds `scan_pack.py` (domain auto-detect + pinned-engine router,
  graceful skip of uninstalled engines, local-bin→PATH resolution) and
  `scan_pack.json` (pinned Trivy/Gitleaks/semgrep + install metadata).
  `build_sarif.py` generalizes the semgrep merge into repeatable
  `--merge-sarif ENGINE=PATH` (any native-SARIF engine), stamps each engine's
  `scan_type`, and **redacts secret-engine values at the write boundary**.
  `install_engines.sh` provisions the pinned engines into `scan_pack/bin/`
  (verified against upstream checksums; semgrep via an isolated venv).
  `fleet_scan.py` runs the Scan Pack across many repos (org/root/list) →
  per-repo SARIF + `batch_summary.json`, with concurrency + cost caps.
  Engine selection is automatic by domain (no per-run menu); list-only vs push
  unchanged. Claude review stays a SAST engine and the fallback for any
  uninstalled domain.
- **v2.0 (2026-06-16)** — **SARIF-native rewrite.** Emits standard SARIF 2.1.0
  (Torana profile) via `build_sarif.py` and pushes with `torana ingest sarif`,
  replacing the proprietary scan envelope + `build_envelope.py` +
  `ingest scan-results`. Findings link to a source-neutral repository id and
  converge with the asset-inventory skill and VCS sync. Adds optional
  `semgrep --sarif` merge. Governance moved entirely to `torana-asset-inventory`
  (no more `vm-assets.yaml` requirement here).
- **v1.0 (2026-05-24)** — Initial standalone release (proprietary envelope).
