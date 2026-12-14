# torana-skills — the customer artifact repo

**Everything under `plugins/` is GENERATED. Do not edit it here.**

This repo is what customers clone when they run:

```
/plugin marketplace add Torana-Inc/torana-skills
/plugin install torana@torana-skills
```

It holds the published artifact and the customer-facing README. It holds no build
tooling, because the same skills also ship as zips and the two packagers must not drift.

## Where the work happens

| Task | Where |
|---|---|
| Change a skill | `pantheon-cli/skills/<skill>/` |
| Change **which** skills ship | `audience:` in `pantheon-cli/skills-config.yaml` |
| Change what gets excluded from the package | `pantheon-cli/scripts/skill_packaging.py` |
| Build the plugin tree into this repo | `make -C pantheon-cli customer-plugin` |
| Build + commit + push this repo | `pantheon-deploy/scripts/publish-customer-skills.sh` |
| The release process | `pantheon-cli/docs/CUSTOMER_PLUGIN.md` |

A fix applied directly to `plugins/` is lost on the next build **and** invisible to every
other consumer of that skill — the Desktop zips, our dev boxes, the dogfood VM.

## What lives here, by hand

- `.claude-plugin/marketplace.json` — the marketplace manifest
- `plugins/torana/.claude-plugin/plugin.json` — plugin identity and **version**.
  Customers receive an update only when this version changes.
- `README.md` — the customer's install and first-run guide
- `LICENSE`
- `actions/` — the GitHub Actions: `scan` and `remediate` (the fix-PR lane,
  FIX_PR_SPEC.md § 3.4.9; tests: `python3 -m unittest discover -s actions/remediate/tests`,
  lint: `actions/remediate/tests/lint_action.py`, which also pins the workflow below).
  `remediate/vet_guard.py` holds the review lane's guards (EM D-23 S3).
- `.github/workflows/remediate.yml` — the reusable four-job workflow for the remediate lane (EM D-23 S3).
- `.github/workflows/judge.yml` — the reusable three-job workflow that judges a fix PR's unclear red check (EM D-23 S2
  lane B); the same lint pins it (its uses name the same ref as remediate.yml's).
  Every `uses: Torana-Inc/torana-skills/actions/remediate@…` in it names the SAME ref, the release it ships in. Both *read* the generated
  `plugins/torana/skills/torana-scan/references/`, so a scan fix belongs in
  `pantheon-cli` and reaches the Action only after `make -C pantheon-cli customer-plugin`.
- `scanner/` — the headless/cron path for customers not using GitHub Actions
  (`install.sh`, `torana-scan.sh`, the conf example, `systemd/`). Same rule: it installs
  the generated `references/`, so fix `pantheon-cli` and rebuild.

⛔ Both of those run the GENERATED `references/`, which is the trap: a fix committed to
`pantheon-cli` is **not live for any customer** until `make -C pantheon-cli
customer-plugin` regenerates `plugins/` here. Measured 2026-10-04 — `--scan-scope full`
sat in `pantheon-cli` while the scanner installed a copy without it, which would have
retired nothing on every nightly run while reporting success.

## This repo is public

It stays public (decided 2026-12-14). Anyone can read every file, on every pushed branch, and inside the bundled
wheels; forks and caches keep copies that cannot be recalled. So:

- A push to any branch is a publication. Build and review locally first.
- Nothing that names a customer, and nothing internal, comments included. The build's leak check refuses what it knows;
  you are still the reviewer.
