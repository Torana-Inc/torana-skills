# Integrations — Torana Platform

Torana integrations connect the platform to external tools and pull security,
development, and operational data into the Torana datalake via scheduled or
on-demand sync.

---


## Core Concepts

### What Is an Integration?

A persistent, tenant-scoped configuration that tells Torana how to connect to an
external service and what data to collect. Every integration has four building blocks:

| Building Block | Description |
|---|---|
| **Provider** | The external system (e.g., `github`, `jira`, `wiz`) |
| **Credentials** | Secrets required to authenticate — API tokens, client IDs/secrets, etc. |
| **Data Sources** | The specific types of data the provider can supply |
| **Sync Config** | How often to sync, batch size, rate limits, incremental vs full |

### Known Providers

| Provider | Type | Auth |
|---|---|---|
| GitHub | `vcs` | Personal Access Token |
| GitLab | `vcs` | Personal Access Token |
| Jira | `project_management` | Email + API Token + URL |
| Slack | `communication` | Bot OAuth Token |
| Wiz | `security_scanner` | Client ID + Secret |
| Snyk | `code_scanner` | API Token |
| AWS Security Hub | `cloud_provider` | Access Key + Secret Key |
| Azure | `cloud_provider` | Client ID + Secret + Tenant ID |
| GCP | `cloud_provider` | Service Account JSON |
| Okta | `identity_provider` | API Token + Domain |
| CrowdStrike | `security_scanner` | Client ID + Secret |

Discover all providers and their exact required fields:

```bash
"$TORANA" integrations providers
"$TORANA" integrations provider get github
```

### States

| Field | Values | Meaning |
|---|---|---|
| `status` | `active`, `inactive`, `error`, `configuring` | Overall lifecycle |
| `is_active` | true/false | User intent: running or paused |
| `auth_success` | true/false/null | Last credential test (`null` = never tested). ⛔ **Never self-updates** — see "Re-checking authentication" below |
| `last_connection_test` | ISO timestamp / null | When `auth_success` was last tested (test-auth, activate, or an update carrying config). Read it before trusting an old `false` |
| `health_status` | `healthy`, `degraded`, `unhealthy` | Computed from sync performance |
| `last_sync_status` | `completed`, `failed`, `started` | Most recent sync result |

**Combined state interpretation:**

| is_active | auth_success | Meaning | Action |
|---|---|---|---|
| true | true | Healthy | Monitor |
| true | false | Running but creds broken | Fix access, then `integration <id> test-auth` |
| false | true | Paused, creds valid | Activate when ready |
| false | false | Paused + creds broken | Fix access, `test-auth` to confirm, then activate |

⚠️ **A `false` here may be STALE.** It reflects the last *explicit* test, not current
reality — so an integration whose access was fixed hours ago still reads `false`. Confirm
with `test-auth` before telling anyone their credentials are broken.

---

## Discovering Commands

Use plural to list, then singular + `--help` to discover instance commands:

```bash
"$TORANA" integrations list             # get IDs
"$TORANA" integration <id> --help       # see all commands for that integration
"$TORANA" integrations --help
```

## Typical Workflows

### Discover what's available

```bash
"$TORANA" integrations providers
"$TORANA" integrations provider get github
"$TORANA" integrations types
"$TORANA" integrations semantic --q "vulnerability scanner"
```

### List existing integrations

```bash
"$TORANA" integrations list
"$TORANA" integrations list --format json
```

#### ⛔ `STATE` and `HEALTH` answer DIFFERENT questions

`STATE` is the lifecycle — `active` / `paused`. `HEALTH` is whether the last sync
actually collected everything.

`HEALTH` is printed EXACTLY as the server sends it, literally including
`healthy` (one computation, F-integration-health-1, copied outward) — the
list, the single-read and `/health` all agree on it, and the table never
relabels or blanks it. ⚠️ Unlike `MANAGED BY`, a blank here would mean "not
reported", the exact ambiguity this column exists to remove.

HEALTH comes from the integration's STORED sync state (`sync_state`, the worst selected data
source, from its latest FINISHED run). A run in flight never changes it, so a failing source
stays `failing` while it retries.

| HEALTH | `sync_state` | Means | What the customer does |
|---|---|---|---|
| `healthy` | `healthy` / `empty_at_source` | Last sync worked; an `empty_at_source` source has simply never had data (neutral, not a problem) | nothing |
| `degraded` | `went_quiet` | Last sync worked but returned NOTHING from a source that delivered before ("stopped sending data") | follow the `Fix:` line — usually credentials or a stopped replay |
| `failing` | `failed` / `partial` / `interrupted` | Last sync failed, could not read every scope unit, or was cut off | follow the `Fix:` and `Who fixes it:` lines |
| `unknown` | `not_run_yet` / none stored | No sync has finished (or no state is stored yet) | nothing to act on yet — not the same as healthy |

⛔ `degraded` is a word of its own: never call it failing, and never call it healthy.

#### WHY it is `failing` or `degraded`: `verdict` and `sources` (quote them, never paraphrase)

Under the table, `integrations list` prints a `WHY <name> IS FAILING` (or `IS DEGRADED`) block for every
integration with a gap, and `integration <ID> get` prints `WHY HEALTH IS …`. Each gap
is one data source, worst first, with the server's own sentences:

```
WHY HEALTH IS FAILING
  ! dependabot_alerts (partial)
      4 of 5 repositories could not be read for Dependabot alerts: the token does not cover them (nodejs-goof, pygoat, base, service).
      Fix: Edit the token: add these repositories, or choose All repositories, with Dependabot alerts: Read.
      Who fixes it: The token's owner edits the token; if the organization requires approval, an organization owner approves it.
      Missing permissions: Dependabot alerts: Read
```

`--json` carries the same data: `verdict` {reason, fix, fix_owner, fix_owner_codes,
missing_permissions} and `sources` [{data_source, status, state, verdict}], with null and []
when clean, plus `sync_state` and `sync_state_since`. Every failure class carries a `Fix:` and
a `Who fixes it:` line; `fix_owner_codes` is one of `customer_cloud_admin`, `source_admin`,
`integration_owner`, `torana`, `none_retries` ("No one; the next sync retries."), or a
provider's own code such as GitHub's `token_owner`. Each run (`integration <ID> runs`, the sync overview's `per_data_source`)
carries its own `verdict`, plus `scope_outcomes.units[]` with one row per repository
(`reason`, `fix`, `fix_owner`, `missing_permission`, `reason_code`). For Dependabot,
`state` is one of `alerts_off` / `unreadable` / `no_dependency_graph` / `on_no_alerts` /
`on_with_alerts`.

⛔ **A GitHub `partial` is not "some data is late".** Any repo GitHub refused (token
selection or permission) or could not serve (Dependabot alerts off, dependency graph
off) makes the run `partial` and names the repos. Tell the user the `Fix:` line and
the `Who fixes it:` line exactly as printed. "Synced, 0 records" never means
"clean" when a verdict is present. `etl live-status` prints the same block under
its table.

#### Freshness: DATA AS OF / Data last seen (when the SOURCE last confirmed data)

`LAST SYNC` is when Torana last ASKED; `DATA AS OF` (on `integrations list`) is when a source last
ANSWERED with data: the `last_seen` it stamped on the rows it wrote. ⛔ A sync that runs and brings
nothing moves `LAST SYNC`, never `DATA AS OF`, so a source that went quiet three weeks ago reads
three weeks old here even though it "synced" today. `~` in front of the date (and `from_history` in
`--json`'s `data_last_seen_source`) means it was derived from run history before any run recorded
one; `recorded` means a run recorded it. `never` = no source has confirmed data.

```bash
"$TORANA" integrations list                         # DATA AS OF column
"$TORANA" integration <IID> sync latest             # + per-source DATA LAST SEEN / LAST CLEAN RUN / FAILING SINCE
"$TORANA" integration <IID> sync latest --json      # `freshness`: one entry per source
```

`LAST CLEAN RUN` is the newest run that finished clean, which is NOT "the data is current": a clean
run that brought nothing is still a clean run. Quote DATA AS OF when asked how fresh the data is.

#### The sync overview (per data source): `sync_state` and `is_syncing`

```bash
"$TORANA" etl admin sync-overview --format json        # this tenant
```

Each `per_data_source` entry carries `sync_state` (the stored word above), `is_syncing`
(a run is in flight; never a state) and `data_last_seen_at` / `data_last_seen_source`. `failing_sources` lists the sources whose state is
`failed` / `partial` / `interrupted` / `went_quiet`; an `empty_at_source` source is never in it.

`AUTH` is a SEPARATE field (`auth_success`), never folded into `HEALTH`: a
credential failure needs a different fix (re-authenticate) than a sync failure.
`ok` when the last test passed, `failed` when it was rejected, blank when never
tested. `AUTH TESTED` is when that test ran (`last_connection_test`). **An
integration can be `active` and `failing` (or `failing` AND `AUTH failed`) at
the same time**, and that combination is the one worth acting on.

`CHECKED` dates the `HEALTH` verdict (blank = never checked). `REACHABLE` is
the LEGACY startup connectivity probe, a different and older question — it is
legitimately `unhealthy` for an integration that is syncing fine, so never
read it as the integration's health.

⚠️ **Never read `active` as "healthy".** Until 2026-09-08 the API mapped a
`partial` sync to `completed`, so a GCP integration whose service account was
denied on 7 of its 18 data sources reported a clean success on every surface —
the reason existed only in the logs. If a user asks "why is this column/widget
empty?", check `HEALTH` before assuming the data is genuinely absent.

`--format json` keeps the raw `health` field (`healthy` / `degraded` / `failing` / `unknown`)
on EVERY row — the table's blank-when-healthy convention is text/table
rendering only, never lost from the machine-readable form.

**`CHECKED`** dates the `HEALTH` verdict (blank = never checked) — without it a
reader could not tell a check from an hour ago from one from last week.

**`REACHABLE`** is a DIFFERENT, older question: the startup connectivity probe
from the last service restart, not ongoing health. ⛔ It is legitimately
`unhealthy` for an integration that is syncing fine — never read it as the
integration's health, and never fold it into `HEALTH`.

**Then get the per-source detail** — which sources were skipped, on which
project, and why:

```bash
"$TORANA" integration <ID> runs        # PROJECT / STATUS / REASON per scope unit
"$TORANA" integration <ID> scope       # what it is scoped to read, + dormant sources
"$TORANA" integration <ID> etl-health  # success rate, partial count, last failure
```

### Create an integration

Always check provider requirements first:

```bash
# 1. See what fields the provider needs
"$TORANA" integrations provider get github

# 2. Create from a file (name, provider, description, config)
"$TORANA" integrations create --file github-integration.yaml

# Sync only some data sources (omit the option to sync every syncable source)
"$TORANA" integrations create --file github-integration.yaml --enabled-data-sources repositories,users
```

### Data-source selection — which sources an integration syncs

`--enabled-data-sources` is the customer's selection, and it is honoured end to end:
the scheduler registers only selected sources, run-now on a deselected source is
refused (HTTP 409), and the runner skips it on any other path (a `skipped` run with
stop_reason `data_source_not_selected`).

```bash
"$TORANA" integration <integration-id> patch --enabled-data-sources users,groups   # replace the selection
"$TORANA" integration <integration-id> get                                         # shows the selection
```

⚠️ It must be a NON-EMPTY subset of the provider's syncable sources (those with a
mapping). An empty list or an unsyncable name gets HTTP 400 naming the offenders.
`patch` REPLACES the whole list; to add or drop ONE source use `enable`/`disable`
(below), which edit this same selection. To change one GCP project's sources instead,
add `--project`.

### Activate an integration

```bash
"$TORANA" integration <integration-id> activate
```

### Re-checking authentication (after access is fixed OUTSIDE Torana)

```bash
"$TORANA" integration <integration-id> test-auth
```

**Use this whenever an access problem was fixed somewhere other than Torana** — a cloud
IAM grant landed, a token was re-issued, a firewall opened, a scope was added.

⛔ **`auth_success` has NO background writer.** There is no cron job, and the ETL sync
never touches the field. So after the customer fixes access, syncs quietly start
returning data while the integration still reports `auth_success: false` — two surfaces
disagreeing about the same integration, indefinitely, until someone runs this command.

`test-auth` re-runs the provider's live probe and writes **only** the auth flag (plus the
connection timestamp). It never touches config, status, or `is_active`, so it is safe to
run at any time, on any integration, in any state. It prints the provider's real reason:

```
Authentication: FAIL  [X]
  403 Forbidden — identity lacks resourcemanager.projects.get
  auth_success is now: False
  tested at: 2026-10-21 09:15:02
```

The result then shows in `integrations list` under `AUTH` (`ok` / `failed`) and
`AUTH TESTED`.

**Why not the alternatives:**

| Instead of… | Why not |
|---|---|
| `integration <id> activate` | Also re-probes, but raises **400** when the probe fails, so it cannot record a negative verdict — and on success it also flips `status`/`is_active`. |
| `integration <id> update` | Only re-probes when the request carries a `config` block, and **re-sending config can destroy stored secrets** — clients read them back redacted (`"****ROBE"`) and the API persists config exactly as submitted. Use `update` only when the secret itself genuinely changed. |

⚠️ **Do not report "your credentials are broken" from a stored `auth_success: false`.**
Run `test-auth` first — the stored value may simply be stale.

### GitHub: what can the token READ? (token readiness)

```bash
"$TORANA" integration <integration-id> token-readiness            # exit 6 = something missing / unknown
"$TORANA" integration <integration-id> token-readiness --sample 10 --format json
```

⛔ **`auth_success: true` on a GitHub integration only means the token is valid.** A token with
no permissions passes it, and its syncs then "succeed" with 0 rows. Token readiness asks GitHub,
with the integration's own token, the same read each **selected** data source makes, on a sample
of the repositories the token lists (private ones first), and says per source:

| state | means | who fixes it |
|---|---|---|
| `✔ ready` | the read works on every repository checked | — |
| `✖ MISSING` | the token lacks the permission (named, e.g. `Dependabot alerts: Read`; the scope for a classic token), or a repo setting is off everywhere | `token_owner` / `repo_admin` |
| `◐ PARTIAL` | works on N of M repositories: the others are outside a fine-grained token's **selected repositories**, or have Dependabot alerts / the dependency graph turned off | `token_owner` and/or `repo_admin` |
| `? unknown` | GitHub errored or rate-limited; nothing is known to be missing | — |

`test-auth` runs the same check for a GitHub token and prints it under the PASS line, and creating
a GitHub integration runs it too (`token_readiness` in the create response). The last result is
kept: `token_scope` on `integrations list` / `integration <id> get` says what the token may read
(scopes for a classic token; for a fine-grained one GitHub reports nothing, so the note says what
the probe could read and whether it covers only selected repositories).
⛔ Print the server's `words`, `label` and `note` verbatim, never your own sentence. The
permissions each source needs are in the token field's description (`integrations providers`).

### Trigger a sync

```bash
# Sync every syncable data source (routine; each continues from its stored cursor)
"$TORANA" integration <integration-id> sync run

# One data source (repeat --source for several; `sync list-sources` names them)
"$TORANA" integration <integration-id> sync run --source <source>

# Re-pull from a point in time (recovery); --mode backfill needs --from-timestamp
"$TORANA" integration <integration-id> sync run --mode backfill --from-timestamp 2026-01-01T00:00:00Z
```

### Monitor health and sync history

⚠️ `sync-stats` and `sync-logs` NO LONGER EXIST (verified 2026-09-02 — both return
"No such command"). Use these:

```bash
"$TORANA" integration <integration-id> health           # auth/connection health
"$TORANA" integration <integration-id> etl-health       # run counts, success rate
"$TORANA" integration <integration-id> sync latest      # last sync, per data source
"$TORANA" integration <integration-id> runs             # run history
```

### Who writes a table? — `etl table-producers`

```bash
"$TORANA" etl table-producers vulnerabilities    # every writer that landed data in one sink table
"$TORANA" etl table-sync-status                  # the other direction: every table's newest status
```

One row per (writer, data source) whose completed runs wrote the table. `KIND` is
`integration`, `push_ingest` (sarif, manifests, a vulnerability PATCH; there is no
integration record to open) or `derived`. ⚠️ `UNRESOLVED RUNS` counts runs whose
destination could not be worked out at all, across the whole tenant: a non-zero value
means the list may be missing writers.

### Container registries: which builds stay LIVE — `image-release-tags`

A container finding is kept per IMAGE: one finding for each (image, vulnerability), open while a LIVE build of
the image carries it. A build is live when it is the newest, deployed in an environment, or carries a tag the
integration's release-tag pattern matches. States: `default` (semver-like tags), `custom`, `off` (no tag
keeps a build live). Read and preview need integrations:read; `set` needs integrations:update.

```bash
"$TORANA" integrations image-release-tags show <IID>                       # state, pattern, the managing Deployment
"$TORANA" integrations image-release-tags preview <IID> --pattern '^release-\d+$'   # dry run: digests made live /
                                                                           # no longer live, findings opened / closed
"$TORANA" integrations image-release-tags set <IID> --pattern '^release-\d+$'
"$TORANA" integrations image-release-tags set <IID> --default              # or --off
"$TORANA" vulnerability '<image finding id>' live-digests                  # a finding's live builds + "also in N older"
```

⛔ Preview before `set` and quote its four counts. A change of more than 500 digests and findings asks for
confirmation (`--yes` skips the question only after the person agreed). A Deployment-managed integration is saved
through its Deployment (deployment:update); `set` does that by itself. An invalid pattern is refused with the
platform's reason: quote it.


### Is it actually scheduled? — `schedule`

```bash
"$TORANA" integration <integration-id> schedule          # per data source: cadence, last run, NEXT RUN
```

⛔ **`NEXT RUN` is the scheduler's own answer, read from the leader.** `NOT SCHEDULED` means
the scheduler holds no job for that source, so it will never sync on its own: check the
integration is active, enabled and credentialed, and report it if it is. A time ending in
`?` (`due … ?`) means the scheduler's job list could not be read, so the time is only when
the source is DUE by its cron. Treat it as unknown, not as confirmed. `not selected`
means the customer deselected that source (see "Data-source selection"): it is
unscheduled ON PURPOSE, so do not report it as a fault.

**Every source `NOT SCHEDULED` and the integration otherwise healthy?** It may be stored
with `is_enabled=false`. Check `integration <id> get` (`is_enabled`). That flag is what the
scheduler and tenant reachability read, and `patch --paused false` does NOT set it (that
command changes only the tenant-facing `status`). Ask your Torana contact to flip it: tenant accounts cannot, because the commands are limited to platform operators.

Once it is flipped, confirm with
`integration <id> schedule`, which should now show a `NEXT RUN` per selected source.

⛔ **`Partial:` in `etl-health` is NOT a failure.** It means the run collected real data
but did not read every scope unit — e.g. one GCP project denied while others succeeded.
It needs a different response from `Failed:` (fix that project's IAM binding vs.
investigate a broken sync), which is why the two are counted separately.

### The sync ran, so why is the column empty? — ETL raw capture

⭐ **This answers a question nothing else can: what the vendor ACTUALLY sent, and where each
record landed.** `etl-health` says a run succeeded; capture shows the records that run
received and which datalake columns each one wrote. A field the vendor never sent and a
field the mapping silently dropped look identical everywhere else.

⚠️ **Top-level `etl`, NOT under `integrations`** — `"$TORANA" integrations etl capture` is
*No such command*.

```bash
"$TORANA" etl capture status             # is capture on? how many runs, how much on disk
"$TORANA" etl capture runs               # captured runs, newest first
"$TORANA" etl capture records <run-id>   # the raw records that run received
"$TORANA" etl capture lineage <rec-id>   # ⭐ what ONE raw record became in the datalake
"$TORANA" etl capture schema <rec-id>    # that record rendered against its declared schema
"$TORANA" etl capture sweep              # apply retention + size limits now
```

⛔ **`status` tells you whether payloads are MASKED.** Unmasked capture puts raw vendor PII
on disk. Read that line before quoting anything from `records`, and never paste captured
payloads into a ticket without checking it.

⚠️ It is **capped and retained** (per-run record cap, days + MB ceiling) precisely so the
scan stays affordable — so an old run may legitimately hold nothing. `runs` shows what is
still on disk; absence there is not evidence the sync received nothing.

⛔ **This is the DLQ's sibling, not its replacement.** The DLQ holds records that FAILED;
capture holds every record that ARRIVED, including the ones that mapped to nothing. A
column empty with zero DLQ entries is exactly the case capture exists for.

### Multi-container scope — a provider that reads N projects/accounts

Some providers read **several independent containers** under one integration: GCP
projects, AWS accounts, Azure subscriptions. One integration, one credential, N scope
units.

```bash
"$TORANA" integration <integration-id> scope           # what it reads, and what it collects per unit
"$TORANA" integration <integration-id> gcp-projects    # which projects the credential CAN see
```

`scope` shows each project plus its data-source selection. **Three states, and they mean
different things:**

| Shown | Means |
|---|---|
| `data sources: all (17)  (no per-project selection set)` | default — every syncable source |
| `data sources: 2 selected — …` | deliberately narrowed for this project |
| `data sources: NONE — nothing is collected from this project` | deliberately parked |

⛔ **"all" and "NONE" are different configs, not two spellings of empty.** An absent
selection means *sync everything*; an empty one means *sync nothing*. Never "helpfully"
normalise one into the other.

#### Reading a multi-project sync

`sync latest` and `runs` print **one row per (data source × project)** when the
integration is scoped:

```
DATA SOURCE       PROJECT              STATUS   RECORDS  REASON
storage_buckets   my-project-dev     skipped  0        permission denied — …
storage_buckets   my-project           success  4
cloud_assets      —                    success  1484
```

- Every column belongs to **exactly one project** — the records are that project's, not
  a run total.
- `—` in PROJECT means the source is **org-scoped** (GCP `cloud_assets`, `scc_findings`
  read the whole organisation in one call) or the run predates per-project attribution.
  It does **not** mean the project is unknown-because-broken.
- `partial` at the run level means *some* units were read. Look at the per-project rows
  to see which.

#### ⚠️ Two GCP 403s that look identical and are not

```
permission denied — the service account has no access to this project
    -> grant read access ON THAT PROJECT

billing project not usable — needs roles/serviceusage.serviceUsageConsumer on <X>
    -> a DIFFERENT project (the billing/quota project) and a DIFFERENT role
```

⛔ The second is **not** fixed by granting read access on the project in the error. Every
call carries `x-goog-user-project`; the caller must be able to *use* that billing
project. Read the reason text, not just the status.

### Business context — environment, owner, team, criticality, customer data

Every source fills these asset columns by ONE rule: the resource's own value first, then
what the source declares for everything it reads, then **nothing**. Torana never guesses
one, so an empty column means "not stated", not "production" or "no customer data".
`assets.governance_source` names the layer that supplied them.

| Source | Resource's own value | Source-wide declaration |
|---|---|---|
| Kubernetes | the object's labels | the Deployment (env label, owner, team, criticality, customer data) |
| AWS | the resource's tags: `Environment`, `Owner`, `Team`, `Criticality`, `DataClassification` / `CustomerData` | the AWS integration's `environment`, `owner`, `team`, `criticality`, `has_customer_data` |

AWS details:

- Tags are read for Lambda functions, ECS services, EKS clusters, load balancers and API
  Gateway APIs (a route takes its API's tags).
- `governance_source` is `aws_tags` (a tag supplied at least one value), `aws_integration`
  (only the declaration did) or `aws_unset` (AWS was read and stated none). When a tag read
  fails (denied or throttled) the resource states nothing and keeps its stored values.
- Tag names are matched without case. If your estate uses other names, set
  `environment_tag`, `owner_tag`, `team_tag`, `criticality_tag` or `customer_data_tag`
  (comma-separate alternatives).
- Criticality is one of `low`, `medium`, `high`, `critical`. Customer data reads
  yes/true or a classification such as `confidential`, `pii`, `customer-data` as **yes**,
  and no/false or `public` as **no**. Anything else — `internal` included — stays empty.
- `not declared` in a select leaves that value empty. The environment is never taken from
  the account alias: an alias such as `acme-prod-use1` is a naming convention, not a
  declaration.
- A source can clear a value it set (an AWS tag removed); another source's empty value
  never erases it, and a source that states nothing never takes a resource over.

Setting the AWS declaration — send only the fields you are changing; the rest of the
config is kept:

```bash
# aws-context.json → {"config": {"owner": "platform-team", "criticality": "high",
#                                "has_customer_data": "yes"}}
"$TORANA" integration <integration-id> update --file aws-context.json
```

The settings screen shows the same fields.

### Update credentials (or any config field)

There is no `--config` flag: put the fields you are changing in a file and pass `--file`.
The update MERGES — a field you leave out keeps its stored value, and a masked secret
copied from `get` (`****MEX5`) is ignored rather than written — so send only what changes:

```bash
# token.json → {"config": {"access_token": "ghp_NEWTOKEN"}}
"$TORANA" integration <integration-id> update --file token.json
```

An explicit empty string IS written (that is how an optional field is cleared).

### Recipient groups — where a playbook's declared notify / ticket actions deliver

A declared playbook action (workflows.md § "Declared actions") names a recipient GROUP such as `platform-oncall`,
never a channel. Each group is mapped once, under a Slack or Jira integration, to ONE Slack channel ID (`C…`/`G…`,
never a name) or ONE Jira project + issue type. A workspace-scoped mapping wins over the tenant-wide one. Pausing
an integration's SYNC does not silence notifications; deleting the integration does (`integration_deleted`).

```bash
# Slack: the bot token also needs the chat:write scope to post
"$TORANA" integration <SLACK_IID> notification-targets create --group-key platform-oncall \
    --slack-channel-id C0123ABCD --description "Platform on-call channel"
# Jira: project key + issue type (default Task)
"$TORANA" integration <JIRA_IID> notification-targets create --group-key sec-tickets \
    --jira-project-key SEC --jira-issue-type Bug --description "Security backlog"
"$TORANA" integration <IID> notification-targets list
"$TORANA" integration <IID> notification-targets update <TARGET_ID> --slack-channel-id C0NEWCHAN1
"$TORANA" integration <IID> notification-targets test <TARGET_ID>     # Slack: posts a test message; Jira: checks only
"$TORANA" integration <IID> notification-targets delete <TARGET_ID> --yes
# Where does a group go? (tenant-wide, so under the plural group)
"$TORANA" integrations notification-targets resolve --group platform-oncall --provider slack [--workspace-id <WS>]
```

- `resolve` exits 3 with `unresolved_group` (nothing maps the group) and 6 with `integration_deleted`.
- `test` prints `✗ failed: credential_scope_missing — the Slack token lacks the scope chat:write` when the bot
  cannot post: add the scope in Slack, reinstall the app, then update the integration's `access_token`.
- Who may run it: list / resolve need `integrations:read`; create / update / delete / test need
  `integrations:update`. Tenant users with those permissions; another tenant's integration is a 404.

### GitHub App installations and related repositories

```bash
"$TORANA" integrations github-app installations       # this tenant's App installations: account, repos, suspended, LIVE
"$TORANA" webhooks deliveries list --provider github --since-hours 24   # inbound GitHub webhooks: outcome, PR, REMEDIATION
"$TORANA" integration <IID> related-repos list
"$TORANA" integration <IID> related-repos add --subject repo:github.com/acme/api \
    --target repo:github.com/acme/deploy --description "deploy's base-image lock builds api's image"
"$TORANA" integration <IID> related-repos remove <RELATED_ID> --yes
```

- An organisation missing from `installations` never installed the App through `github-app-install-url`; CI
  scans and platform-opened PRs from it are refused.
- `installations` reads SUSPENDED and REPOS from GitHub when you run it. `LIVE False` means GitHub could not be
  asked, so those two columns are Torana's last record (webhook-fed), not GitHub's answer. A repository change saved
  on GitHub's own App settings page reaches Torana only by the `installation_repositories` webhook.
- `webhooks deliveries list` shows every inbound webhook, including rejected and unmapped ones. REMEDIATION is the
  remediation a delivery advanced or created (empty when it matched none, e.g. a fork PR or `no_match`).
- ⛔ The install binds only after GitHub proves the installing user can see the installation (B21). That needs the
  App's "Request user authorization (OAuth) during installation" ON, its Callback URL at Torana's
  `/api/v1/integrations/github/app/callback`, and `GITHUB_APP_CLIENT_ID` + `GITHUB_APP_CLIENT_SECRET` set. A refused
  install names its reason and fix on the page (`install_pending_org_approval`, `oauth_not_configured`,
  `oauth_not_enabled_on_app`, `oauth_code_invalid`, `installation_ownership_unverified`,
  `installation_not_owned_by_user`, `account_bound_to_another_tenant`); the full list is in
  `torana integrations github-app-install-url --help`.
- A **related repository** lets a fix-PR propose run for the subject get a read-only, one-repository token to
  check out the target (see detection.md § Remediation plans). Add/remove need `remediation_plan:create` (tenant
  admin; `integrations:*` is not enough) and are refused to a CI token. 409 `already_related` on a duplicate; the
  description is required. A removal applies to the next mint.

### Webhook deliveries: did GitHub's webhook reach Torana, and why was it refused?

```bash
"$TORANA" integration <IID> webhook-deliveries list --since-hours 24      # this integration's deliveries
"$TORANA" webhooks deliveries list --outcome rejected                       # the whole tenant
```

- After the table, `list` prints the deliveries Torana could NOT attribute to an integration that name this
  tenant's installation or BYO App: **rejected** (the signature did not match the webhook secret, the usual
  cause of "my webhooks do nothing") and **unmapped** (no integration is bound to that installation). Verified ones
  first; then an **UNVERIFIED** group (the signature failed, so the claim to be yours is not proven: anyone can
  send one), newest 50 each with how many more. Each row carries the server's `reason`: quote it, don't
  paraphrase. `--no-unattributed` hides them; `--format json` has them under `unattributed`.
- Rows recorded before migration 040 carry no installation or App id and cannot be attributed.

### Enable / disable a data source

⚠️ The source is a POSITIONAL argument — there is no `--data-source` flag.

```bash
"$TORANA" integration <integration-id> disable teams            # any provider
"$TORANA" integration <integration-id> enable  teams
"$TORANA" integration <integration-id> schedule                 # shows "not selected"
```

Without `--project` these edit the integration's **data-source selection** (the same
list `patch --enabled-data-sources` replaces), for **every provider**. A deselected
source is dropped by the scheduler, refused by run-now (409), and skipped by the
runner. ⭐ **It stops counting against integration HEALTH and AI Home's "How this app
is running" tile.** That is the point: a source the customer cannot or will not grant
reads as their choice, not as a failure. A name with no backend mapping is rejected
with the valid list. Disabling the LAST selected source is refused, so pause the
integration instead.

**GCP only — per project:**

```bash
"$TORANA" integration <integration-id> disable cloud_sql_instances --project my-project
"$TORANA" integration <integration-id> enable  cloud_sql_instances --project my-project
"$TORANA" integration <integration-id> scope          # each project's source list
```

`--project` narrows only that project's `scope_data_sources` and leaves the selection
alone. That project's run records the source as `excluded`, which does not mark the
integration degraded.

⛔ **Org-scoped GCP sources (`cloud_assets`, `scc_findings`) IGNORE the per-project
list.** `disable cloud_assets --project …` changes nothing. Their extractor checks
`org_id` before reading any project list, so they keep running and keep failing. Use
plain `disable` for them.

⚠️ `enable` without `--project` names any GCP project whose own list still leaves the
source out, with the `--project` command that adds it there. It never widens a
project's list silently, because that project may have been narrowed on purpose.

⛔ **DISABLING DOES NOT DELETE WHAT WAS ALREADY COLLECTED.** Rows stay attributed
to the integration and simply stop being refreshed, so `last_seen` freezes while
the estate moves on — and a stale row that still LOOKS current is worse than a
missing one. **Check what the source holds before disabling it:**

```bash
"$TORANA" integrations data <integration-id>     # rows per data source
```

There is no per-data-source purge yet. Disabling a source that holds rows is therefore safe only when you
accept that those rows go stale in place.

### Reset a stuck sync

⚠️ `reset --sync-id` NO LONGER EXISTS. Cursors are reset per data source:

```bash
"$TORANA" integration <integration-id> cursor list                       # where each resumes
"$TORANA" integration <integration-id> cursor reset                      # ALL data sources
"$TORANA" integration <integration-id> cursor reset --data-source users  # just one
```

### Deactivate or delete

```bash
"$TORANA" integration <integration-id> deactivate   # preserves config, keeps data
"$TORANA" integration <integration-id> delete       # removes the integration AND its data
```

⛔ **`delete` removes the data too, and it is ASYNCHRONOUS.** The integration disappears
from every list immediately, but the datalake rows, graph nodes and edges it produced are
removed by a background job that takes roughly 20-40s (longer on a large estate). The
command returns 202 and tells you the cleanup was queued — it is *not* finished when the
command returns.

⚠️ **Do not tell a user their data is gone the moment `delete` returns.** Say the cleanup is
running, and check it:

```bash
"$TORANA" integration <integration-id> cleanup-status
```

⭐ **A 404 from `cleanup-status` is the SUCCESS case for a deleted integration.** The record
is removed only once its data has actually gone, so "no cleanup pending" means the cleanup
completed.

### Deletion cleanup — checking and retrying

```bash
"$TORANA" integration <integration-id> cleanup-status   # one integration
"$TORANA" integrations cleanup-status                   # everything still running/failed
"$TORANA" integrations cleanup-status --failed-only     # only what needs attention
"$TORANA" integration <integration-id> cleanup          # queue / retry
"$TORANA" integration <integration-id> cleanup --wait   # …and poll until it finishes
```

| `purge_state` | Meaning | What to tell the user |
|---|---|---|
| `pending` | queued, not started | Cleanup is queued; it runs shortly. |
| `purging` | running now | Cleanup is running. |
| `failed` | ⛔ gave up after `PURGE_MAX_ATTEMPTS` | **The integration is gone but its data is NOT.** Nothing else will remove it — retry with `cleanup`. |
| *(404 / absent)* | finished | Cleanup completed; the data is gone. |

⚠️ **`--wait` waits on the whole TENANT's refresh cycle**, not just this integration, so it
can block behind unrelated work. On timeout it exits 2 and the cleanup is **not** cancelled.

⚠️ **A deployment-managed integration returns 409 on `delete`.** Delete it from its
deployment instead — `torana deployment <id> delete` tears down the bound integration and
enqueues the same cleanup.

⚠️ **The same 409 refuses `integration <id> update` on a deployment's credential.** Rotate it from
the deployment (tenant user with `deployment:update`):

```bash
kubectl -n argocd create token argocd-application-controller --duration=24h | \
  "$TORANA" deployment <deployment-id> credentials rotate --access-token-stdin
"$TORANA" deployment <deployment-id> credentials rotate --file new-auth.json   # {"access_token": "…"} etc.
```

The new fields are merged over the stored ones and **tested before they are stored**: a credential that
fails the connection test is refused (exit 1, "nothing changed") and the old one keeps working. Identity
(`cluster_ref`, `env_label`) and governance fields are refused (governance: `deployment <id> update`).
Pass the secret by stdin or file only, never as an argument; the reply names the keys changed, never the secret.

### Data left behind by an OLD deletion (before cleanup existed)

Integrations deleted before deletion-cleanup shipped left all of their data behind, and
their record is gone — so there is no per-integration handle left to clean up with. Find and
remove that data from the data itself:

```bash
"$TORANA" integrations data --orphans                 # what is stranded, per integration
```

⭐ **`orphaned: 0` in `integrations data --orphans` is the number to check** after any
deletion — it is the direct evidence that nothing was stranded.

If orphaned rows remain, ask your Torana contact to run the platform-wide cleanup.

---

### Knowledge consent — may Atlas read this source?

Atlas builds knowledge from a source only with the **tenant's** consent, per source and scope:
`read_contents` (fetch beyond the synced metadata and index it with **no model**; a code host: clone, code index,
call graph) and `model_processing` (an AI model may read the source to write knowledge, e.g. a repository's skill; a
code host needs `read_contents` too). A repository with `read_contents` only is indexed and its skill waits
("Waiting for consent") until `model_processing` is granted. With `read_contents` only, STRUCTURED answers from the
index work (`torana atlas reachability`: verdict, certainty, file:line, symbol names; the API-diff call-site check),
while anything returning CODE TEXT (snapshot files and anchors, the code walker, exports, bundles) answers
`consent_missing` until `model_processing` is granted.
A pushed-data **type** (e.g. `sarif`) is a source too, off by default; it offers `model_processing` only.
⛔ Consent is the tenant's own decision: `get|sources|history|grant|revoke` need the `atlas:consent` permission and
a caller who belongs to the tenant; anyone else is refused (exit 4, `tenant_owned`). Never grant on someone's behalf
"to unblock"; ask the person who owns the decision. Writes are append-only rows; `history` shows who changed what.
`--text-version` is the consent text version the person accepted.

```bash
"$TORANA" integrations knowledge-consent sources                                  # every integration and pushed type, with offered scopes
"$TORANA" integrations knowledge-consent get <INTEGRATION_ID>
"$TORANA" integrations knowledge-consent grant <INTEGRATION_ID> --scope model_processing --text-version 1
"$TORANA" integrations knowledge-consent revoke <INTEGRATION_ID> --scope read_contents --text-version 1
"$TORANA" integrations knowledge-consent history <INTEGRATION_ID> [--scope read_contents]
"$TORANA" integrations knowledge-consent pushed get sarif                         # also: pushed grant|revoke|history TYPE
```

A scope the source does not offer answers 422; an unknown type or integration, 404.

## Troubleshooting

| Symptom | Likely Cause | Fix |
|---|---|---|
| `auth_success: false` after create | Wrong/expired credentials | Fix the credential/grant, then `integration <id> test-auth`. Only use `update` if the SECRET itself changed |
| `auth_success: false` but syncs return data | **Stale flag** — access was fixed externally and nothing re-checked it | `integration <id> test-auth` |
| Sync logs show `429` errors | Rate limit hit | `integration <id> update --file f.json` with `{"config": {"rate_limit_per_minute": 30}}` |
| Sync stuck in `started` for >15 min | Worker crashed | `integration <id> cursor reset` (⚠️ `reset --sync-id` no longer exists) |
| `records_read_from_source: 0` | Source not selected, or denied | `integration <id> scope` shows the selection AND dormant sources; `integration <id> runs` shows per-unit reasons |
| `health_status: unhealthy` but auth ok | Intermittent failures | `integration <id> runs` — read `REASON` / `error_message` (⚠️ `sync-logs` no longer exists) |
| Run status `partial` | **NOT a failure** — some scope units read, others not | `integration <id> runs` shows one row per project; read that project's `REASON` |
| One project 403s, others fine | Read-permission **or** billing-project permission — two different fixes | Read the REASON text: "no access to this project" vs "needs roles/serviceusage.serviceUsageConsumer on X" |
| 409 "duplicate integration" | Provider limit per tenant | Update existing instead of creating new |
| 409 "managed by deployment" on delete | Deployment-owned integration | Delete the deployment instead: `deployment <id> delete` |
| 409 "managed by deployment" on update (e.g. a token expired) | Deployment-owned integration | `deployment <id> credentials rotate --access-token-stdin` |
| Deleted an integration but its data is still there | Cleanup is still running, or it **failed** | `integration <id> cleanup-status`; if `failed`, `integration <id> cleanup` |
| `integrations data --orphans` shows orphaned rows | Deleted before cleanup existed, or a cleanup failed | Ask your Torana contact for the platform-wide cleanup |

---

## Best Practices

1. **Discover before creating** — always run `integrations provider get <provider>` to see exact required fields.
2. **Start with 1-2 data sources** — confirm they sync, then enable more.
3. **Use incremental syncs** for routine operations; full syncs only for initial setup or recovery.
4. **Deactivate instead of deleting** when the user may reconnect — it preserves the
   credentials and the collected data. ⚠️ `delete` now also removes the data the
   integration produced (asynchronously); it is not a reversible pause.
5. **Check `auth_success` after every credential update** — it's in the CLI response.
6. **Treat `auth_success` as a cached verdict, not live truth** — run `test-auth` to refresh
   it. Never re-send `config` just to re-trigger an auth check; that risks destroying stored
   secrets.
7. **Always run `--help` first** — flags evolve with CLI releases.

---

## Command Reference

```bash
"$TORANA" integrations --help
"$TORANA" integration --help
"$TORANA" integrations providers --help
```
