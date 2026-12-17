# Aliyun seed-pilot deployment

This directory installs a controlled integration endpoint, not a production
commercial ingress. Public traffic reaches Nginx TLS on 7443; Uvicorn listens
only on `127.0.0.1:8743`; PostgreSQL listens only on loopback. Formal customer
rollout still requires a domain, public-CA certificate, port 443, customer
onboarding evidence, and the applicable compliance review.

## Required host layout

- `/opt/feetforceplate/releases/<commit-sha>`: immutable application release;
- `/opt/feetforceplate/app`: symlink to the current release;
- `/etc/feetforceplate/seed.env`: service-user-owned mode `0600` secrets and
  settings; the installer creates it only when absent. Since 0.9.7 it may hold
  `FEETFORCEPLATE_ARCHIVE_NONVALID_FORCE_PLATE=1` (RAY-1042, off by default); the
  [cutover runbook](../../../docs/guides/seed-cutover-runbook.md#enabling-the-non-valid-raw-archive-ray-1153)
  has the steps to turn it on and off;
- `/etc/feetforceplate/tls`: Nginx-readable certificate and private key;
- `/var/lib/feetforceplate/objects`: service-user-owned mode `0700` objects;
- `/var/lib/feetforceplate/backups`: service-user-owned mode `0700` backups.

Create the dedicated system user with no interactive login, install PostgreSQL
and Nginx from the OS package manager, and ensure 5432 and 8743 are not admitted
by the cloud security group or host firewall. The schema is applied as the
PostgreSQL superuser over the Unix socket by `python -m
techflex_cloud_foundation.schema apply`, which pauses (exit 3) before the first
step that names a role the installer creates; application LOGIN roles are created
by `postgresql-role-grants.sql` using `psql` variables supplied outside shell
history. No application role is an owner, superuser, or `BYPASSRLS` role.

The migration plan keeps the order the old installer applied (hold and report-copy
migrations 0009 and 0010 before controlled identity recovery 0011). A successful
installer run does not itself establish the real incident hold or prove a
backup restore; record those as separate acceptance evidence.

The release is a foundation release: the archive carries `deploy/`, `scripts/` and
`tests/`, and `runtime/` pins the released wheel. See
[seed-cutover-runbook](../../../docs/guides/seed-cutover-runbook.md).

Since RAY-830 R5 the plan also applies `0018_subject_sync` (RAY-907: revisions
for every existing subject in creation order, revision triggers, name lookup
column, tag tables) and `0019_terminal_diagnostics` (RAY-802), each followed by
the backup-role grant; `backup.sh` records them in `metadata.json`
`schema_versions`. Both were FeetForcePlate 0017 and 0018. 0018 is additive but
not reversible by the installer, so take a backup and pass `run-restore-drill.sh`
before deploying it.

The host cannot reach github.com. `deploy-sales-inventory-release.sh` downloads
the foundation wheel on the operator machine, checks it against
`runtime/uv.lock`, and
uploads it with the archive; the installer re-checks the digest, seeds the
service user's uv cache from the uploaded wheel (`warm_foundation_wheel_cache.py`,
a loopback endpoint that serves only the locked URL, so a fresh host or a
foundation upgrade needs no prior cache), and proves the new release resolves
dependencies offline (`UV_OFFLINE=1`) before any migration. The seed and backup services run with `UV_OFFLINE=1`.

On a new Alibaba Cloud Linux host, run the reviewed prerequisite script once as
root. It is idempotent and deliberately does not stop or reconfigure the
existing 7443 process, so the later cutover remains reversible:

```bash
sudo bash deploy/aliyun/seed/host-prerequisites.sh \
  /home/rui/apps/feetforceplate-seed/tools/age-v1.3.1
```

The block below is the manual outline for a first install. `install-seed-release.sh`
supersedes it (lock check, offline runtime proof, schema runner, cutover) and is
what the deploy driver runs.

After reviewing paths and certificate names:

```bash
sudo ./deploy/aliyun/seed/install-layout.sh /tmp/ffp-release "$RELEASE_SHA"
sudo install -o root -g root -m 0644 deploy/aliyun/seed/feetforceplate-seed.service \
  /etc/systemd/system/feetforceplate-seed.service
sudo install -o root -g root -m 0644 deploy/aliyun/seed/nginx-feetforceplate-seed.conf \
  /etc/nginx/conf.d/feetforceplate-seed.conf
sudo nginx -t
sudo systemctl daemon-reload
sudo systemctl enable --now feetforceplate-seed.service nginx
```

Readiness returns only `postgres` and `object_store` states. Logs contain method,
URI, status, byte count, remote address and request ID; they exclude request
bodies and Authorization headers. Never put DSNs, passwords, activation codes,
private keys, raw identities, or full hardware serials in deployment evidence.

## Runtime venv ownership (RAY-1029)

`/var/lib/feetforceplate/runtime/venv` is the environment the API runs from, so
only the seed service start changes it. `run-seed.sh` sets
`FEETFORCEPLATE_VENV_SYNC=1`: `venv-python.sh` runs `uv sync --frozen --no-dev`
offline from the service uv cache and then writes the runtime lock's SHA-256 to
`.feetforceplate-runtime-lock.sha256` in the venv. Every other caller (the backup
and diagnostics purge services, the sales-inventory CLI) runs `venv-python.sh`
without it: the helper only checks that the recorded digest equals this release's
lock and refuses a stale or never-synced venv (exit 3, "restart
feetforceplate-seed") without syncing or installing anything. The installer
restarts the seed service and waits for it to be ready before it starts the
backup and the timers, so the record is current for them. Installer recovery
restores the previous application together with its own copy of the venv, whose
record (or, for a release before RAY-1029, whose helper that still syncs) matches
that application, so the restored timers keep working. A failed or partial sync
removes the record first, so consumers refuse rather than run on it.

`run-live-acceptance.sh` never touches the runtime venv: every Python step runs
from a private venv at `/var/lib/feetforceplate/acceptance/venv`, synced offline
from the same lock plus the `acceptance` group, and removed when the run ends,
whether it passed or failed. `FEETFORCEPLATE_ACCEPTANCE=1` is refused without
`FEETFORCEPLATE_VENV_SYNC=1`, and refused for the runtime venv path itself.

Before deploying, check that no host drop-in for `feetforceplate-seed.service`
(for example `10-locked-offline.conf`) replaces `ExecStart` with something other
than `run-seed.sh`: the service start must be what syncs and records the venv,
or every timer and CLI will refuse to run.

## Live acceptance tenants (RAY-1152)

Live acceptance runs against the deployed public entry point, so it creates its
own tenant (`Aliyun acceptance <8 hex>`) in the seed database. The script closes
that tenant before it exits. It uses `PATCH /v1/platform/tenants/{id}`
`CLOSE` with `reason_code` `live-acceptance-cleanup`. A closed tenant keeps its
row and can be restored, but no active test tenant accumulates.

- **On success**, the script closes the tenant after the restart, OSS and role
  checks, and before the backup and evidence copy. The redacted evidence then
  carries `"tenant_closed": true`. Closing logs in as the Platform owner again,
  so the run asks for the Platform owner password a second time near the end.
- **Right after the tenant is created**, before-restart writes a
  `pending-tenant.json` record next to the private state. It holds the tenant id
  and Platform login, no secrets, and only the service user can read it. The
  record is removed once the full private state takes over, or once the tenant
  is closed. While a record exists without private state, a normal run refuses
  to start (exit 2) until `--cleanup` has closed that tenant, so the record is
  never overwritten. The refusal names the open tenant's id (RAY-1159).
- **If before-restart fails** after the tenant is created, that Python phase
  logs in again with the password it already holds, closes the tenant, and
  re-raises the original error. Logging in again matters because rate-limit
  waits can outlast the 15-minute Platform token.
- **If a later step fails**, the exit trap runs one close, using the private
  state or the pending record. When that succeeds, the private state is
  discarded: a closed tenant cannot be resumed, so the next run starts again
  from before-restart. The script still exits with the original failure.
- **If the close itself fails**, the script exits nonzero, keeps the private
  state or the pending record, and the output names the tenant that is still
  open. Close it later with:

  ```bash
  sudo deploy/aliyun/seed/run-live-acceptance.sh --cleanup CA_CERT
  ```

  `--cleanup` closes only the tenant in the private state or the pending
  record. If the private state is unreadable but the pending record is not,
  it uses the pending record; if neither can be read, it says to close the
  `Aliyun acceptance` tenant manually. With neither file present, there is
  nothing to close.
- **A 409 counts as closed only when the Platform says so** (RAY-1159). The
  Platform exposes no tenant status, so the script reads the 409 message:
  `only an active or suspended tenant can be closed` means the tenant is
  already CLOSED and counts as success; `tenant status changed concurrently`
  is retried once; anything else is a failed close, and the state and pending
  record are kept for `--cleanup`.
- **One run at a time** (RAY-1159). A normal run and `--cleanup` both take an
  exclusive `flock` on `/var/lib/feetforceplate/acceptance/.run.lock` before
  they touch the venv, the state or a tenant. A second invocation exits 2 with
  "another run-live-acceptance.sh is running" and leaves the running one's
  venv, state and tenant alone. The lock needs `flock` (util-linux), is never
  taken through a symbolic link, and is not passed to the commands that run as
  the service user.

## Partial installation failures

Ship `install-seed-release.sh` together with its sibling `installer-recovery.sh`;
the normal deployment archive/wrapper includes both. Do not copy a standalone
installer to the host.

RAY-952 adds staged recovery of application/configuration/runtime and systemd
state. It accepts a systemd-managed Nginx listener on 7443, and refuses unmanaged
listeners before live changes. On failure it exits nonzero and retains root-only
`.seed-recovery.*` material under `/var/lib/feetforceplate`; failed restoration
requires the operator steps in the [cutover runbook](../../../docs/guides/seed-cutover-runbook.md#failure-recovery-ray-952-r1).
Forward SQL, role changes, new secrets, data and backup artifacts are never
automatically rolled back. Use exclusive installation access; a successful offline
fault-injection test is not host acceptance or permission to deploy.

## Diagnostic package purge and OSS backstop (RAY-927)

Carried from FeetForcePlate `e42c0aa` (PR #92). `0019_terminal_diagnostics` is applied
once, while `ops.terminal_diagnostics` is absent, and its grant lets the backup role
`SELECT` it. Packages are kept 30 days from upload (`expires_at`).

`feetforceplate-diagnostics-purge.timer` runs
`feetforceplate-diagnostics-purge.service` once a day (03:30 host time plus up
to 20 minutes; `Persistent=true` catches up a missed run after downtime). The
service runs as `feetforceplate` with `seed.env`, offline from the service uv
cache like the seed and backup services, and executes
`deploy/aliyun/seed/venv-python.sh -m techflex_cloud_foundation.server.terminal_diagnostics.purge`.
It deletes the content of every expired package and keeps the row as a tombstone
with `deleted_at`; an interrupted run is safe to repeat. Its stdout is only
`{"purged": <count>}`. It only verifies the runtime venv against the release's
lock and never syncs it (see "Runtime venv ownership" above), and on
failure a Python traceback that holds no DSN or credential but may name an object
key (which contains a tenant UUID), so read a failed run's journal before quoting
it in evidence. A start timeout of 30 minutes stops a hung run from blocking the
next day's. The purge's `DeleteObject` needs the OSS role grant below; one manual
run (below) after each first install proves it, as nothing alerts on a failed
nightly run. `install-seed-release.sh` installs both units, enables and starts the timer,
stops it while it replaces the shared runtime, and refuses to start while a purge
is running; `installer-recovery.sh` snapshots and restores both units like the
backup ones. To run it once by hand and read the result:

```bash
sudo systemctl start feetforceplate-diagnostics-purge.service
sudo journalctl -u feetforceplate-diagnostics-purge.service -n 5 --no-pager
systemctl list-timers feetforceplate-diagnostics-purge.timer --no-pager
```

### OSS role grant for `diagnostics/`

With `FEETFORCEPLATE_OBJECT_BACKEND=aliyun-oss` the service's ECS RAM role
needs, on `acs:oss:*:*:<bucket>/diagnostics/*` in addition to its existing
`tenants/*` grant:

- `oss:PutObject` for the upload;
- `oss:GetObject` for the immutable-put pre-check (`HeadObject`, which OSS
  authorizes as `GetObject`) and the support read;
- `oss:DeleteObject` for the purge.

No list action is needed; keep the actions to these three rather than a
wildcard.

Without this grant the upload fails with 500 `E-CLD-500` (OSS 403 `AccessDenied` on
`HeadObject`). The simplest form adds the prefix to the statement that already
grants these actions on `tenants/*`:

```json
{
  "Effect": "Allow",
  "Action": ["oss:PutObject", "oss:GetObject", "oss:DeleteObject"],
  "Resource": [
    "acs:oss:*:*:<bucket>/tenants/*",
    "acs:oss:*:*:<bucket>/diagnostics/*"
  ]
}
```

The diagnostics smoke (below) proves the upload and read; a manual purge run
proves the delete.

### OSS lifecycle backstop

The purge is the mechanism. With the OSS backend the bucket also carries a
lifecycle backstop for content the purge missed (for example while the timer
was broken):

- one rule, prefix `diagnostics/` only, current-version objects expire 31 days
  after last modification: not earlier than the 30-day retention, with a day of
  margin for time zones and clock skew;
- set by the operator in the Aliyun OSS console (bucket, Data Management,
  Lifecycle). Before saving, review every existing rule on the bucket: none may
  cover `diagnostics/` with a shorter current-version expiry (an empty-prefix
  whole-bucket rule counts; its noncurrent-version expiry is expected, see
  below) and the new rule must not cover any other prefix. On the integration
  bucket, which has a whole-bucket rule, the first save failed with
  `InvalidRequest` (ecCode `0014-00000084`); it saved only with "allow prefix
  overlap" (允许前缀重叠) on;
- record only the rule's description (prefix, action, days, the review of
  existing rules) in evidence; never an AccessKey, STS token or console
  credential. The rule itself needs no change to the ECS RAM role.

The integration bucket has versioning enabled. There a purge or expiry
`DeleteObject` only adds a delete marker and leaves the content as a noncurrent
version; the content is removed by a noncurrent-version rule. On the
integration bucket that is the existing whole-bucket rule: noncurrent versions
are deleted 3 days after becoming noncurrent and expired delete markers are
removed. So the `diagnostics/` rule sets current-version expiry only, and a
purged package's content stays recoverable for about 3 more days. A versioned
bucket without such a rule keeps purged content indefinitely.

With the filesystem backend there is no backstop; the purge alone deletes content
under `/var/lib/feetforceplate/objects/diagnostics/`.

### Diagnostics TLS smoke and a support identity

`scripts/run_ray802_diagnostics_smoke.py` is the real-TLS smoke of the diagnostic
routes (upload and replay, a conflicting replay, a planted-identity rejection, the
`PLATFORM_SUPPORT` list and read, and the owner and terminal refusals). It asks for
three passwords with getpass and writes redacted JSON. It records the run's
`ticket_reference`; the audit rows the support list/read and the two refusals
produced are checked read-only on the host with that value:

```bash
sudo -u postgres psql -d feetforceplate_seed -Atc "select action, coalesce(details->>'actor_kind',''), coalesce(details->>'reason',''), count(*) from ops.access_audit_events where details->>'ticket_reference' = '<ticket_reference>' group by 1,2,3 order by 1,2,3"
# expect diagnostics.deny|platform|role_unauthorized|1, diagnostics.deny|terminal|terminal_credential|1,
#        diagnostics.list|platform||1, diagnostics.read|platform||1
```

The smoke needs a `PLATFORM_SUPPORT` login. `python -m techflex_cloud_foundation.server.access_control.cli create-platform-identity --platform-login <owner> --login-name <name> --display-name <text> --roles PLATFORM_SUPPORT`
lets the Platform owner add one: it reads the owner password and the new password
(twice) with getpass, is audited as `platform-identity.create` and prints only the
new id and roles. There is no command yet to suspend a Platform identity
(`rotate-platform-role` needs at least one role), so a support login created for a
smoke keeps its access: give it a unique strong password, create it on integration
only, and track its retirement separately.


## nginx 5xx alert to DingTalk (RAY-1030)

`feetforceplate-5xx-alert.timer` runs `nginx_5xx_alert.py` every five minutes
with the host's `/usr/bin/python3` (standard library only, not the service venv).
It reads the lines appended to the nginx access logs since its previous run and,
if any has a 5xx status, sends one DingTalk group-robot message for that run:
time window, total, and counts per status, method and path. Path segments that
look like IDs (UUIDs, long tokens, long numbers) are shown as `<id>`; client
addresses, request IDs and query strings are never sent.

The installer installs and enables the timer. The scan needs an operator-written
configuration file and fails (non-zero, visible in the journal) until it exists:

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/feetforceplate/alert.env
sudoedit /etc/feetforceplate/alert.env
```

```text
FFP_ALERT_DINGTALK_WEBHOOK=https://oapi.dingtalk.com/robot/send?access_token=<token>
FFP_ALERT_DINGTALK_SECRET=SEC<signing secret>
# optional
FFP_ALERT_LABEL=integration
FFP_ALERT_LOGS=/var/log/nginx/feetforceplate-seed.access.log:/var/log/nginx/feetforceplate-production.access.log
```

Create the robot in the target DingTalk group with **加签** (signing) security;
the script signs every request. The webhook and secret are never printed. If the
host reaches the internet through a proxy, add `https_proxy=...` to the same file.

Send a test message (cursors are not touched):

```bash
sudo systemd-run --pipe --wait --property=EnvironmentFile=/etc/feetforceplate/alert.env \
  /usr/bin/python3 /opt/feetforceplate/app/deploy/aliyun/seed/nginx_5xx_alert.py --test-message
```

Behaviour:

- **First run** for a log records its current end; earlier lines never alert.
- **Cursors** (device, inode and offset per log) live in `/var/lib/feetforceplate-alert/`
  and advance only after DingTalk accepted the message, so a failed delivery is
  retried on the next run (`journalctl -u feetforceplate-5xx-alert.service`).
  Delivery is at-least-once: if the run is killed between DingTalk accepting the
  message and the cursor being saved, the next run sends the same alert again.
- **Rotation**: after logrotate moves a log, the rest of the moved file is read
  before the new one. Finding the moved file needs to list `/var/log/nginx`, which
  is `root:root 0711`, so the capability-free root service can. If the moved file
  was already compressed, or held more unread data than one read allows, a note
  that lines may have been missed goes to the journal, and into the message when
  one is sent.
- **Truncation** is only noticed while the file is still shorter than the saved
  offset; this host's logrotate moves files and does not use `copytruncate`.
- **Retention** of the nginx logs is unchanged (daily, 10 files).
- The installer reports `alert_config=present|present-not-root-0600|missing`.
