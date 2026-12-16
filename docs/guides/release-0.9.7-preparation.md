# Foundation 0.9.7 release preparation

RAY-1149 R1, `release-097`. On 2026-12-15 (America/Los_Angeles) the user opened
the release, confirmed version 0.9.7 and authorized preparation, validation, a PR
and independent review. **Merge and publication each require separate
confirmation.** This document prepares a release; it does not authorize a tag,
asset upload, runtime pin, deployment or host operation.

## Included changes and boundaries

The baseline is `main` at PR #134's merge
`1b3c1fcbbc0206cc025b5817d8a796ee5ee410e5`, after the published `v0.9.6`
(published 2026-11-26 America/Los_Angeles, 2026-11-26 15:58:08 UTC). Its assets
remain unchanged; the CHANGELOG heading for 0.9.6 now records that publication
date, using the America/Los_Angeles date as earlier headings do.

0.9.7 contains three merged changes since `v0.9.6`:

- **RAY-1039 `runtime-pin-096` (PR #131).** Deployment assets only: the seed
  runtime under `deploy/aliyun/seed/runtime/` is pinned to the published 0.9.6
  server wheel, and the cutover runbook is updated. No package code changes.
- **RAY-1042 `pending-raw-ffp-ingestion` (PR #132), R6.** Server changes in
  `server/ingestion_service.py`, `server/postgres.py`, `server/repository.py` and
  `server/seed.py`, a raw-archive section in `docs/contracts/README.md`, and
  tests:
  - A new seed setting `allow_nonvalid_force_plate_archive`, read from
    `FEETFORCEPLATE_ARCHIVE_NONVALID_FORCE_PLATE=1`, off by default.
  - When on, a `raw-segment/1` manifest whose local quality outcome is `INVALID`
    or `INCOMPLETE` completes with the same-session receipt under eligibility
    policy `ffp-raw-archive-eligibility/1` and publishes
    `session.raw.archived.v1` instead of `session.ingested.v1`, so no analysis or
    report is triggered.
  - No migration is added; the migration plan still ends at `0023`.
- **RAY-1042 `r6-archive-doc-sync` (PR #134).** Documentation only: the
  analysis-dispatch, server-ingestion and registry-ingestion guides.

None of the changes is marked **Breaking** by its delivery. The new behaviour is
off unless the setting is supplied, and with it off non-valid manifests are refused
as in 0.9.6. The changed `complete_manifest` methods take a new keyword with a
default, and the server `IngestionService` and repositories are not part of the
public API reference. Under the CHANGELOG's `0.y.z` rule the version is therefore a
patch bump, matching 0.9.4 to 0.9.6. The seed runtime stays pinned to 0.9.6;
moving that pin to 0.9.7 and enabling the setting on integration is deployment
work for RAY-1042, not part of this release.

## Candidate acceptance before merge

Use the registered Worktree and governed `project_command.py` actions, with their
logs written to a local path, not inside the OneDrive-backed `.project-context`.
Record the exact clean PR head, R1 and the source comparison to `v0.9.6` under
`.project-context/evidence/ray-1149/release-097/`.

1. Run governed lint/test/build and retain wheel, sdist and
   `release-evidence.json` in an absolute, empty local `FOUNDATION_RELEASE_DIR`.
   Verify artifact digests and the evidence's source revision and lock digest.
2. Install that actual wheel into a new isolated Python environment with the
   reviewed locked dependencies. Verify version 0.9.7 and an installed module
   location outside this checkout. Confirm `SeedSettings` exposes
   `allow_nonvalid_force_plate_archive` defaulting to `False`, the installed
   migration plan still ends at `0023_object_store_failure_problems`, and the
   0.9.6 consumer probe still passes. A source-tree import is not wheel
   acceptance.
3. Check that the retained sdist contains the RAY-1042 server modules and the
   seed runtime lock, byte-identical to the reviewed head.
4. Record the package files that differ from the published 0.9.6 wheel; apart
   from the version metadata they should be exactly PR #132's four `src/` files.
5. Independently review the exact head and require all final
   Ubuntu/macOS/Windows CI checks. Keep the PR draft until review, candidate
   acceptance and CI pass; then mark it ready and request the exact-head merge
   decision.

## After an authorized merge, before publication

Build again from the exact clean merged commit and repeat the digest,
isolated-consumer and sdist-content checks on those new artifacts. Never relabel
PR-head `release-evidence.json` as merged-commit evidence. Scope completion after
merge does not complete RAY-1149's publication acceptance.

Prepare a concrete packet naming the `v0.9.7` tag target, reviewed merge SHA,
wheel/sdist/evidence filenames and SHA-256 values, release notes, CI and consumer
results. Obtain a separate publication approval before creating the tag or GitHub
Release. Preserve the immutable 0.9.6 assets and do not overwrite an existing
0.9.7.

After publication is authorized and performed, download the public assets,
recheck their digests, repeat isolated-wheel acceptance and the sdist-content
check, and read back the tag target and Release metadata. Only then assess
RAY-1149 Done. Deploying to integration, the 7443 same-session acceptance and the
field client switch stay with RAY-1042 and a later deploy Issue.

No step here deploys, updates a host, changes a runtime lock or accesses the
integration endpoint.
