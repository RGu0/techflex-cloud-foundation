# Foundation 0.9.8 release preparation

RAY-1164, revision R1, 2026-12-17. The release candidate is based on
`e3fb678bbd49a01aaae1fb0d3359229229c43b4d`. The public 0.9.7 release was
published on 2026-12-16 from `58f59c4`. Keep its tag and assets immutable.

## Changes from 0.9.7

- PR #142 added a [desktop evidence query](server-ingestion.md#read-only-rollback-evidence-for-the-desktop-client-ray-1162).
  The server records a qualifying refusal only during a configured rollback
  event. Both sides of a capability change must support the observer. A client
  that did not send the attempt identifiers or a server without a record cannot
  retroactively establish the cause. A successful query grants no upload rights.
- PR #138 pinned the seed runtime to the released 0.9.7 wheel. PRs #139 and
  #140 updated live-acceptance tenant cleanup and recovery. PR #141 clarified
  the effects of the database rehearsal. These deployment changes are separate
  from the four changed server modules in the wheel.
- This compatible patch leaves observation disabled by default. The existing
  archive setting is independent. There is no new database migration, mandatory
  request field or change to the mobile contract.

## Candidate verification

Run the governed setup, lint, test and build actions with a fresh absolute
`FOUNDATION_RELEASE_DIR` for the build. Verify the source commit, lock digest
and artifact hashes in `release-evidence.json`. Check the wheel and source
archive against the reviewed server modules `app.py`, `ingestion_service.py`,
`rollback_evidence.py` and `seed.py`. Verify the source archive retains the
unchanged seed lock. Install the wheel with locked dependencies outside the
checkout. Check version 0.9.8, the default-off observer, the authenticated
route and the migration plan ending at `0023_object_store_failure_problems`.
Verify all three CI platforms and retain the independent review.

## Gates after the draft

1. Obtain approval to merge the reviewed head. Rebuild from the exact clean
   merge commit and repeat the checks above. Candidate assets do not identify
   the merge commit.
2. Obtain separate publication approval for the exact tag target and asset
   hashes. Follow [the release procedure](foundation-release.md), download
   the published artifacts and repeat digest and installed-wheel verification.
3. Only then prepare a separate reviewed seed pin with
   `scripts/pin_seed_runtime.py --version 0.9.8 --wheel <verified-wheel>`.
   Verify the URL, digest, offline installation and rollback plan before any
   cutover. Deploying the present archive would still run 0.9.7.
4. Keep the 7443 capability unchanged during normal installation. Do not
   declare a rollback to generate positive evidence. A controlled validation
   of both capability states needs an isolated environment and synthetic data.
   Production activation and resuming the blocked client task are separate decisions.
