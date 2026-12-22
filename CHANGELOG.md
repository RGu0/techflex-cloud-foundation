# Changelog

All notable changes use Semantic Versioning. While the major version is `0`,
the public contract is not yet frozen: a breaking change advances the *minor*
version, as SemVer allows for `0.y.z`, and every one is marked **Breaking**
below so a consumer can find them all by reading the release. From `1.0.0`
onward, breaking public-contract changes require a new major version;
additive capability changes use a minor version; compatible security and
defect fixes use a patch version, and deprecated public interfaces remain for
at least one minor release before a later major removal.

## Unreleased

### Added

- Insole-use certificates for smart-insole protocol V1.6 (RAY-1171): terminal
  and supervisor certificates, an institution supervisor password, insole
  ownership with bind licences, iStat records and takeover records, under
  `/v1/insole-authority/`. Schema migration `0024_insole_authority` adds
  RLS-scoped tables. The routes answer `E-IAU-503-UNAVAILABLE` until
  `FEETFORCEPLATE_INSOLE_AUTHORITY_KEY_FILE` is configured.

## 0.9.8 - pending release (2026-12-17)

### Added

- An authenticated desktop query for a blocked force-plate upload can now
  verify a rejection recorded during a managed rollback (RAY-1162). Recording
  is off by default. It requires an instrumented seed service and a matching
  client attempt. Missing evidence stays unknown. No schema migration is needed.

### Changed

- Pin the seed deployment runtime to the published Foundation 0.9.7 server
  wheel, and document turning the non-valid raw archive setting on and off
  for the integration host (RAY-1153).
- Close temporary live-acceptance tenants and protect recovery when an
  acceptance run is interrupted (RAY-1152, RAY-1159). Document the cluster-wide
  effects of the cutover rehearsal (RAY-1158).

## 0.9.7 - 2026-12-16

### Added

- Opt-in raw archive for non-valid force-plate captures: with
  `FEETFORCEPLATE_ARCHIVE_NONVALID_FORCE_PLATE=1` (seed setting
  `allow_nonvalid_force_plate_archive`, off by default), a `raw-segment/1`
  manifest whose local quality outcome is `INVALID` or `INCOMPLETE` is stored
  with the same-session receipt and `INGESTED` state, under eligibility policy
  `ffp-raw-archive-eligibility/1`. Such a completion publishes
  `session.raw.archived.v1` instead of `session.ingested.v1`, so it triggers no
  analysis or report; no migration is involved. With the setting on, an
  archive-only manifest whose session schema is not `raw-segment/1` is refused
  as unsupported. Without the setting, non-valid manifests are refused as
  before (RAY-1042).

### Changed

- Pin the seed deployment runtime to the published Foundation 0.9.6 server
  wheel, which includes migrations `0022_tenant_status_gate` and
  `0023_object_store_failure_problems` (RAY-1039).

### Breaking

- None.

### Fixed

- None.

## 0.9.6 - 2026-11-26

### Added

- Seed deployment: `feetforceplate-5xx-alert.timer` runs `deploy/aliyun/seed/nginx_5xx_alert.py`
  every five minutes with the host's system Python (standard library only, not the
  service venv). It reads only the nginx access-log lines appended since its saved
  cursor, follows an uncompressed logrotate rotation (noting when lines may have
  been missed), and on any 5xx sends one signed DingTalk group-robot message with
  counts per status, method and masked path; no client address, request ID or query
  string is sent. Cursors advance only after DingTalk accepts the message. The
  webhook and signing secret come from the operator's `/etc/feetforceplate/alert.env`;
  a missing file fails the unit. The release installer installs and enables the
  timer and reports whether the configuration is present (RAY-1030).
- `ObjectStoreRequestFailed` and its retryable subclass `ObjectStoreUnavailable`
  (`object_store`): the OSS gateway raises them for every request that fails
  before saying anything about the object, carrying only the operation, the
  category and the service status and error code (RAY-1028).
- Migration `0023_object_store_failure_problems`: the tenant role may update the
  status, evidence and timestamps of `screening.ingest_problems`, and a partial
  unique index keeps one OPEN `OBJECT_STORE_FAILURE` per session and segment
  (RAY-1028).

### Changed

- The seed release installer's final summary line now also reports
  `alert_5xx=timer-enabled alert_config=present|present-not-root-0600|missing`
  before `diagnostics_purge=...` (RAY-1030).
- An OSS that cannot be reached (network, TLS, DNS, CA bundle, timeout) or answers
  5xx/429 is now 503 `E-CLD-503` (`retryable: true`, `RETRY_LATER`) instead of
  500 `E-CLD-500`; other refusals such as 403 stay 500. Segment uploads and
  manifest completions record such failures as `OBJECT_STORE_FAILURE` problems,
  which a later success resolves (RAY-1028).
- Seed deployment: only the seed service start (`run-seed.sh`) syncs the runtime
  venv the API runs from, and records the runtime lock's digest there; the backup
  and diagnostics purge services and the sales-inventory CLI only verify that
  record and refuse a stale venv instead of syncing it. Live acceptance runs from
  a private venv with the `acceptance` group, removed after the run, and no
  longer adds that group to the runtime venv (RAY-1029).

### Breaking

- None.

### Fixed

- Seed installer recovery no longer runs `systemctl stop` on units that did not
  exist before the failed install. systemd 255 reports such units as
  `inactive`/`not-found`, and stopping an unloaded unit failed recovery, which then
  asked for manual action although every file had been restored (RAY-1030).
- Basic report PDF and diagnostic package reads no longer report an unreachable
  object store as a digest mismatch (422), and a failed cleanup delete no longer
  hides the error that caused it (RAY-1028).

## 0.9.5 - 2026-11-19

### Added

- Analyzer bindings in the payload schema registry: `bind_analyzer`, `analyzer_for`,
  `analyzer_bindings`, `AnalyzerBindingConflict`. A binding stores an analyzer name
  only and is not part of the immutable schema definition. The default registry binds
  `raw-segment/1` to `FORCE_PLATE_ANALYZER` (`ffp.force-plate-analysis`); the insole
  and gait-IMU archives stay unbound and are ingested only (RAY-831).
- `techflex_cloud_foundation.analysis_dispatch`: `IngestedEventDispatcher` routes
  `session.ingested.v1` events to the handler registered for the schema's analyzer,
  reports unbound schemas as `INGEST_ONLY`, and refuses to start when bindings and
  handlers disagree (RAY-831). Every refused event raises `UndispatchableEvent`;
  handler exceptions propagate unchanged. It is a library component; no outbox
  worker is added.

### Changed

- `session.ingested.v1` events now carry `payload_schema_version` beside
  `session_id`, `manifest_sha256` and `segment_count`, on both the in-memory and
  PostgreSQL repositories. Additive; no field or event type changed, and no
  migration is needed. Events committed earlier lack the field (RAY-831).
- Pin the seed deployment runtime to the published Foundation 0.9.4 server
  wheel, which includes migration `0022_tenant_status_gate` (RAY-995).
- Project lock: the Dependabot python-dependencies group update (PR #120) moves
  `cryptography` to 50.0.2, `pydantic` to 2.14.3, `asyncpg` to 0.32.0, `fastapi`
  to 0.162.7 and the development tools `mypy` 2.4.1, `pytest` 9.2.0 and `ruff`
  0.17.5, with their transitive updates (`pydantic-core` 2.50.4, which pydantic
  needs at runtime; `ast-serialize` 0.13.1 and `librt` 0.16.0 under mypy). Lock
  only; the declared dependency ranges are unchanged.

### Breaking

- None.

### Fixed

- None.

## 0.9.4 - 2026-11-16

### Added

- Carry the rest of FeetForcePlate `cloud/observability` into the library as
  `techflex_cloud_foundation.server.observability` (`events`, `alerts`, `uploader`,
  `diagnostics`) with its tests, and ship `0001_ops.sql` byte-identical as package data. The
  SQL is not part of the main migration plan, so no database changes (RAY-830
  `observability-port`).

### Changed

- None.

### Breaking

- None.

### Fixed

- Security: update the project lock's `opentelemetry-api` to 1.45.2 for
  CVE-2026-126360, restoring the strict dependency audit gate.

## 0.9.3 - 2026-11-12

### Added

- Carry FeetForcePlate RAY-963 (`close-tenant-api`, `52282aa`) into the library: the platform
  operation `PATCH /v1/platform/tenants/{tenant_id}` that closes or restores a tenant; a
  `CLOSED` tenant refuses sign-in, terminal sign-in, activation-code activation, capture grants
  and new session registration; migration `0022_tenant_status_gate` (ffp's
  `0019_tenant_status_gate`, SQL unchanged) gives the tenant role read-only access to
  `iam.tenants`; and the matching guide sections (RAY-830). Token refresh, hardware leases,
  legacy device enrolment and identity-recovery registration are not gated.

### Changed

- Documentation only (RAY-956 `project-baseline-docs`): the README and `docs/README.md` point
  to the new `docs/guides/project-baseline.md`, which records the requirement entrypoints and
  the dated pre-cutover rehearsal evidence after the platform migration, and the
  `seed-cutover-runbook.md` guide gains the matching cross-reference. No code changes.

### Breaking

- None.

### Fixed

- None.

## 0.9.2 - 2026-11-05

### Added

- Carry FeetForcePlate RAY-927 (diagnostics-ops, `e42c0aa`) into the library: the daily
  diagnostics purge as a systemd service and timer run through the pinned runtime,
  installed, enabled and started by `install-seed-release.sh` and snapshotted by its
  failure recovery; the `create-platform-identity` command of the access CLI; the
  `scripts/run_ray802_diagnostics_smoke.py` real-TLS smoke; and the matching README
  sections (RAY-830). The CLI command is new library code and ships in this release.

- `SqliteOperationStore` (RAY-959 R1): add a state-guarded
  `requeue(operation_id, *, expected_error_code)` that returns a `BLOCKED` or
  `CONFLICT` operation to `READY` only when it was parked with exactly that
  error code (clears the error code and retry time, keeps `attempt_count`), and
  `SqliteOperationStore.attach(connection)` so operation rows share a
  caller-owned connection's transactions; the attached store never commits,
  rolls back, closes or reconfigures the connection. Atomicity needs the caller
  to hold a transaction open around each store call (explicit `BEGIN` under
  `isolation_level=None`; Python 3.12 `autocommit=False`) and to serialize
  access; see the `attach` docstring. Additive: the path constructor and every
  existing method behave as in 0.9.1.

- Add retained 0.9.1 server-wheel consumer and real predecessor-wheel upgrade
  acceptance, with a separate publication and cutover checklist (RAY-830).

### Changed

- RAY-954: require PostgreSQL 16 in the Linux test job, fail missing or wrong-major
  installations, retain checked JUnit migration/RLS evidence, and run subject-sync
  upgrade backfill on an isolated database. Repository protection activation is a
  separate administrator setting.

- Carry FeetForcePlate RAY-927 oss-role-doc (`ae5c67f`) into the deployment guide: the ECS RAM
  role needs `oss:PutObject`, `oss:GetObject` and `oss:DeleteObject` on `diagnostics/*` (the
  earlier text named only `DeleteObject`), with an example statement, the versioned-bucket
  behaviour of the purge and backstop, and the "allow prefix overlap" setting; the routes guide
  points to it and a deployment-asset test pins the grant (RAY-830). Documentation and tests only.

- Record the 2026-11-05 production cutover to foundation 0.9.1 in the cutover runbook,
  the pre-cutover validation guide and the 0.9.1 preparation guide as dated results
  and observations: the authentication rate limit that makes back-to-back smokes
  answer 429, the deploy script's missing executable bit and Python 3.11 requirement,
  the seed drop-in that the installer's recovery snapshot does not cover, and the
  leaf-certificate pinning of the production smokes (RAY-830). Documentation only.

- Clarifies the distinct generic `content/1` and server HTTP `INGESTED`
  completion guarantees, receipt fields and local retirement prerequisites
  (RAY-955). Adds isolated HTTP object-loss characterization; runtime behavior,
  wire contracts and the existing `ResumeDriver` retirement gate are unchanged.

- Pin the seed runtime to the published 0.9.1 server wheel (RAY-830).

### Breaking

### Fixed

## 0.9.1 - pending release

- Connects registry-backed core insole, gait and injected product schemas to HTTP
  and PostgreSQL ingestion (RAY-953 R2), retaining the strict legacy insole path.
  Adds forward migration 0021 for canonical originals and profile constraints;
  preserves terminal/license isolation, conflict guards and legacy replay.
  Keeps merged 0020 immutable and explicitly marks its historical JSONB rows;
  their normalized numeric identity/replay limitations are not silently repaired.
  No deployment or client migration is implied by this library change.

- RAY-952 R1: the seed installer saves reversible host state before live changes,
  restores it on partial cutover failure, and retains root-only recovery material
  with manual instructions if recovery fails. Existing managed Nginx on 7443 is
  supported; unmanaged listeners are refused before mutation. Forward SQL/data
  are never automatically rolled back. Isolated script fault tests cover multiple
  failure stages; no online deployment or recovery has been performed.

- Add RAY-830 pre-cutover gait and diagnostic smoke tooling and a decision checklist.
  After PR #106, the in-process gait probe verifies INGESTED and matching receipts;
  retain historical 0.9.0 rejection evidence and keep release/TLS acceptance separate.

- Fixes rehearsal teardown reporting success and deleting its recovery original
  after stop, restore, reload, comparison or database cleanup failures (RAY-951).
  Critical failures now return nonzero and retain recovery material; scratch
  deletion follows listener/database verification. Isolated execution tests
  cover failure injection, recovery retry and successful repeated teardown.

- Rejects new manifest completion for conflicted PostgreSQL ingestion sessions
  (RAY-950), preserving conflict evidence without creating a completion receipt or
  ingestion outbox event. Normal completion and completed-manifest replay are unchanged.

- Adds the host rehearsal tooling and its findings (RAY-830 scope `rehearsal-runbook`):
  `deploy/aliyun/seed/rehearsal/` holds the scripts that prove a release on a restored
  copy before the cutover (offline runtime, restore and migrate, ACL copy, loopback
  instance with a second Nginx, teardown) and the allowlist proxy for warming the uv
  cache of a host without internet. `docs/guides/seed-cutover-runbook.md` records what the
  2026-11-02 rehearsal found. Documentation and operator scripts only; no library change.

### Fixed

- Connects registered gait-IMU neutral session, segment and manifest documents to
  the HTTP/seed/integration data planes and PostgreSQL (RAY-830 R5,
  `registry-ingestion-fix`). Preserves exact canonical documents and declared
  quality; completing a neutral upload does not imply VALID or request analysis.
- Adds forward-only migration 0020 for neutral document/metadata storage while
  retaining legacy row constraints, tenant RLS and raw/insole behavior. Adds HTTP
  negative-path and real seed/PostgreSQL UTF8/SQL_ASCII round-trip tests and
  regenerates mobile OpenAPI/vectors. Published 0.9.0 artifacts and deployment
  runtime pins are unchanged. See `docs/guides/registry-ingestion.md`.

## 0.9.0 - pending release

### Added

- Carries what FeetForcePlate merged after the migration baseline into the library
  (RAY-830 R5, scope `ffp-drift-port`, source `2cbf0c1`): institutional subject
  sync (RAY-907: `server.subject_sync`, `GET /v1/subjects`, `PATCH`,
  name search and the tag dictionary) and terminal diagnostic packages (RAY-802:
  `server.terminal_diagnostics`, `POST /v1/diagnostics`, platform support access
  and the retention purge). Their migrations are `0018_subject_sync` and
  `0019_terminal_diagnostics`, FeetForcePlate's 0017 and 0018 with SQL unchanged;
  a database that ran them under those names is adopted, not re-run. The
  published OpenAPI and vectors regenerate byte for byte as FeetForcePlate's. Adds
  `scripts/run_ray907_subject_sync_smoke.py`. See
  `docs/guides/server-http-routes.md` and `docs/guides/schema-migrations.md`.

### Changed

- Version 0.8.0 was published (tag `v0.8.0`) but never deployed; the
  FeetForcePlate integration host runs 0.9.0, which also pins the seed runtime.
  See `docs/guides/seed-cutover-runbook.md`.

### Breaking

- None. The new services live under `techflex_cloud_foundation.server` and are not
  exported from the package root.

### Fixed

- None.

## 0.8.0 - pending release

### Added

- Carries the FeetForcePlate integration endpoint's entry points and deployment
  into the library (RAY-830 R4, scope `deploy-cutover`):
  `server.seed`, `server.integration`, `server.local_lab` and the platform
  provisioning CLI (`server.access_control.cli`); the operator scripts under
  `scripts/`; and `deploy/aliyun/seed`, now installing a foundation release
  (the runtime project in `deploy/aliyun/seed/runtime` pins the released wheel by
  digest) and applying the schema through the migration runner. New
  `python -m techflex_cloud_foundation.schema {apply,status}`. The `server` extra
  now includes `uvicorn`. See `docs/guides/seed-cutover-runbook.md`.
- Carries the FeetForcePlate HTTP routes into the library (RAY-830 R3, scope
  `http-routes`): `techflex_cloud_foundation.server.app` (`create_app` and
  `ServiceContainer`), `operations_auth`, `validation_telemetry` and
  `contract_export`, with the published `docs/contracts/mobile/openapi.json` and
  `vectors.json`. The wire format is unchanged. The `server` extra now includes
  `fastapi`. Not exported from the package root, so the v1 public API is
  unchanged. See `docs/guides/server-http-routes.md`.
- Carries the FeetForcePlate access-plane services into the library (RAY-830 R3,
  scope `access-plane-services`): `techflex_cloud_foundation.server.access_control`,
  `identity_recovery`, `device_management`, `insole_inventory`, `session_hold` and
  `report_copy`, each with its in-memory and PostgreSQL adapters. `LocalBasicPdfStore`
  now writes the report PDF through any `ImmutableObjectStore`, replacing
  FeetForcePlate's `put_report_pdf`. Not exported from the package root, so the v1
  public API is unchanged. See `docs/guides/server-access-plane.md`.
- Carries the FeetForcePlate ingestion service and repositories into the library
  (RAY-830 R3, scope `ingestion-repository`): the `techflex_cloud_foundation.server`
  package with `ingestion_service.IngestionService`, `repository.InMemoryPlatformRepository`,
  `postgres.PostgresPlatformRepository` and `tenant_transaction`, `subject_service`,
  the terminal and tenant token issuers (`auth`, `access_auth`) and the ingestion
  principal. `segment_store.SegmentObjectStore` publishes segments and manifests
  over any `ImmutableObjectStore` with the object keys, error mapping and OSS
  headers FeetForcePlate used, so existing objects stay valid. Not exported from
  the package root, so the v1 public API is unchanged. See
  `docs/guides/server-ingestion.md`.
- Carries the FeetForcePlate cloud OSS adapter into the library (RAY-830 R3,
  scope `object-storage`): `techflex_cloud_foundation.aliyun_oss` with
  `AliyunOSSObjectStore` implementing `ImmutableObjectStore` (it runs the shared
  object-store contract tests), the SDK gateway, and
  `build_aliyun_oss_object_store`. Not exported from the package root. The
  `server` extra now lists `alibabacloud-oss-v2` and `alibabacloud-credentials`
  (also in `dev`). See `docs/guides/aliyun-oss-object-store.md`.
- Carries the FeetForcePlate cloud schema into the library (RAY-830 R3, scope
  `db-migrations`): `techflex_cloud_foundation.schema` ships migrations 0001-0016
  byte for byte from ffp 2c61523, an ordered `DEFAULT_PLAN` with pinned
  checksums and installer-compatible probes, and `apply_migrations` /
  `migration_status`. `0017_schema_migrations.sql` adds `ops.schema_migrations`,
  and a database installed without a ledger is adopted on first run. Not
  exported from the package root, so the v1 public API is unchanged. See
  `docs/guides/schema-migrations.md` for upgrade and rollback.
- `asyncpg` joins the `dev` extra so the migration tests can talk to a server;
  they skip when no PostgreSQL installation is found. Tests carried over from
  ffp (`tests/test_ffp_*.py`) are exempt from the line-length rule.
- Carries the FeetForcePlate cloud wire contracts into the library (RAY-830,
  scope `contracts-dto`): `techflex_cloud_foundation.contracts` (the twelve
  `shared/contracts` modules) and `techflex_cloud_foundation.platform_errors`
  (the `PlatformError` hierarchy from `cloud/api/errors.py`), copied from ffp
  `origin/master` at 2c61523 with no behaviour change. Neither is exported
  from the package root yet, so the v1 public API is unchanged; the frame and
  byte manifest models here are superseded by the schema registry when the
  routes move (RAY-830 `http-routes`).
- `pydantic>=2.11,<3` becomes a runtime dependency, which the wire models
  need. `uv.lock` is regenerated with uv 0.13.6 and its lock revision moves
  from 3 to 5.
- Locks `msgpack` 1.2.4 (dev-only, via `pip-audit`) so the dependency audit
  clears CVE-2026-114613, fixed in 1.2.3.
- `test_repository_isolation` no longer counts a relative import as a
  top-level package, so `contracts/cloud.py` is not mistaken for the
  application's `cloud`.

### Changed

- None.

### Breaking

- None. The migrated services live under `techflex_cloud_foundation.server` and
  are not exported from the package root.

### Fixed

- None.

## 0.7.0 - pending release

### Added

- Registers the smart-insole and gait-IMU archives in the default registry
  (RAY-833 R1). `INSOLE_ARCHIVE_SCHEMA` (`insole-session-archive/1`, manifest
  `insole-session-manifest/1`) takes over the RAY-825 interim definition on the
  `byte-segment` profile; its wire bytes are unchanged and its manifest still
  requires `ended_at` and `local_quality_outcome`. `GAIT_ARCHIVE_SCHEMA`
  (`gait-session-archive/1`, manifest `gait-session-manifest/1`) declares the
  archive-level manifest fields `codec` (`gzip`, `bzip2`, `lzma`),
  `archive_sha256`, `archive_size` (must equal `total_bytes`) and `part_size`;
  `ended_at` is optional and `local_quality_outcome` is optional and defaults to
  `UNKNOWN`, with no completion gate (the IMU client has no session-level
  verdict). Both take no session extension and are bound to the products
  `gait-insole` and `gait-imu` (`GAIT_INSOLE_PRODUCT`, `GAIT_IMU_PRODUCT`).
  Frame, clock, compression and cipher fields remain refused on both.
- `byte-segment` manifest segments may now state `offset` (optional). A stated
  offset must equal the bytes before it and must match the received segment's
  `offset`; omitted offsets are not checked.
- `FieldSpec.default` (optional fields only) and
  `PayloadSchema.manifest_equalities` (a required manifest extension field must
  equal a manifest total).
- `docs/contracts/payload-schema-vectors.json` gains entries for both schemas.
  The insole segment and manifest vectors are the RAY-825 vectors byte for byte.

### Changed

- **Breaking:** `default_payload_schema_registry()` now publishes three schemas.
  A catalog passed to `ensure_products_registered` must list `gait-insole` and
  `gait-imu`, and callers that registered their own `insole-session-archive/1`
  or `gait-session-archive/1` with a different definition now get
  `PayloadSchemaConflict`.

## 0.6.0 - pending release

### Added

- Adds the product-neutral session core and schema-declared session extensions
  (RAY-829 R2). `PayloadSchemaRegistry.validate_session()` checks a
  session-create document against the core every product shares
  (`session_id`, nullable `site_id`, `client_installation_id`, `started_at`,
  optional `config_snapshot`, `versions.app`, `versions.payload_schema`) and the
  extension declared by the schema that `versions.payload_schema` names:
  `PayloadSchema.session_extension`, `version_extension` and
  `session_equalities` (UUIDs compare and return in canonical lowercase
  form). A field the schema does not declare, or a declared
  required field that is absent, is refused with `SessionRejected`; the
  result is a `ValidatedSession`. `FieldKind` gains `UUID`, `OBJECT` and
  `MAPPING`, and `FieldSpec` gains `max_length`, `nullable` and `fields`.
  No HTTP routes or database are added; the data plane still trusts the
  terminal credential only.
- The `raw-segment/1` registration now declares the feet-force-plate session
  fields (`subject_uuid`, `consent_record_id`, `device_id`, `test_protocol`,
  `terminal_id` with its must-equal-`client_installation_id` rule,
  `versions.calibration`, `versions.protocol_profile`). The wire shape and the
  required-field rules of the feet-force-plate `SessionCreateRequest` are
  unchanged.
- Publishes `docs/contracts/session-create-vectors.json`
  (`techflex-session-create-vectors/1`): a valid session plus rejection cases
  for `raw-segment/1`, and core-only sample sessions for
  `insole-session-archive/1` and `gait-session-archive/1` (neither declares
  an extension; the applications register those schemas, RAY-833).

## 0.5.0 - pending release

### Added

- Adds the product-neutral payload contract core (RAY-828 R1):
  `PayloadSchemaRegistry` with immutable, per-product schema registrations,
  the `frame-segment` and `byte-segment` profiles, and neutral segment and
  manifest cores (`segment_index`/`size_bytes`/`sha256`/`payload_schema_version`;
  `segment_count`/`total_bytes`/per-segment `sha256` and `size_bytes`).
  Application content lives in schema-declared extension fields; unregistered
  schemas, profile mismatches and manifest/segment disagreement are refused.
  `raw-segment/1` is registered as a `frame-segment`; a new schema is a
  registration, not a core change. No HTTP routes or database are added.
- Publishes `docs/contracts/payload-schema-vectors.json`
  (`techflex-payload-schema-vectors/1`): segment, manifest and rejection
  vectors per registered schema. The `raw-segment/1` segment vector is the
  existing feet-force-plate vector, byte for byte.
- Publishes portable fixtures for existing error-envelope wire values and
  format-1 license canonical bytes/public Ed25519 verification (RAY-556 R2).
  Ingestion rejection vectors now include complete inputs and execute against
  the real service. Fixture formats and sdist consumption are documented;
  public APIs and wire contracts remain unchanged.

### Changed

- Refresh the insole integration guide for the published 0.4.0 content/1
  receipt and entry-parts/1 mapping requirements, and distinguish foundation
  contract delivery from application deployment acceptance (RAY-551 R2).

### Breaking

### Fixed

## 0.4.0 - pending release

### Added

- Adds `ResumeDriver`, `TransferEndpoint`, `PartSource` and transfer error
  taxonomy for bounded client-side resume (RAY-425).
- Adds optional keyword-only `RetryPolicy.max_jitter_fraction` and
  `random_source` (RAY-515 R2). Defaults remain deterministic and disabled;
  capped multiplicative jitter only affects queue retry deadlines without
  server Retry-After. Retry-After is never shortened or randomized.
- Adds governed retained wheel/sdist/checksums/performance evidence output via
  `FOUNDATION_RELEASE_DIR`. Unix and Windows reject unsafe/nonempty outputs;
  ordinary builds still remove temporary artifacts. No automatic publication.
- Documents the confirmed intelligent-insole product contract (RAY-551), with
  paired device identity, mobile platforms, archive and independent audience.
  Product business-service registration and integration remain separate.

### Changed

- Extracts `ConsistencyStore` for persistent idempotency adapters (RAY-425);
  guard behavior remains unchanged.
- Documents application-owned business status reconciliation (RAY-515 R2).
  A matching authoritative receipt can confirm a leased local queue through
  status alone, without begin/list/put/complete. ResumeDriver receives no
  business INGESTED/VALID hook. Real service/SQLite tests cover response loss.

### Breaking

- RAY-540 completion verifies actual stored part and full-entry sizes/SHA-256.
  Multi-entry/multi-part manifests declare `ingestion_mapping="entry-parts/1"`
  in digest-bound annotations; declared entry order flattens entry-local part
  indices into upload-global indices. Unmarked legacy manifests support only
  one entry/slot; unsupported mappings fail rather than inventing an ordering.
- Object adapters must implement streaming `read_chunks`; session adapters
  must implement atomic `finalize` with the verified part snapshot. Deployment
  lifecycle must exclude deletion/replacement during verification/finalization.
- New immutable receipts carry `verification_version="content/1"`. Historical
  receipt canonical bytes remain unchanged, but historical completion is
  refused and old/unknown receipts cannot retire local bytes. Applications
  must retain those bytes and obtain a newly content-verified upload receipt;
  neither status success nor a matching digest upgrades an old receipt.
- Consumers must upgrade their object/session adapters and manifest mapping,
  preserve immutable receipt provenance and use the public retirement predicate.
  See `docs/guides/ingestion-content-verification.md` for migration and
  `docs/contracts/ingestion-content-vectors.json` for portable vectors.

### Fixed

- ResumeDriver verifies held-part acknowledgement digests before skipping parts
  and raises `TransferConflict` on disagreement, without PUT/completion/local
  retirement (RAY-515 G2).
- Upgrades locked development urllib3 to 2.8.0 for the reviewed security fix
  (RAY-639).


## 0.3.0 - 2026-09-08

### Added

- Adds `ErrorActionCatalog` (RAY-410): the product-registered set of
  suggested actions an error envelope may carry. Which dispositions exist —
  re-seal and resend, upgrade the client, contact the administrator — is
  product vocabulary, injected here the way `RoleCatalog` receives role
  names; the foundation hardcodes no business action names. Construction
  validates shape (stable tokens of letters, digits, and `._-`, no
  duplicates), `require` refuses anything outside the set, and
  `catalog.envelope(...)` is the render path that cannot emit an
  unregistered action. `RequestValidator` accepts an optional
  `error_actions` catalog and applies the same refusal in
  `RequestValidator.envelope`.

### Changed

### Breaking

- `ErrorEnvelope` now requires `retryable: bool` and `action: str`
  (RAY-410). The envelope is the document a consumer receives across a
  process boundary, and it must answer the two questions every consumer
  has to resolve — whether to retry, and what to do next — instead of
  leaving each consumer to re-derive a disposition from the code. One code
  can legitimately name several dispositions (some silent, some requiring
  the user), which is why the action is not redundant with the code; the
  rationale and the consumer fallback rule (an unrecognized action is
  decided from `retryable` alone) are recorded in the class docstring and
  `docs/boundaries-and-troubleshooting.md`.

  Migration: every `ErrorEnvelope(...)` construction and every
  `RequestValidator.envelope(exc, correlation_id)` call gains the two
  arguments; `RequestValidator.envelope` is now an instance method taking
  `retryable=` and `action=` keywords, and an `ErrorActionCatalog` passed
  as `RequestValidator(error_actions=...)` makes unregistered actions a
  server-side error instead of a client-side surprise.

### Fixed

- Corrects the consumer-CI credential section of
  `docs/independent-consumer-validation.md` (RAY-414): the repository is
  public and its release assets download without authentication — verified
  by pulling the `v0.2.0` wheel unauthenticated and matching the pinned
  digest — so a consumer CI needs no credential today. The fine-grained-PAT
  scheme stays recorded as the plan for when the repository turns private
  or unauthenticated downloads begin failing.

## 0.2.0 - 2026-09-07

### Added

- Adds `release_gate.py` (RAY-341 CP-11 R2): a `ReleaseGate` that composes
  named validators over snapshot evidence — never a live cloud connection —
  and refuses the release when any blocking finding fails.  Built-in
  validators delegate to the existing contracts: the CP-01 deployment
  profile parser (production ingress invariants included), the CP-08 RLS
  contract over an introspection snapshot, `BucketCatalog` bucket-policy
  construction, `LicenseKeyset` key uniqueness with an active key that
  resolves as valid ed25519 material, `RealmTokenAuthority` login-token
  verification with realm separation re-proven from captured tokens,
  `ArtifactReceipt` canonical-bytes replay, tenant isolation probe results
  (a required tenant without a probe is blocking, as is any leak),
  `RestoreVerifier` recovery drills ("the backup exists" is never a
  recovery), and declared-versus-measured capacity minimums.  A missing
  snapshot, a validator that crashes, and a single product profile that is
  not explicitly marked provisional (`ProductProfiles`) are all blocking.

  The `ReleaseReceipt` is redacted by construction: serialization carries a
  field whitelist only — gate decision, evidence tier, per-validator
  conclusions, time, version — so credentials, endpoints, bucket names,
  DSNs, and customer data have no field to land in, a document carrying an
  unknown field is refused, and free-form reasons are never serialized.
  `production_ready` is structural, true only for a `production`-tier
  receipt with no blocking finding, so `local` and `seed` evidence can
  never claim production readiness.  Canonical bytes and a complete
  SHA-256 `digest()` make a receipt reproducible evidence rather than a
  claim.

- Adds `iam.py` (RAY-341 CP-03 R2): organization IAM as mechanism only.
  `Organization`/`Tenant`/`Site`/`TenantOperator`/`ProductMembership` carry
  business-neutral fields; `RoleCatalog` binds role names to permissions and
  evaluates them against a principal, with the names themselves injected by
  the product.  `transition_account` is a whitelist state machine in which
  suspension is reversible and `CLOSED` is terminal — and disabling an
  account governs *new* authorization only, never retention, export, or
  deletion, which still require an explicit `lifecycle.DeletionDecision`.

  Platform and tenant IAM are separated by type, not by convention:
  `PlatformPrincipal` has no `tenant_id` field at all, and
  `RealmTokenAuthority` proves at construction that a token minted for one
  realm is rejected by the other codec rather than trusting configuration to
  say so.  Tenant identity is reused from CP-02 through
  `tenant_principal_from_context` rather than re-derived, so the "tenant
  comes only from a trusted authentication subject" invariant has one
  implementation.

  `PasswordHasher` and `IdentityProvider` are Protocols with
  `Pbkdf2PasswordHasher` as the versioned reference implementation (cost is
  stored with the digest, so raising it reports through `needs_rehash`
  instead of locking owners out); no concrete identity provider is bound
  into the foundation.  `RefreshSessionService` stores only a token digest,
  makes each token single-use by rotation, and revokes the entire session
  family on replay.  Every sign-in failure — unknown account, wrong
  password, suspended, closed, SSO-only, rate-limited — raises the same
  exception with the same message, and the unknown-account path still runs a
  password verification so it cannot be identified by timing.
  `source_fingerprint` keys the limiter on a salted hash rather than on a
  retained address.

  Storage is Protocol + `InMemory` reference implementations throughout; real
  databases, identity providers, and platform-admin MFA stay with the
  deployment.

- Documents the full public exception hierarchy in
  `docs/boundaries-and-troubleshooting.md` (RAY-371 R2), and adds the four
  families the error catalogue never covered — `gateway` (with the stable
  `code` each error carries), `ingestion`, `bucket_catalog` and
  `product_registry`.  The tree also records why `TokenError` and
  `SealVerificationError` inherit `ValueError` while ten family bases inherit
  `Exception`, and why `KeyProviderUnavailable` is a `RuntimeError` rather
  than a validation failure.  `tests/test_diagnostics.py` parses that tree and
  checks it against the real `__bases__`, and fails when a new public
  exception is exported without a row — the same drift treatment
  `docs/api-reference.md` already gets.  It also asserts that no public
  callable anywhere in the package carries a mutable default.

- Adds `lifecycle.py` (PRD F-30): `UploadEligibilityPolicy` with named
  `Purpose`s and neutral `RetentionClass` tiers (unknown purposes never
  silently allowed), plus the explicit `DeletionDecision`/`DeletionReceipt`
  pair — a server confirmation never authorizes deletion; receipts commit
  to the exact decision digest.  Business validity judgments stay with the
  application.

- Adds `provenance.py` (PRD F-28): `ProvenanceRecord` lineage (sources +
  transform + version), layered `ValidityEvidence` (per-level status, never
  one boolean), and `AdjudicationRecord` keeping automatic/manual
  adjudication, rule versions, and adjudicators apart.  Canonical
  serialization with level-normalized ordering; unknown versions refused.

- Adds `manifest.py` (PRD F-27): versioned, content-addressed
  `ArtifactManifest`/`ArtifactEntry`/`ArtifactPart` with reproducible
  canonical serialization, complete-digest addressing (short prefixes
  refused), unknown-version refusal, parent lineage links, and streamed
  payload verification via `verify_entry_payload`.

- Adds `local_sqlite.py`: business-neutral local SQLite durability
  foundation — `LocalSqlitePolicy` (WAL/FULL/busy-timeout/foreign-keys),
  thread-safe `connect_durable`/`DurableConnection`, `inspect_durability`
  self-check reports, and `UserVersionMigrator` with gap-free 1..N
  migrations, transactional rollback, and refusal of newer databases.

- Hardens `SqliteOperationStore` additively: optional durability `policy`,
  `block`, `mark_conflict`, and `block_interrupted_leases` quarantine
  semantics. Existing signatures are unchanged.

- Adds `durability.py`: crash-safe local write primitives (`atomic_write`,
  `StagedAtomicFileWriter` implementing the `AtomicFileWriter` protocol,
  `write_all`, `fsync_directory`, `set_private_file_mode`) for local-first
  persistence ahead of cloud synchronisation, with fault-injection contract
  tests covering fsync failure, disk-full, and short writes.

- Adds `local_audit.py`: `ChainedAppendLog` / `ChainedRecord`, a tamper-evident
  append-only JSONL audit log with hash chaining, bounded generation rotation,
  owner-only permissions, append-time fsync, torn-final-line crash recovery,
  and cross-process write serialisation.

- Adds `keystore.py`: the at-rest key boundary (`KeyProvider`,
  `KeyProviderUnavailable`, `FileKeyProvider`, `AesGcmBlobCodec` with
  context-bound AES-256-GCM envelopes), so keys are fetched per use and
  never persisted in databases or logs.

- Adds `sealed_store.py`: self-verifying sealed containers
  (`write_sealed`/`read_sealed`/`verify_sealed`, header-as-AAD, tamper
  quarantine via `quarantine_file`), exactly-once `MarkerRegistry`
  registration across crashes, and reversible delete windows
  (`reversible_delete`/`restore_delete`/`finalize_delete`).

- Adds `techflex_cloud_foundation.testing`: shared, pytest-free fault
  injection for durability tests — `SimulatedPowerLoss` (raise at a chosen
  call boundary), `short_write_os`, `interrupted_replace`, `fsync_failure`,
  `disk_full`, and `KillAndRecoverHarness` (kill a child mid-flight, then
  run the recovery path).  Each fault is a self-restoring context manager.

- Adds `object_store.py`: `ImmutableObjectStore` protocol with verified,
  atomic publication (`put_verified` streams chunks through SHA-256/size
  checks before a staged atomic rename; replay with identical content is
  idempotent, divergence raises `ObjectConflict`), plus
  `InMemoryObjectStore` and `FileSystemObjectStore` reference
  implementations with path-escape protection and owner-only permissions.

- Adds `tokens.py`: `HmacTokenCodec` (HS256 base64url tokens with pinned
  alg/kid/typ header and aud claim, constant-time signature comparison,
  exp/iat handling) implementing the `TokenIssuer` protocol, with a typed
  `TokenError` hierarchy — the server-side complement to
  `transport.TokenProvider`.

### Changed

- Widens the static checks and caches CI (RAY-372 R2).  ruff moves from
  `select = ["F"]` to `["F", "E", "W", "B", "I"]` at a 100-column limit, and
  mypy from a subset of strict to `strict = true`; the whole tree passes both
  with no per-module exemption and no phased list.  The expansion found a
  shared `LocalSqlitePolicy()` default argument, a `zip()` over unequal
  sequences with no explicit `strict=`, a test asserting bare `Exception`,
  six `getattr` calls with constant names, and — from mypy — two functions
  whose declared return types were satisfied by `Any` and so checked nothing,
  including a `_last_digest` that would have returned a non-string digest from
  a malformed log line.  `quality.yml` gains a `concurrency` group (`main`
  excluded, so merged-commit evidence is never cancelled) and a `uv.lock`-keyed
  dependency cache; `.github/dependabot.yml` now tracks the uv-locked
  dependencies and the Actions versions weekly, grouped for version updates so
  security fixes still arrive on their own.

- Consolidates the changelog and raises the version to `0.2.0`
  (RAY-372 R2).  Four separate `## Unreleased` headings had built up, one per
  merged branch, stacked above `## 0.1.1`; each is a valid heading, so nothing
  complained, and a reader scanning for what changed since `0.1.1` read the
  first block and stopped.  They are now the single categorised release
  section below.

- The versioning policy above now states the `0.y.z` rule explicitly.  The
  release carries breaking public-contract changes while the major version
  is `0`, which SemVer permits and the previous wording ("breaking changes
  require a new major version") flatly contradicted.  Each one is marked
  **Breaking** so they can be found by reading the release.

- Calibrates the performance gate aggregation (RAY-349 R2): timing rounds
  now aggregate with best-of-N (minimum) instead of the median — CPU
  benchmark noise only inflates a round, so the minimum records the
  quietest measurement without relaxing real-regression detection. Peak
  memory keeps the median.  Evidence JSON schema unchanged.

### Breaking

Every entry here changes a public contract. The policy above promises they
are findable by reading the release, which is why they are one subsection
rather than distributed among the modules they touch.

- `MarkerRegistry.begin` validates marker ids against a
  whitelist, `[A-Za-z0-9][A-Za-z0-9._-]*` (RAY-371 R2).  The previous check
  excluded only `/` and `..`, which let through backslash paths (a Windows
  directory separator), NUL bytes, and — worst — a leading dot: `pending()`
  globs `*.marker.json`, `*` does not match hidden files, so a `.session`
  marker existed on disk but was never replayed, silently turning
  exactly-once coupling into at-most-once.
- `LicenseLifecycle.transition` now enforces the license state
  machine as a whitelist (RAY-371 R2).  It previously refused exactly one
  thing — leaving REVOKED — and permitted every other ordered pair by
  omission.  `transition(record, ACTIVE)` on an UNUSED license returned an
  ACTIVE record with `tenant_id`, `account_id` and `hardware_id` all still
  `None`, because only `activate()` binds them; any move back to UNUSED kept
  those bindings on a record whose state means it has none.  The four legal
  moves are ACTIVE⇄SUSPENDED, ACTIVE→REVOKED and SUSPENDED→REVOKED; UNUSED
  is left only through `activate()`, REVOKED is terminal, and a state to
  itself is refused because each call increments `version`.  Every refusal
  carries a message naming the lifecycle rule it protects.  Adds
  `tests/test_entitlement.py` (the module had no test file), which
  enumerates all sixteen ordered pairs.
- `SecureTransport` can no longer be constructed without TLS
  verification (RAY-371 R2).  `verify: bool | str = True` accepted
  `verify=False`, which turned certificate checking off for every request on
  the client — the edit most likely to be made while debugging a private-CA
  environment and least likely to be reverted afterwards.  The parameter is
  now `verify: bytes | ssl.SSLContext | None = None`: PEM bytes, a prepared
  context, or the system trust store.  A boolean, a path string, or a context
  with `verify_mode=CERT_NONE` or `check_hostname=False` raises the new
  `InsecureTransportRejected` at construction.  A non-`https://` base URL is
  refused for the same reason — every request path, tokens included, is
  relative to it.  Passing PEM bytes also removes the boilerplate that wrote
  `config.ca_bundle_pem` to disk to satisfy httpx's path-only API, which left
  an unowned trust anchor on the filesystem.  Adds `tests/test_transport.py`;
  the module previously had no test file of its own.

  Migration: `verify=False` has no replacement and was never safe.
  `verify="/path/ca.pem"` becomes `verify=Path("/path/ca.pem").read_bytes()`,
  or `verify=config.ca_bundle_pem` directly.

- `FileKeyProvider.get_key()` no longer generates a key when the key file is
  absent (RAY-370 R2). It raises the new `KeyNotProvisioned` -- a
  `KeyProviderUnavailable` subclass -- and provisioning moved to the new
  explicit `FileKeyProvider.create_key()`. The old behaviour turned the most
  consequential recoverable failure in a local-first system into a silent one:
  a restore that missed the key file left the application running normally on a
  brand-new key, and every existing ciphertext became an undiagnosable
  authentication failure. Callers that relied on lazy creation call
  `create_key()` once at provisioning time.
- `AesGcmBlobCodec.decrypt` raises the new `BlobDecryptionError` instead of
  letting `cryptography`'s `InvalidTag` escape. `sealed_store` already wrapped
  the identical failure as `SealVerificationError`, so one library reported one
  failure two ways and callers had to import from `cryptography` to catch half
  of them. Both are `ValueError` subclasses.

### Fixed

- `write_sealed` now quarantines a container that fails its post-write
  verification instead of deleting it (RAY-371 R2).  The module docstring
  already promised that corrupt artifacts are quarantined, not deleted, and
  the code did the opposite — destroying the only evidence distinguishing a
  failing disk from a filesystem that lied about a flush, without recovering
  the caller's position, since the failure is not in the caller's payload.
  New optional `quarantine_dir` parameter, defaulting to `.quarantine` beside
  the destination; the raised `SealVerificationError` names where the file
  went, and if the move itself fails the file is left in place and said so.

- `quarantine_file`, `reversible_delete` and `restore_delete` no longer check
  `exists()` and then `os.replace` (RAY-371 R2).  Between those two calls a
  second process could take the name just found free, and `os.replace`
  overwrites silently — in a quarantine or trash directory, overwriting the
  evidence that something already went wrong.  The destination name is now
  claimed with `os.link`, which succeeds or fails as one step.  A filesystem
  without hard links raises the new `SealAtomicityUnsupported` rather than
  falling back to the racy path.

- `create_key()` stages the key and publishes it with `os.link`, so concurrent
  first use returns the winner's key instead of raising an uncaught
  `FileExistsError`, and a loser never reads a key file that exists but is
  still empty. The parent directory is fsynced afterwards, without which the
  key file's directory entry could be lost to power failure while the key's own
  bytes were safely on disk.
- `StagedAtomicFileWriter` no longer closes a file descriptor it has already
  released (RAY-370 R2). `commit` closed the descriptor and then called
  `os.replace`; when the rename failed, the error path ran `_discard`, which
  closed the same number again. `os.close` raises `EBADF` only while the number
  is still free -- POSIX hands out the lowest available descriptor, so a thread
  that opened a file in between received that number and the second close shut
  *its* file instead. Ownership is now handed to a sentinel before the close
  call, so every path out of `commit` closes exactly once.
- `FileSystemObjectStore.put_verified` now publishes with `os.link` (RAY-370 R2).
  The previous `if final_path.exists(): ... else: os.replace(...)` left a window
  between the check and the write: two writers carrying different content could
  both find the key free, and the second `os.replace` silently overwrote the
  first writer's object while handing both callers a successful `StoredObject`.
  Linking collapses the check and the write into one operation the kernel
  resolves, so a key that exists is never replaced.
- A storage root that cannot hard-link now raises the new
  `ObjectStoreUnsupported` instead of falling back to a non-atomic publish.
- Replay verification streams the stored object in one-megabyte chunks instead
  of `read_bytes()`, so re-putting a large object no longer loads it into memory.
- `ImmutableObjectStore` documents what `delete` means on an immutable store and
  that `read` is bounded by available memory.
- Object keys are now validated by text rather than by resolving the joined
  path against the storage root (RAY-370 R2).  The old check compared a
  candidate resolved at call time against a root resolved in `__init__`; on
  Windows, `Path.resolve` stops expanding 8.3 short path components when a
  filesystem query fails, which concurrent creation in the same directory makes
  transient, so two writers racing on one key could have a valid key rejected as
  escaping the root.  Keys must now be `/`-separated ordinary names: an empty,
  `.`, or `..` component, a backslash, or a colon is rejected.  This also
  refuses `C:evil` and `object.bin:stream`, which the previous rules let
  through on Windows, and it refuses `./here`, `trailing/`, and `double//slash`,
  which the previous rules accepted and normalized away.
- Unifies the token error contract (RAY-369 R2). `HmacTokenCodec.verify`
  raised two errors that were not `TokenError` at all: a bare
  `UnicodeEncodeError` for any token containing a non-ASCII character, from
  the `.encode("ascii")` that builds the signing input, and a bare
  `ValueError`/`TypeError` from `int(exp)` for a signature-valid token whose
  `exp` claim is not a number. Both are `TokenMalformed` now, matching the
  wrong-segment-count and bad-base64url cases that already reported it. No
  token that verified before verifies differently.
- Fixes `connect_durable(":memory:")` (RAY-369 R2), which raised
  `FileNotFoundError: ':memory:'` instead of returning a connection. The
  owner-only file mode was applied whenever the path did not already exist,
  which is exactly what an in-memory database looks like. The mode is now
  applied only to a newly created file on disk. The docstring records that
  SQLite keeps `journal_mode=MEMORY` for an in-memory database whatever the
  policy requests, so it is not a durability substitute.
- Repairs and bounds the hash-chained audit log (RAY-369 R2), in
  `ChainedAppendLog`:
  - Startup recovery left any unterminated final line in place whenever it
    still parsed as JSON, so the next append concatenated onto it and the whole
    generation became unverifiable from that line onward. Recovery now checks
    the record: a complete one with a correct digest that chains onto its
    predecessor is completed with its newline and kept, and anything else is
    truncated as a torn write.
  - Appending re-read and split the entire active generation to find the chain
    tail, making each append O(n) in the generation's length. The tail digest
    is cached, keyed on the active file's identity so another process's append
    or a rotation still invalidates it; a miss reads only the end of the file.
  - Adds `ChainedAppendLog.head_digest()`, the digest of the oldest surviving
    record, for callers to anchor outside the log directory. Nothing inside the
    directory can detect its wholesale replacement by a self-consistent
    forgery. `docs/boundaries-and-troubleshooting.md` gains an audit-log trust
    boundary section covering the anchor, what rotation does to it, and the
    fact that recovery can drop a record whose `append()` had returned.
- Hardens the durable operation store (RAY-369 R2). Four defects, all in
  `SqliteOperationStore` and `RetryPolicy`:
  - Retry backoff built the full `base_delay * 2 ** (attempt_count - 1)`
    product before clamping it to `cap_delay`, so a queue that never drains
    raised `OverflowError` from attempt 45 onward instead of retrying at the
    cap. The exponent is now clamped first; `RetryPolicy.delay_for` exposes
    the delay on its own.
  - `enqueue` used `INSERT OR IGNORE`, which cannot tell a safe retry from an
    idempotency-key collision. Reusing a key for different content now raises
    the new `OperationConflict` instead of returning success with nothing
    queued; re-enqueuing identical content stays a no-op.
  - `lease_due` selected the due row and claimed it in two statements, with no
    write lock held in between, so two workers on one database could lease the
    same operation. It is now a single conditional `UPDATE ... RETURNING`.
  - `defer`, `confirm`, `block`, and `mark_conflict` returned `None` whether or
    not their state guard held. They now return `bool`, matching
    `block_interrupted_leases`, which already returned a count. This widens the
    return type and does not change any existing call.
- Adds a merge-freshness check to CI (RAY-368 R2): a pull request now fails
  when its branch does not already contain the base tip.  A `pull_request` run
  validates the merge of the branch with the base as it stood when the run
  started, and nothing re-tests it if the base advances, so a PR can be green
  against a base that no longer exists.  `main` went red on merge three times
  that way.  The check produces the signal only; making it binding also
  requires marking it required in branch protection, which is a repository
  settings change and is not made from the workflow.
- Stops the release-evidence performance gate from failing on hosted-runner
  jitter (RAY-368 R2): the p95 budget now requires a regression to clear both
  the 5% relative threshold and a 100us absolute floor.  At the sub-millisecond
  p95 this benchmark records, scheduler jitter alone spans tens of
  microseconds, so the relative term fired on noise — the macOS job on
  `d6416b7` failed at ratio 1.082 over a 35us gap, and the re-measurement
  reproduced it.  Larger baselines stay governed by the 5% term; the peak
  memory budget is unchanged.
- `AuditSink.record` declares `fields: Mapping[str, int | str] | None = None`
  instead of a `{}` default (RAY-371 R2).  A Protocol's signature is copied
  into every implementation, so the literal became one dict shared across all
  calls to each implementing method — while the annotation says `Mapping`,
  which is exactly the promise that stops an implementer from wondering
  whether mutating it is safe.  An implementation that enriched the argument
  or stored it would leak fields between audited events, silently and only
  under load.  Implementations should accept `None` as "no additional
  fields".

- Stabilizes the release-evidence performance gate (RAY-349): the benchmark
  now measures process CPU time instead of wall-clock time so CI runner
  descheduling no longer appears as a fake P95 regression, the budget check
  re-measures once with diagnostics before failing, and budget errors now
  report the measured values and ratio.  Evidence JSON schema is unchanged.

## 0.1.1 - 2026-08-25

- First private, independently buildable distribution of the common secure
  transport, entitlement, reliable-operation, diagnostics, and database
  contracts.
- Adds locked dependency provenance, artifact checksums, SBOM inventory,
  offline benchmark budgets, and built-wheel consumer validation.
