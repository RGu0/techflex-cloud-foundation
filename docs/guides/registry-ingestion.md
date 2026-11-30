# Registered payload ingestion — 0.9.1 candidate

RAY-830 R5, scope `registry-ingestion-fix`, connects the existing payload registry
(the RAY-828/829/833 contract) to the HTTP data plane and PostgreSQL repository.
This is a candidate fix, not evidence of publication, host rehearsal, production
TLS acceptance or cutover. The 0.9.0 release and deployed runtime pin are unchanged.

## Wire contract

The seed and local integration applications accept `gait-session-archive/1` with
`gait-session-manifest/1` alongside the existing raw and insole contracts. The
`POST /v1/sessions` gait body contains `session_id`, nullable `site_id`,
`client_installation_id`, `started_at`, optional `config_snapshot`, and `versions`
with `app` and `payload_schema`. It has no invented subject, consent, device,
protocol or calibration fields. The registry rejects undeclared fields.

Use an active terminal bearer credential. Its installation must match the request;
its tenant is authoritative. Institutional terminal credentials and the public
`Registered*` session entry point require `site_id: null`. The R2 HTTP core path
also supports the existing authenticated installation credential with exact
registered site matching; a non-null installation site is not a wildcard.
Hardware capture-grant and migration-permit headers cannot authorize these sessions.
The current license controls new sessions; reads/uploads retain existing terminal
ownership, revocation and tenant isolation rules.

Upload bytes to `PUT /v1/sessions/{session_id}/segments/{index}` with the existing
`X-Content-SHA256`, `X-Schema-Version`, and base64url `X-Segment-Metadata` headers.
Registry metadata carries index, size, SHA-256, payload schema and optional offset.
Declared body size and digest are checked by the object store. A registry receipt
binds all metadata: same index and bytes with a different offset is a conflict.
Legacy raw/insole digest-only replay semantics remain unchanged. Core insole
receipts bind all registered metadata, as do gait and injected products.

`POST /v1/sessions/{session_id}/complete` accepts the registry manifest: segment
count, total bytes, ordered segment descriptors, codec (`gzip`, `bzip2`, `lzma`),
archive SHA-256, archive size and part size. `ended_at` and quality are optional.
The full field contract and examples remain in
[`payload-schema-vectors.json`](../contracts/payload-schema-vectors.json) and the
new `registered_ingestion` section of [mobile vectors](../contracts/mobile/vectors.json).
The OpenAPI adapters refer to the registry rather than duplicate its validation rules.

Canonical hashes use the original JSON document, including omitted fields; defaults
are not injected into signed bytes. Received indices, digests, sizes and declared
profile fields must match. Existing registry offset semantics remain: a manifest
that declares offset must be contiguous and agree with received metadata; omitting
an optional manifest offset does not assert that field. Archive content is opaque:
the server does not decompress it or recompute the archive hash across parts.

Successful completion means `INGESTED`. It preserves the declared quality, defaulting
to `UNKNOWN`, and does not request analysis or generate a report. A stored quality
value is a client declaration, not independent clinical or parent acceptance.
Standard completion commits a `session.ingested.v1` event carrying the session's
`payload_schema_version`; whether an analyzer consumes it is decided by the registry's
analyzer bindings (see [Analysis dispatch](analysis-dispatch.md)). The insole and
gait-IMU archive schemas have no binding and are ingested only.

The [RAY-1042 integration option](../contracts/README.md) also accepts new
FootForcePlate `raw-segment/1` manifests with `INVALID` or `INCOMPLETE` quality.
Completion retains the declared quality and issues a receipt for the same session
and manifest digest. This path emits only `session.raw.archived.v1` and leaves
analysis and reporting unrequested.

Malformed JSON bodies return 422; malformed metadata headers return 400; byte/size
or receipt-set mismatch uses the existing 422 errors. Changed idempotency input or
conflicting registered metadata returns 409. Unauthorized terminal access returns
403. Consumers should use the existing error code/action envelope.

## Database and upgrade

Migration `0020_registered_ingestion` adds `sessions.registered_document` and
`session_segments.metadata_json` for historical registered documents, including offsets and omitted fields.
JSONB may normalize numeric representations, so this does not preserve every
original canonical request identity. A manifest marker distinguishes registry
rows. Legacy measurement columns become nullable only for registry rows; shape
checks continue requiring them on legacy rows. Existing foreign keys, RLS policies
and grants remain in force. SQL files 0001–0019 are unchanged.

Apply the complete migration plan to a restored copy before using the new runtime.
The new SQL converges and the migration ledger pins its checksum. JSON writes use
UTF-8 text without ASCII escapes, including on SQL_ASCII databases. Old runtimes
cannot read neutral sessions after such sessions have been written: rollback needs
the pre-upgrade backup, not merely an executable downgrade.

## Acceptance and next gate

The automated suite exercises the real seed constructor over temporary PostgreSQL
role pools (tenant, activation, platform), in UTF8 and SQL_ASCII: migration/re-run,
HTTP create/replay/upload/complete/replay, full document readback, noncanonical UUID
spelling, Unicode config and tenant RLS. HTTP negatives cover terminal ownership,
unknown schemas, undeclared fields, digest failures, metadata conflicts and offsets.
Legacy raw/insole tests and published contract checks run with the whole suite.

PR #106 merged on 2026-11-03. Before a live switch, release approval, the immutable
0.9.1 artifact,
restored-host rehearsal, three-product regression, diagnostics upload/receipt/replay,
TLS/rollback evidence and a final user confirmation are still required. PR #102 subsequently aligned its in-process gait smoke regression to successful
INGESTED/receipt checks; the original 0.9.0 422 evidence remains historical. This
source regression does not replace released-wheel or remote TLS evidence.
RAY-950 PR #103 independently supplies the PostgreSQL conflict-completion guard;
validate the final merged candidate with that change present.

## RAY-953 R2 forward integration

Migration `0020_registered_ingestion` is immutable. `0021_registry_ingestion`
keeps its existing rows as `input_format=registry-jsonb`, retaining the original
JSONB columns and leaving the new request text and digest NULL. Their readback
and replay retain the 0.9.1 behavior: a normalized historical numeric value can
produce a different reconstructed digest, so even an original request may conflict.
The upgrade cannot recover lost numeric spelling and does not rewrite idempotency
records or completed manifest digests. A different key does not bypass session
identity comparison. No automated historical identity repair is performed.

New neutral requests use `input_format=registry`, original JSON text and its stable
digest. A JSONB mirror preserves identity-column binding, but is not the source of
canonical identity. Old raw/insole rows remain `legacy`. Strict core insole is now
admitted through the registry; old insole business fields explicitly select the
full legacy boundary. Injected schemas use the same parser and receipt verification.
Public `Registered*` DTO entry points remain supported and retain their terminal-only,
null-site session restriction; the HTTP R2 core boundary retains its authenticated
installation, exact site, active terminal, license and recovery checks. Capture
authorization remains incompatible with neutral core requests.

The default insole/raw quality gate still requires VALID; gait optional quality
remains UNKNOWN. Registry timestamps without an offset retain their original string
and project to no SQL instant; the server does not infer a timezone. Historical
0020 timestamp columns are not rewritten by the migration. Preserving a historical
SQL projection does not confirm its timezone or recover the original instant;
only new writes use the unknown-instant-to-NULL policy.

Upgrade regressions seed predecessor records using only columns available in the
0020 schema and then apply 0021 over real UTF8 and SQL_ASCII PostgreSQL databases.
They cover receiving/completed sessions, original/new idempotency keys, numeric
normalization and concurrent creation. This is database upgrade verification,
not an end-to-end run of the predecessor executable.
