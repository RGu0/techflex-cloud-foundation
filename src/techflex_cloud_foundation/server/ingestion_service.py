from __future__ import annotations

from collections.abc import AsyncIterable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
import logging
from typing import Any, cast
from uuid import UUID

from techflex_cloud_foundation.contracts.capture_grants import SessionAuthorization
from techflex_cloud_foundation.contracts.client_sync import canonical_sha256
from techflex_cloud_foundation.contracts.cloud import (
    MANIFEST_SCHEMA_FOR_PAYLOAD,
    PENDING_FORCE_PLATE_MANIFEST_SCHEMA,
    PENDING_FORCE_PLATE_PAYLOAD_SCHEMA,
    AnySegmentMetadata,
    AnySessionCreateRequest,
    AnySessionManifest,
    IngestStatus,
    ManifestCompletionResponse,
    PendingForcePlateManifest,
    ReceivedSegment,
    SegmentAcknowledgement,
    SegmentListResponse,
    SegmentReceiptStatus,
    SessionCreateResponse,
    SessionStatusResponse,
    ValidityStatus,
)
from techflex_cloud_foundation.object_store import ObjectStoreError, ObjectStoreRequestFailed
from techflex_cloud_foundation.payload_contracts import (
    PayloadSchemaRegistry,
    default_payload_schema_registry,
    register_pending_force_plate_schema,
)
from techflex_cloud_foundation.platform_errors import (
    DigestMismatch,
    QualityGateRejected,
    SchemaUnsupported,
    SegmentDigestConflict,
    TenantAccessDenied,
)
from techflex_cloud_foundation.server.auth import TerminalContext
from techflex_cloud_foundation.server.ingestion_contracts import (
    RegistryDocument,
    adapt_public_registered,
    parse_registered,
    parse_session,
)
from techflex_cloud_foundation.server.principal import (
    IngestionPrincipal,
    coerce_ingestion_principal,
)
from techflex_cloud_foundation.server.segment_store import SegmentObjectStore as ObjectStore
from techflex_cloud_foundation.server.segment_store import manifest_object_key, segment_object_key

_LOGGER = logging.getLogger(__name__)

# CP-06 completion receipt: the eligibility decision recorded on every
# completed manifest. Bump the policy version when the gates change.
COMPLETION_ELIGIBILITY_POLICY_VERSION = "seed-completion-eligibility/1"
_COMPLETION_ELIGIBILITY_REASON = (
    "principal can_upload; manifest digest matched; schema supported; local quality gate VALID"
)
_PENDING_ELIGIBILITY_REASON = (
    "principal can_upload; manifest digest matched; awaiting authorized data-side review"
)
_MAX_PENDING_CAPTURE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class PendingCaptureArtifacts:
    manifest_sha256: str
    manifest: PendingForcePlateManifest
    segments: dict[int, bytes]


def _require_terminal_request(
    context: IngestionPrincipal, request: AnySessionCreateRequest,
) -> None:
    # RAY-728 D2/D4: an activated terminal creates sessions only as itself,
    # and terminal activation carries no site.
    if not context.terminal_access:
        return
    if (
        request.terminal_id != context.terminal_id
        or request.client_installation_id != context.terminal_id
    ):
        raise TenantAccessDenied("会话终端与终端凭据不一致", terminal_id=str(request.terminal_id))
    if request.site_id is not None:
        raise TenantAccessDenied("终端会话不支持站点")


class IngestionService:
    def __init__(
        self,
        repository: Any,
        object_store: ObjectStore,
        *,
        supported_payload_schemas: set[str] | None = None,
        supported_manifest_schemas: set[str] | None = None,
        payload_registry: PayloadSchemaRegistry | None = None,
        quality_gate_schemas: set[str] | None = None,
        allow_pending_force_plate: bool = False,
        pending_force_plate_tenants: frozenset[UUID] | None = None,
    ) -> None:
        self._repository = repository
        self._objects = object_store
        self._pending_force_plate_tenants = pending_force_plate_tenants
        self.payload_registry = payload_registry or default_payload_schema_registry()
        if allow_pending_force_plate:
            register_pending_force_plate_schema(
                self.payload_registry, payload_schema=PENDING_FORCE_PLATE_PAYLOAD_SCHEMA,
                manifest_schema=PENDING_FORCE_PLATE_MANIFEST_SCHEMA,
            )
        self._quality_gate_schemas = frozenset(
            {"raw-segment/1", "insole-session-archive/1"}
            if quality_gate_schemas is None else quality_gate_schemas
        )
        self._payload_schemas = frozenset(
            supported_payload_schemas if supported_payload_schemas is not None
            else self.payload_registry.schema_ids
        )
        if allow_pending_force_plate:
            self._payload_schemas |= {PENDING_FORCE_PLATE_PAYLOAD_SCHEMA}
        else:
            self._payload_schemas -= {PENDING_FORCE_PLATE_PAYLOAD_SCHEMA}
        self._manifest_schemas = frozenset(
            supported_manifest_schemas if supported_manifest_schemas is not None
            else (self.payload_registry.get(s).manifest_schema for s in self._payload_schemas)
        )
        if allow_pending_force_plate:
            self._manifest_schemas |= {PENDING_FORCE_PLATE_MANIFEST_SCHEMA}
        else:
            self._manifest_schemas -= {PENDING_FORCE_PLATE_MANIFEST_SCHEMA}

    def parse_session(self, document: Any) -> Any:
        return parse_session(document, self.payload_registry)

    async def create_session(
        self,
        context: IngestionPrincipal | TerminalContext,
        request: AnySessionCreateRequest,
        idempotency_key: str,
        authorization: SessionAuthorization | None = None,
    ) -> SessionCreateResponse:
        context = coerce_ingestion_principal(context)
        context.ensure_can_upload()
        request = adapt_public_registered(
            request, registry=self.payload_registry, context=context, authorization=authorization
        )
        if isinstance(request, RegistryDocument):
            if request.client_installation_id != context.terminal_id:
                raise TenantAccessDenied("会话安装与认证终端不一致")
            if authorization is not None:
                raise TenantAccessDenied("中立核心会话不支持硬件采集授权")
        if request.versions.payload_schema not in self._payload_schemas:
            raise SchemaUnsupported(
                "客户端原始分段模式不受支持",
                schema_version=request.versions.payload_schema,
            )
        if (
            request.versions.payload_schema == PENDING_FORCE_PLATE_PAYLOAD_SCHEMA
            and self._pending_force_plate_tenants is not None
            and context.tenant_id not in self._pending_force_plate_tenants
        ):
            raise TenantAccessDenied("当前机构未开启 integration 会话判定")
        _require_terminal_request(context, request)
        return cast(
            "SessionCreateResponse",
            await self._repository.create_session(context, request, idempotency_key, authorization),
        )

    async def _session(self, context: IngestionPrincipal, session_id: UUID) -> Any:
        session = await self._repository.session(context, session_id)
        # RAY-728 D2: a terminal reads and writes only the sessions it created.
        if (
            (context.terminal_access or isinstance(session.request, RegistryDocument))
            and session.request.client_installation_id != context.terminal_id
        ):
            raise TenantAccessDenied("会话不属于当前终端", session_id=str(session_id))
        return session

    async def put_segment(
        self,
        context: IngestionPrincipal | TerminalContext,
        session_id: UUID,
        route_index: int,
        metadata: AnySegmentMetadata,
        chunks: AsyncIterable[bytes],
    ) -> SegmentAcknowledgement:
        context = coerce_ingestion_principal(context)
        context.ensure_can_upload()
        metadata = adapt_public_registered(metadata, registry=self.payload_registry)
        if route_index != metadata.segment_index:
            raise ValueError("route segment index must equal signed metadata index")
        if metadata.payload_schema_version not in self._payload_schemas:
            raise SchemaUnsupported(
                "分段模式不受支持", schema_version=metadata.payload_schema_version
            )
        if metadata.payload_schema_version == PENDING_FORCE_PLATE_PAYLOAD_SCHEMA:
            metadata = parse_registered(
                metadata.model_dump(mode="json"), "segment", PENDING_FORCE_PLATE_PAYLOAD_SCHEMA,
                self.payload_registry,
            )
        session = await self._session(context, session_id)
        if session.request.versions.payload_schema != metadata.payload_schema_version:
            raise SchemaUnsupported(
                "分段模式与会话模式不一致",
                session_schema=session.request.versions.payload_schema,
                segment_schema=metadata.payload_schema_version,
            )
        existing = await self._repository.get_segment(context, session_id, route_index)
        if existing is not None:
            if existing.metadata.sha256 != metadata.sha256 or (
                isinstance(metadata, RegistryDocument)
                and canonical_sha256(existing.metadata) != canonical_sha256(metadata)
            ):
                await self._repository.mark_segment_conflict(context, session_id, route_index)
                raise SegmentDigestConflict(
                    "同一分段索引已存在不同内容",
                    session_id=str(session_id),
                    segment_index=route_index,
                )
            # RAY-1028: a failure recorded by a racing duplicate upload is moot now.
            await self._resolve_object_store_failures(context, session_id, route_index)
            return SegmentAcknowledgement(
                session_id=session_id,
                index=route_index,
                sha256=metadata.sha256,
                status=SegmentReceiptStatus.ACKNOWLEDGED,
                object_key=existing.object_key,
                idempotent_replay=True,
            )
        try:
            stored = await self._objects.put_segment(
                context.tenant_id, session_id, metadata, chunks
            )
        except ObjectStoreRequestFailed as exc:
            await self._record_object_store_failure(context, session_id, route_index, exc)
            raise
        try:
            record = await self._repository.register_segment(
                context, session_id, metadata, stored.object_key
            )
        except SegmentDigestConflict:
            if not await self._repository.object_is_referenced(
                context.tenant_id, stored.object_key
            ):
                await self._discard(stored.object_key)
            await self._repository.mark_segment_conflict(context, session_id, route_index)
            raise
        except Exception:
            if not await self._repository.object_is_referenced(
                context.tenant_id, stored.object_key
            ):
                await self._discard(stored.object_key)
            raise
        return SegmentAcknowledgement(
            session_id=session_id,
            index=route_index,
            sha256=metadata.sha256,
            status=SegmentReceiptStatus.ACKNOWLEDGED,
            object_key=record.object_key,
        )

    async def _record_object_store_failure(
        self,
        context: IngestionPrincipal,
        session_id: UUID,
        segment_index: int | None,
        failure: ObjectStoreRequestFailed,
    ) -> None:
        """RAY-1028: leave a database trace of an object store failure.

        Best effort: if the database cannot take the record either, the client
        still gets the object store's own error, not this one.
        """
        try:
            await self._repository.record_object_store_failure(
                context, session_id, segment_index, failure.safe_evidence()
            )
        except Exception:
            _LOGGER.warning(
                "could not record OBJECT_STORE_FAILURE for session %s segment %s",
                session_id,
                segment_index,
                exc_info=True,
            )

    async def _resolve_object_store_failures(
        self, context: IngestionPrincipal, session_id: UUID, segment_index: int
    ) -> None:
        try:
            await self._repository.resolve_object_store_failures(
                context, session_id, segment_index
            )
        except Exception:
            _LOGGER.warning(
                "could not resolve OBJECT_STORE_FAILURE for session %s segment %s",
                session_id,
                segment_index,
                exc_info=True,
            )

    async def _discard(self, object_key: str) -> None:
        """Delete an unreferenced object after a failure without hiding that failure."""
        try:
            await self._objects.delete(object_key)
        except ObjectStoreError:
            _LOGGER.warning("could not delete unreferenced object after a failure", exc_info=True)

    async def list_segments(
        self, context: IngestionPrincipal | TerminalContext, session_id: UUID
    ) -> SegmentListResponse:
        context = coerce_ingestion_principal(context)
        context.ensure_can_upload()
        await self._session(context, session_id)
        accepted = await self._repository.list_segments(context, session_id)
        indices = [record.metadata.segment_index for record in accepted]
        expected_count = await self._repository.expected_segment_count(context, session_id)
        upper_bound = expected_count if expected_count is not None else max(indices, default=-1) + 1
        received_indices = set(indices)
        return SegmentListResponse(
            session_id=session_id,
            received=tuple(
                ReceivedSegment(
                    index=record.metadata.segment_index,
                    sha256=record.metadata.sha256,
                    status=SegmentReceiptStatus.ACKNOWLEDGED,
                )
                for record in accepted
            ),
            missing=tuple(index for index in range(upper_bound) if index not in received_indices),
        )

    async def complete_session(
        self,
        context: IngestionPrincipal | TerminalContext,
        session_id: UUID,
        manifest: AnySessionManifest,
        expected_sha256: str,
        idempotency_key: str,
    ) -> ManifestCompletionResponse:
        context = coerce_ingestion_principal(context)
        context.ensure_can_upload()
        manifest = adapt_public_registered(manifest, registry=self.payload_registry)
        actual_sha256 = canonical_sha256(manifest)
        if actual_sha256 != expected_sha256:
            raise DigestMismatch(
                "最终清单请求摘要不一致",
                expected=expected_sha256,
                actual=actual_sha256,
            )
        if manifest.schema_version not in self._manifest_schemas:
            raise SchemaUnsupported("最终清单模式不受支持", schema_version=manifest.schema_version)
        pending = isinstance(manifest, PendingForcePlateManifest)
        if not pending and (
            not isinstance(manifest, RegistryDocument)
            or manifest.payload_schema in self._quality_gate_schemas
        ) and manifest.local_quality_outcome is not ValidityStatus.VALID:
            raise QualityGateRejected(
                "未通过本地质量门控的会话不能启动正式分析",
                validity_status=manifest.local_quality_outcome.value,
            )
        session = await self._session(context, session_id)
        # RAY-825: a session completes only with its payload schema's manifest.
        session_schema = session.request.versions.payload_schema
        expected_schema: str | None
        if session_schema == PENDING_FORCE_PLATE_PAYLOAD_SCHEMA:
            expected_schema = PENDING_FORCE_PLATE_MANIFEST_SCHEMA
        elif isinstance(session.request, RegistryDocument):
            expected_schema = self.payload_registry.get(session_schema).manifest_schema
        else:
            expected_schema = MANIFEST_SCHEMA_FOR_PAYLOAD.get(session_schema)
        if expected_schema != manifest.schema_version:
            raise SchemaUnsupported(
                "最终清单模式与会话模式不一致",
                session_schema=session_schema,
                manifest_schema=manifest.schema_version,
            )
        eligibility_reason = _COMPLETION_ELIGIBILITY_REASON
        eligibility_policy = COMPLETION_ELIGIBILITY_POLICY_VERSION
        if pending:
            eligibility_reason = _PENDING_ELIGIBILITY_REASON
            eligibility_policy = "ffp-pending-completion-eligibility/1"
            manifest = parse_registered(
                manifest.model_dump(mode="json"), "manifest", PENDING_FORCE_PLATE_PAYLOAD_SCHEMA,
                self.payload_registry,
            )
        elif isinstance(manifest, RegistryDocument):
            eligibility_policy = "registry-completion-eligibility/1"
            if manifest.payload_schema not in self._quality_gate_schemas:
                eligibility_reason = (
                    "principal can_upload; manifest digest matched; schema supported; "
                    "no quality admission gate for this schema"
                )
        try:
            stored = await self._objects.put_manifest(
                context.tenant_id, session_id, manifest, expected_sha256
            )
        except ObjectStoreRequestFailed as exc:
            await self._record_object_store_failure(context, session_id, None, exc)
            raise
        try:
            return cast(
                "ManifestCompletionResponse",
                await self._repository.complete_manifest(
                    context,
                    session_id,
                    manifest,
                    expected_sha256,
                    stored.object_key,
                    idempotency_key,
                    eligibility_reason=eligibility_reason,
                    eligibility_policy_version=eligibility_policy,
                    completed_at=datetime.now(UTC),
                ),
            )
        except Exception:
            if not await self._repository.object_is_referenced(
                context.tenant_id, stored.object_key
            ):
                await self._discard(stored.object_key)
            raise

    async def require_pending_capture(
        self,
        context: IngestionPrincipal | TerminalContext,
        session_id: UUID,
        manifest_sha256: str,
    ) -> None:
        """Check the terminal binding, receipt and current consent before review."""
        principal = coerce_ingestion_principal(context)
        principal.ensure_can_upload()
        session = await self._session(principal, session_id)
        if session.request.client_installation_id != principal.terminal_id:
            raise TenantAccessDenied("会话不属于当前终端", session_id=str(session_id))
        if (
            PENDING_FORCE_PLATE_PAYLOAD_SCHEMA not in self._payload_schemas
            or session.request.versions.payload_schema != PENDING_FORCE_PLATE_PAYLOAD_SCHEMA
        ):
            raise SchemaUnsupported("会话不支持受控解封")
        if (
            session.ingest_status is not IngestStatus.INGESTED
            or session.manifest_sha256 != manifest_sha256
        ):
            raise DigestMismatch("待判定会话的清单与云端回执不一致")
        if not await self._repository.is_consent_active(
            principal.tenant_id, session.request.consent_record_id,
        ):
            raise TenantAccessDenied("待判定会话的受试者同意不可用")

    async def read_pending_artifacts(
        self,
        context: IngestionPrincipal | TerminalContext,
        session_id: UUID,
        manifest_sha256: str,
    ) -> PendingCaptureArtifacts:
        """Read verified ciphertext for the internal integration reviewer."""
        await self.require_pending_capture(context, session_id, manifest_sha256)
        tenant_id = context.tenant_id
        manifest_bytes = await self._objects.read(
            manifest_object_key(tenant_id, session_id, manifest_sha256)
        )
        if sha256(manifest_bytes).hexdigest() != manifest_sha256:
            raise DigestMismatch("已入库清单的文件摘要不一致")
        manifest = PendingForcePlateManifest.model_validate_json(manifest_bytes)
        if manifest.total_bytes > _MAX_PENDING_CAPTURE_BYTES:
            raise SchemaUnsupported("待判定会话超过解封处理上限")
        segments = {}
        for part in manifest.segments:
            ciphertext = await self._objects.read(
                segment_object_key(tenant_id, session_id, part.index, part.sha256)
            )
            if len(ciphertext) != part.size_bytes or sha256(ciphertext).hexdigest() != part.sha256:
                raise DigestMismatch("已入库分段的文件摘要不一致", index=part.index)
            segments[part.index] = ciphertext
        return PendingCaptureArtifacts(manifest_sha256, manifest, segments)

    async def get_status(
        self, context: IngestionPrincipal | TerminalContext, session_id: UUID
    ) -> SessionStatusResponse:
        context = coerce_ingestion_principal(context)
        context.ensure_can_upload()
        await self._session(context, session_id)
        return cast("SessionStatusResponse", await self._repository.status(context, session_id))
