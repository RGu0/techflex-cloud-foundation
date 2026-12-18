from __future__ import annotations

from collections.abc import AsyncIterable
from datetime import UTC, datetime
import logging
from typing import Any, cast
from uuid import UUID

from techflex_cloud_foundation.contracts.capture_grants import SessionAuthorization
from techflex_cloud_foundation.contracts.client_sync import canonical_sha256
from techflex_cloud_foundation.contracts.cloud import (
    MANIFEST_SCHEMA_FOR_PAYLOAD,
    AnySegmentMetadata,
    AnySessionCreateRequest,
    AnySessionManifest,
    ManifestCompletionResponse,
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
    parse_session,
)
from techflex_cloud_foundation.server.principal import (
    IngestionPrincipal,
    coerce_ingestion_principal,
)
from techflex_cloud_foundation.server.segment_store import SegmentObjectStore as ObjectStore

_LOGGER = logging.getLogger(__name__)

# CP-06 completion receipt: the eligibility decision recorded on every
# completed manifest. Bump the policy version when the gates change.
COMPLETION_ELIGIBILITY_POLICY_VERSION = "seed-completion-eligibility/1"
_COMPLETION_ELIGIBILITY_REASON = (
    "principal can_upload; manifest digest matched; schema supported; local quality gate VALID"
)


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
        allow_nonvalid_force_plate_archive: bool = False,
    ) -> None:
        self._repository = repository
        self._objects = object_store
        self._allow_nonvalid_force_plate_archive = allow_nonvalid_force_plate_archive
        self.payload_registry = payload_registry or default_payload_schema_registry()
        self._quality_gate_schemas = frozenset(
            {"raw-segment/1", "insole-session-archive/1"}
            if quality_gate_schemas is None else quality_gate_schemas
        )
        self._payload_schemas = frozenset(
            supported_payload_schemas if supported_payload_schemas is not None
            else self.payload_registry.schema_ids
        )
        self._manifest_schemas = frozenset(
            supported_manifest_schemas if supported_manifest_schemas is not None
            else (self.payload_registry.get(s).manifest_schema for s in self._payload_schemas)
        )

    @property
    def nonvalid_archive_available(self) -> bool:
        return (
            self._allow_nonvalid_force_plate_archive
            and "raw-segment/1" in self._payload_schemas
            and MANIFEST_SCHEMA_FOR_PAYLOAD["raw-segment/1"] in self._manifest_schemas
        )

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
        archive_only = (
            self._allow_nonvalid_force_plate_archive
            and manifest.schema_version == MANIFEST_SCHEMA_FOR_PAYLOAD["raw-segment/1"]
            and manifest.local_quality_outcome in {
                ValidityStatus.INVALID, ValidityStatus.INCOMPLETE,
            }
        )
        if not archive_only and (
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
        expected_schema = (
            self.payload_registry.get(session_schema).manifest_schema
            if isinstance(session.request, RegistryDocument)
            else MANIFEST_SCHEMA_FOR_PAYLOAD.get(session_schema)
        )
        if expected_schema != manifest.schema_version:
            raise SchemaUnsupported(
                "最终清单模式与会话模式不一致",
                session_schema=session_schema,
                manifest_schema=manifest.schema_version,
            )
        # An alternate registry may reuse a manifest schema for an unrelated device.
        if archive_only and session_schema != "raw-segment/1":
            raise SchemaUnsupported("原始采集归档只支持足压分段")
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
                    eligibility_reason=(
                        "principal can_upload; manifest digest matched; original segments archived"
                        if archive_only else
                        "principal can_upload; manifest digest matched; schema supported; "
                        "no quality admission gate for this schema"
                        if isinstance(manifest, RegistryDocument)
                        and manifest.payload_schema not in self._quality_gate_schemas
                        else _COMPLETION_ELIGIBILITY_REASON
                    ),
                    eligibility_policy_version=(
                        "ffp-raw-archive-eligibility/1" if archive_only else
                        "registry-completion-eligibility/1"
                        if isinstance(manifest, RegistryDocument)
                        else COMPLETION_ELIGIBILITY_POLICY_VERSION
                    ),
                    completed_at=datetime.now(UTC),
                    archive_only=archive_only,
                ),
            )
        except Exception:
            if not await self._repository.object_is_referenced(
                context.tenant_id, stored.object_key
            ):
                await self._discard(stored.object_key)
            raise

    async def get_status(
        self, context: IngestionPrincipal | TerminalContext, session_id: UUID
    ) -> SessionStatusResponse:
        context = coerce_ingestion_principal(context)
        context.ensure_can_upload()
        await self._session(context, session_id)
        return cast("SessionStatusResponse", await self._repository.status(context, session_id))
