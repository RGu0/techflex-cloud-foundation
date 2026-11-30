"""Controlled review and publication for integration foot-pressure captures."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
import json
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StrictBool, model_validator

from techflex_cloud_foundation.contracts.access_control import PlatformRole
from techflex_cloud_foundation.contracts.cloud import Sha256Hex
from techflex_cloud_foundation.platform_errors import (
    IdempotencyConflict,
    RequestContractError,
    TenantAccessDenied,
)
from techflex_cloud_foundation.server.access_auth import PlatformAccessContext
from techflex_cloud_foundation.server.ingestion_service import (
    IngestionService,
    PendingCaptureArtifacts,
)
from techflex_cloud_foundation.server.postgres import tenant_transaction
from techflex_cloud_foundation.server.principal import IngestionPrincipal

ReviewVerdict = Literal["VALID", "INVALID"]


class PendingReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    manifest_sha256: Sha256Hex
    verdict: ReviewVerdict
    completed: tuple[StrictBool, StrictBool, StrictBool, StrictBool]

    @model_validator(mode="after")
    def require_completed_stages(self) -> PendingReviewRequest:
        if self.verdict == "VALID" and not all(self.completed):
            raise ValueError("a valid review requires all four completed stages")
        return self


class ReviewRecord(BaseModel):
    verdict: ReviewVerdict
    decided_at: datetime
    report: dict[str, Any] | None = None

    @property
    def report_status(self) -> Literal["READY", "UNAVAILABLE", "PENDING"]:
        if self.report is not None:
            return "READY"
        return "PENDING" if self.verdict == "VALID" else "UNAVAILABLE"


class ReviewRepository(Protocol):
    async def get(
        self, terminal: IngestionPrincipal, session_id: UUID, manifest_sha256: str,
    ) -> ReviewRecord | None: ...

    async def decide(
        self, terminal: IngestionPrincipal, session_id: UUID, request: PendingReviewRequest,
        actor_id: UUID,
    ) -> ReviewRecord: ...

    async def publish(
        self, terminal: IngestionPrincipal, session_id: UUID, request: PendingReviewRequest,
        report: dict[str, Any],
    ) -> ReviewRecord: ...


ReportProcessor = Callable[
    [IngestionPrincipal, UUID, PendingReviewRequest, PendingCaptureArtifacts],
    Awaitable[dict[str, Any] | None],
]


class PendingReviewConfiguration:
    def __init__(
        self, allowed_tenants: frozenset[UUID], processor: ReportProcessor,
        *, key_id: str, key_public_pem: str,
    ) -> None:
        if not allowed_tenants or not key_id or not key_public_pem:
            raise ValueError("pending review requires allowed tenants and a public receiver key")
        self.allowed_tenants = allowed_tenants
        self.processor = processor
        self.key_id = key_id
        self.key_public_pem = key_public_pem


class PendingReviewService:
    def __init__(
        self, ingestion: IngestionService, repository: ReviewRepository,
        processor: ReportProcessor, *, allowed_tenants: frozenset[UUID],
        key_id: str = "", key_public_pem: str = "",
    ) -> None:
        self._ingestion = ingestion
        self._repository = repository
        self._processor = processor
        self._allowed_tenants = allowed_tenants
        self._key_id = key_id
        self._key_public_pem = key_public_pem

    def public_key(self, terminal: IngestionPrincipal) -> dict[str, str]:
        terminal.ensure_can_upload()
        if terminal.tenant_id not in self._allowed_tenants or not self._key_id:
            raise TenantAccessDenied("当前机构未开启 integration 会话判定")
        return {"key_id": self._key_id, "public_key_pem": self._key_public_pem}

    async def submit(
        self, terminal: IngestionPrincipal, reviewer: PlatformAccessContext, session_id: UUID,
        request: PendingReviewRequest,
    ) -> ReviewRecord:
        terminal.ensure_can_upload()
        if (
            terminal.tenant_id not in self._allowed_tenants
            or reviewer.expires_at <= datetime.now(UTC)
            or PlatformRole.OWNER not in reviewer.roles
        ):
            raise TenantAccessDenied("当前凭据没有 integration 会话判定权限")
        existing = await self.status(terminal, session_id, request.manifest_sha256)
        if existing is not None and existing.verdict != request.verdict:
            raise IdempotencyConflict("该会话已记录不同判定")
        recorded = await self._repository.decide(
            terminal, session_id, request, reviewer.platform_identity_id,
        )
        if recorded.verdict != "VALID" or recorded.report is not None:
            return recorded
        artifacts = await self._ingestion.read_pending_artifacts(
            terminal, session_id, request.manifest_sha256,
        )
        report = await self._processor(terminal, session_id, request, artifacts)
        if report is None:
            return recorded
        if (
            report.get("session_id") not in (str(session_id), session_id.hex)
            or report.get("kind") != "BASIC"
            or report.get("status") != "BASIC_READY"
        ):
            raise RequestContractError("派生报告与待判定会话不匹配")
        await self._ingestion.require_pending_capture(terminal, session_id, request.manifest_sha256)
        return await self._repository.publish(terminal, session_id, request, report)

    async def status(
        self, terminal: IngestionPrincipal, session_id: UUID, manifest_sha256: str,
    ) -> ReviewRecord | None:
        if terminal.tenant_id not in self._allowed_tenants:
            raise TenantAccessDenied("当前机构未开启 integration 会话判定")
        await self._ingestion.require_pending_capture(terminal, session_id, manifest_sha256)
        return await self._repository.get(terminal, session_id, manifest_sha256)


class PostgresPendingReviewRepository:
    """Persist the actor and verdict before processing, publish at most once."""

    def __init__(self, pool: Any) -> None:
        self._pool = pool

    async def get(
        self, terminal: IngestionPrincipal, session_id: UUID, manifest_sha256: str,
    ) -> ReviewRecord | None:
        async with tenant_transaction(self._pool, terminal.tenant_id) as connection:
            row = await connection.fetchrow(
                """
                SELECT r.verdict, r.decided_at, r.report,
                       EXISTS (
                         SELECT 1 FROM ops.session_holds h
                         WHERE h.tenant_id=$1 AND h.session_id=$2 AND h.state='HELD'
                       ) AS held
                FROM (SELECT 1) AS request
                LEFT JOIN ops.ffp_pending_reviews r
                  ON r.tenant_id=$1 AND r.session_id=$2 AND r.manifest_sha256=$3
                """,
                terminal.tenant_id, session_id, manifest_sha256,
            )
            if row["held"]:
                raise TenantAccessDenied("当前会话已暂停审核和报告访问")
            return self._record(row) if row["verdict"] is not None else None

    async def decide(
        self, terminal: IngestionPrincipal, session_id: UUID, request: PendingReviewRequest,
        actor_id: UUID,
    ) -> ReviewRecord:
        async with tenant_transaction(self._pool, terminal.tenant_id) as connection:
            await connection.execute(
                """
                INSERT INTO ops.ffp_pending_reviews
                    (tenant_id, session_id, manifest_sha256, actor_id, verdict, completed)
                VALUES ($1,$2,$3,$4,$5,$6)
                ON CONFLICT (tenant_id, session_id) DO NOTHING
                """,
                terminal.tenant_id, session_id, request.manifest_sha256, actor_id,
                request.verdict, list(request.completed),
            )
            row = await connection.fetchrow(
                """
                SELECT manifest_sha256, verdict, completed, decided_at, report
                FROM ops.ffp_pending_reviews WHERE tenant_id=$1 AND session_id=$2
                """,
                terminal.tenant_id, session_id,
            )
            if (
                row is None
                or row["manifest_sha256"] != request.manifest_sha256
                or row["verdict"] != request.verdict
                or tuple(row["completed"]) != request.completed
            ):
                raise IdempotencyConflict("该会话已记录不同判定")
            return self._record(row)

    async def publish(
        self, terminal: IngestionPrincipal, session_id: UUID, request: PendingReviewRequest,
        report: dict[str, Any],
    ) -> ReviewRecord:
        encoded = json.dumps(report, allow_nan=False, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > 2 * 1024 * 1024:
            raise RequestContractError("派生报告超过存储上限")
        async with tenant_transaction(self._pool, terminal.tenant_id) as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text || ':' ||"
                " $2::uuid::text, 0))",
                terminal.tenant_id, session_id,
            )
            row = await connection.fetchrow(
                """
                UPDATE ops.ffp_pending_reviews r
                SET report=COALESCE(r.report,$4::jsonb), published_at=COALESCE(r.published_at,now())
                WHERE r.tenant_id=$1 AND r.session_id=$2 AND r.manifest_sha256=$3
                  AND r.verdict='VALID' AND NOT EXISTS (
                    SELECT 1 FROM ops.session_holds h
                    WHERE h.tenant_id=$1 AND h.session_id=$2 AND h.state='HELD'
                  )
                RETURNING r.verdict, r.decided_at, r.report
                """,
                terminal.tenant_id, session_id, request.manifest_sha256, encoded,
            )
            if row is None:
                raise TenantAccessDenied("当前会话不允许发布派生报告")
            return self._record(row)

    @staticmethod
    def _record(row: Any) -> ReviewRecord:
        report = row["report"]
        return ReviewRecord(
            verdict=row["verdict"], decided_at=row["decided_at"],
            report=json.loads(report) if isinstance(report, str) else report,
        )
