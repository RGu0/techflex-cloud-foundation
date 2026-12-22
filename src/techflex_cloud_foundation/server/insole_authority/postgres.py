"""PostgreSQL persistence for insole-use certificates (RAY-1171).

Uses the activation role pool, as terminal management does. Institution rows
are RLS-scoped; ``writer`` takes a transaction-scoped advisory lock per tenant
so one institution's epoch changes are serial. Organisation and terminal
numbers are globally UNIQUE: a collision rolls back only its savepoint.
Device ownership is routed through ``device.insole_owner_directory``, an
opaque table (device number and tenant only) whose primary key makes the
first institution the owner.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any
from uuid import UUID

from techflex_cloud_foundation.server.postgres import pool_transaction, tenant_transaction

from .repository import (
    ClaimResult,
    InsoleOwnershipRecord,
    OrgRecord,
    TabletRecord,
    TakeoverRecord,
)

_TWO_64 = 2**64
_TWO_63 = 2**63


def to_db(value: int) -> int:
    """u64 to the bigint with the same 64 bits."""
    return value - _TWO_64 if value >= _TWO_63 else value


def from_db(value: int) -> int:
    return value + _TWO_64 if value < 0 else value


def _unique_violation(exc: BaseException) -> bool:
    return getattr(exc, "sqlstate", None) == "23505"


def _org(row: Any) -> OrgRecord:
    return OrgRecord(
        tenant_id=row["tenant_id"],
        org=from_db(row["org"]),
        epoch=row["epoch"],
        min_epoch=row["min_epoch"],
        pending_min_epoch=row["pending_min_epoch"],
        pending_since=row["pending_since"],
        supervisor_password_hash=row["supervisor_password_hash"],
        supervisor_generation=row["supervisor_generation"],
        failed_attempts=row["failed_attempts"],
        failed_window_start=row["failed_window_start"],
        updated_at=row["updated_at"],
    )


def _tablet(row: Any) -> TabletRecord:
    return TabletRecord(
        tenant_id=row["tenant_id"],
        client_installation_id=row["client_installation_id"],
        tablet=from_db(row["tablet"]),
        public_key=None if row["public_key"] is None else bytes(row["public_key"]),
        certificate_epoch=row["certificate_epoch"],
        supervisor_public_key=(
            None if row["supervisor_public_key"] is None else bytes(row["supervisor_public_key"])
        ),
        supervisor_generation=row["supervisor_generation"],
        supervisor_certificate_epoch=row["supervisor_certificate_epoch"],
        retired_at=row["retired_at"],
        updated_at=row["updated_at"],
    )


def _insole(row: Any) -> InsoleOwnershipRecord:
    return InsoleOwnershipRecord(
        tenant_id=row["tenant_id"],
        device=from_db(row["device"]),
        claimed_at=row["claimed_at"],
        claimed_by=row["claimed_by"],
        identity_key=None if row["identity_key"] is None else bytes(row["identity_key"]),
        identity_reported_at=row["identity_reported_at"],
    )


_ORG_COLUMNS = (
    "tenant_id,org,epoch,min_epoch,pending_min_epoch,pending_since,"
    "supervisor_password_hash,supervisor_generation,failed_attempts,"
    "failed_window_start,updated_at"
)
_TABLET_COLUMNS = (
    "tenant_id,client_installation_id,tablet,public_key,certificate_epoch,"
    "supervisor_public_key,supervisor_generation,supervisor_certificate_epoch,"
    "retired_at,updated_at"
)


def _org_values(record: OrgRecord) -> tuple[Any, ...]:
    return (
        record.tenant_id, to_db(record.org), record.epoch, record.min_epoch,
        record.pending_min_epoch, record.pending_since, record.supervisor_password_hash,
        record.supervisor_generation, record.failed_attempts, record.failed_window_start,
        record.updated_at,
    )


def _tablet_values(record: TabletRecord) -> tuple[Any, ...]:
    return (
        record.tenant_id, record.client_installation_id, to_db(record.tablet),
        record.public_key, record.certificate_epoch, record.supervisor_public_key,
        record.supervisor_generation, record.supervisor_certificate_epoch,
        record.retired_at, record.updated_at,
    )


class _PostgresAuthorityTransaction:
    def __init__(self, connection: Any, tenant_id: UUID) -> None:
        self._connection = connection
        self._tenant = tenant_id

    async def org(self) -> OrgRecord | None:
        row = await self._connection.fetchrow(
            "SELECT * FROM iam.insole_authority_orgs WHERE tenant_id=$1", self._tenant
        )
        return None if row is None else _org(row)

    async def insert_org(self, record: OrgRecord) -> bool:
        try:
            async with self._connection.transaction():
                await self._connection.execute(
                    f"INSERT INTO iam.insole_authority_orgs ({_ORG_COLUMNS}) "
                    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                    *_org_values(record),
                )
        except Exception as exc:
            if _unique_violation(exc):
                return False
            raise
        return True

    async def update_org(self, record: OrgRecord) -> None:
        await self._connection.execute(
            """UPDATE iam.insole_authority_orgs SET
                 epoch=$3,min_epoch=$4,pending_min_epoch=$5,pending_since=$6,
                 supervisor_password_hash=$7,supervisor_generation=$8,
                 failed_attempts=$9,failed_window_start=$10,updated_at=$11
               WHERE tenant_id=$1 AND org=$2""",
            *_org_values(record),
        )

    async def tablets(self) -> tuple[TabletRecord, ...]:
        rows = await self._connection.fetch(
            "SELECT * FROM iam.insole_authority_terminals WHERE tenant_id=$1 ORDER BY tablet",
            self._tenant,
        )
        return tuple(_tablet(row) for row in rows)

    async def insert_tablet(self, record: TabletRecord) -> bool:
        """Insert, or renumber a retired row of the same terminal."""
        try:
            async with self._connection.transaction():
                await self._connection.execute(
                    f"INSERT INTO iam.insole_authority_terminals ({_TABLET_COLUMNS}) "
                    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) "
                    "ON CONFLICT (tenant_id,client_installation_id) DO UPDATE SET "
                    "tablet=EXCLUDED.tablet,public_key=EXCLUDED.public_key,"
                    "certificate_epoch=EXCLUDED.certificate_epoch,"
                    "supervisor_public_key=EXCLUDED.supervisor_public_key,"
                    "supervisor_generation=EXCLUDED.supervisor_generation,"
                    "supervisor_certificate_epoch=EXCLUDED.supervisor_certificate_epoch,"
                    "retired_at=EXCLUDED.retired_at,updated_at=EXCLUDED.updated_at",
                    *_tablet_values(record),
                )
        except Exception as exc:
            if _unique_violation(exc):
                return False
            raise
        return True

    async def update_tablet(self, record: TabletRecord) -> None:
        await self._connection.execute(
            """UPDATE iam.insole_authority_terminals SET
                 public_key=$4,certificate_epoch=$5,supervisor_public_key=$6,
                 supervisor_generation=$7,supervisor_certificate_epoch=$8,
                 retired_at=$9,updated_at=$10
               WHERE tenant_id=$1 AND client_installation_id=$2 AND tablet=$3""",
            *_tablet_values(record),
        )

    async def claim_device(
        self, device: int, *, claimed_at: datetime, claimed_by: UUID
    ) -> ClaimResult:
        if await self.insole(device) is not None:
            return "own"
        try:
            async with self._connection.transaction():
                await self._connection.execute(
                    "INSERT INTO device.insole_owner_directory (device,tenant_id,claimed_at) "
                    "VALUES ($1,$2,$3)",
                    to_db(device), self._tenant, claimed_at,
                )
        except Exception as exc:
            if _unique_violation(exc):
                return "foreign"
            raise
        await self._connection.execute(
            "INSERT INTO device.insole_authority_insoles "
            "(tenant_id,device,claimed_at,claimed_by) VALUES ($1,$2,$3,$4)",
            self._tenant, to_db(device), claimed_at, claimed_by,
        )
        return "new"

    async def insole(self, device: int) -> InsoleOwnershipRecord | None:
        row = await self._connection.fetchrow(
            "SELECT * FROM device.insole_authority_insoles WHERE tenant_id=$1 AND device=$2",
            self._tenant, to_db(device),
        )
        return None if row is None else _insole(row)

    async def insoles(self) -> tuple[InsoleOwnershipRecord, ...]:
        rows = await self._connection.fetch(
            "SELECT * FROM device.insole_authority_insoles WHERE tenant_id=$1 ORDER BY device",
            self._tenant,
        )
        return tuple(_insole(row) for row in rows)

    async def update_insole(self, record: InsoleOwnershipRecord) -> None:
        await self._connection.execute(
            "UPDATE device.insole_authority_insoles SET identity_key=$3,identity_reported_at=$4 "
            "WHERE tenant_id=$1 AND device=$2",
            record.tenant_id, to_db(record.device), record.identity_key,
            record.identity_reported_at,
        )

    async def add_takeover(self, record: TakeoverRecord) -> None:
        await self._connection.execute(
            """INSERT INTO device.insole_takeover_records
               (record_id,tenant_id,device,mode,right_seq,previous_holder,
                client_installation_id,occurred_at,received_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)""",
            record.record_id, record.tenant_id, to_db(record.device), record.mode,
            record.right_seq,
            None if record.previous_holder is None else to_db(record.previous_holder),
            record.client_installation_id, record.occurred_at, record.received_at,
        )


class PostgresInsoleAuthorityRepository:
    def __init__(self, pool: Any) -> None:
        self._pool = pool

    @asynccontextmanager
    async def writer(self, tenant_id: UUID) -> AsyncIterator[_PostgresAuthorityTransaction]:
        async with tenant_transaction(self._pool, tenant_id) as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 1171))", str(tenant_id)
            )
            yield _PostgresAuthorityTransaction(connection, tenant_id)

    async def tablets(self, tenant_id: UUID) -> tuple[TabletRecord, ...]:
        async with tenant_transaction(self._pool, tenant_id) as connection:
            return await _PostgresAuthorityTransaction(connection, tenant_id).tablets()

    async def device_owner(self, device: int) -> UUID | None:
        async with pool_transaction(self._pool) as connection:
            value = await connection.fetchval(
                "SELECT tenant_id FROM device.insole_owner_directory WHERE device=$1",
                to_db(device),
            )
        return None if value is None else UUID(str(value))

    async def release_device(self, tenant_id: UUID, device: int) -> bool:
        async with tenant_transaction(self._pool, tenant_id) as connection:
            deleted = await connection.fetchval(
                "WITH gone AS (DELETE FROM device.insole_authority_insoles "
                "WHERE tenant_id=$1 AND device=$2 RETURNING 1) SELECT count(*) FROM gone",
                tenant_id, to_db(device),
            )
            await connection.execute(
                "DELETE FROM device.insole_owner_directory WHERE device=$1 AND tenant_id=$2",
                to_db(device), tenant_id,
            )
        return bool(deleted)

    async def reset_identity(self, tenant_id: UUID, device: int) -> bool:
        async with tenant_transaction(self._pool, tenant_id) as connection:
            result = await connection.execute(
                "UPDATE device.insole_authority_insoles "
                "SET identity_key=NULL,identity_reported_at=NULL "
                "WHERE tenant_id=$1 AND device=$2",
                tenant_id, to_db(device),
            )
        return str(result).endswith(" 1")


__all__ = ["PostgresInsoleAuthorityRepository", "from_db", "to_db"]
