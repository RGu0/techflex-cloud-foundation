"""Persistence ports for insole-use certificates and the in-memory implementation.

All state of one institution changes inside ``writer(tenant_id)``, which
serializes that institution's writers: epoch, minEpoch and the per-terminal
record of issued epochs move together. Organisation and terminal numbers and
device ownership are unique across institutions; an insert that collides
returns False (numbers) or reports the owner (devices) instead of raising.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Literal, Protocol
from uuid import UUID

ClaimResult = Literal["new", "own", "foreign"]


@dataclass(frozen=True, slots=True)
class OrgRecord:
    tenant_id: UUID
    org: int
    epoch: int
    min_epoch: int
    pending_min_epoch: int | None
    pending_since: datetime | None
    supervisor_password_hash: str | None
    supervisor_generation: int
    failed_attempts: int
    failed_window_start: datetime | None
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class TabletRecord:
    tenant_id: UUID
    client_installation_id: UUID
    tablet: int
    public_key: bytes | None
    certificate_epoch: int | None
    supervisor_public_key: bytes | None
    supervisor_generation: int | None
    supervisor_certificate_epoch: int | None
    retired_at: datetime | None
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class InsoleOwnershipRecord:
    tenant_id: UUID
    device: int
    claimed_at: datetime
    claimed_by: UUID
    identity_key: bytes | None
    identity_reported_at: datetime | None


@dataclass(frozen=True, slots=True)
class TakeoverRecord:
    tenant_id: UUID
    record_id: UUID
    device: int
    mode: str
    right_seq: int
    previous_holder: int | None
    client_installation_id: UUID
    occurred_at: datetime
    received_at: datetime


class AuthorityTransaction(Protocol):
    async def org(self) -> OrgRecord | None: ...

    async def insert_org(self, record: OrgRecord) -> bool: ...

    async def update_org(self, record: OrgRecord) -> None: ...

    async def tablets(self) -> tuple[TabletRecord, ...]: ...

    async def insert_tablet(self, record: TabletRecord) -> bool: ...

    async def update_tablet(self, record: TabletRecord) -> None: ...

    async def claim_device(
        self, device: int, *, claimed_at: datetime, claimed_by: UUID
    ) -> ClaimResult: ...

    async def insole(self, device: int) -> InsoleOwnershipRecord | None: ...

    async def insoles(self) -> tuple[InsoleOwnershipRecord, ...]: ...

    async def update_insole(self, record: InsoleOwnershipRecord) -> None: ...

    async def add_takeover(self, record: TakeoverRecord) -> None: ...


class InsoleAuthorityRepository(Protocol):
    def writer(self, tenant_id: UUID) -> AbstractAsyncContextManager[AuthorityTransaction]: ...

    async def tablets(self, tenant_id: UUID) -> tuple[TabletRecord, ...]: ...

    async def device_owner(self, device: int) -> UUID | None: ...

    async def release_device(self, tenant_id: UUID, device: int) -> bool: ...

    async def reset_identity(self, tenant_id: UUID, device: int) -> bool: ...


class _Shared:
    def __init__(self) -> None:
        self.orgs: dict[UUID, OrgRecord] = {}
        self.tablets: dict[UUID, TabletRecord] = {}
        self.insoles: dict[int, InsoleOwnershipRecord] = {}
        self.takeovers: list[TakeoverRecord] = []
        self.locks: dict[UUID, asyncio.Lock] = {}


class _InMemoryTransaction:
    """Stages writes; ``commit`` publishes them when the block exits cleanly."""

    def __init__(self, shared: _Shared, tenant_id: UUID) -> None:
        self._shared = shared
        self._tenant = tenant_id
        self._org: OrgRecord | None = shared.orgs.get(tenant_id)
        self._tablets = {
            key: row for key, row in shared.tablets.items() if row.tenant_id == tenant_id
        }
        self._insoles = {
            key: row for key, row in shared.insoles.items() if row.tenant_id == tenant_id
        }
        self._new_claims: set[int] = set()
        self._takeovers: list[TakeoverRecord] = []

    async def org(self) -> OrgRecord | None:
        return self._org

    async def insert_org(self, record: OrgRecord) -> bool:
        if any(row.org == record.org for row in self._shared.orgs.values()):
            return False
        self._org = record
        return True

    async def update_org(self, record: OrgRecord) -> None:
        self._org = record

    async def tablets(self) -> tuple[TabletRecord, ...]:
        return tuple(sorted(self._tablets.values(), key=lambda row: row.tablet))

    async def insert_tablet(self, record: TabletRecord) -> bool:
        taken = {row.tablet for key, row in self._shared.tablets.items()
                 if key != record.client_installation_id}
        taken |= {row.tablet for key, row in self._tablets.items()
                  if key != record.client_installation_id}
        if record.tablet in taken:
            return False
        self._tablets[record.client_installation_id] = record
        return True

    async def update_tablet(self, record: TabletRecord) -> None:
        self._tablets[record.client_installation_id] = record

    async def claim_device(
        self, device: int, *, claimed_at: datetime, claimed_by: UUID
    ) -> ClaimResult:
        if device in self._insoles:
            return "own"
        if device in self._shared.insoles:
            return "foreign"
        self._insoles[device] = InsoleOwnershipRecord(
            tenant_id=self._tenant, device=device, claimed_at=claimed_at,
            claimed_by=claimed_by, identity_key=None, identity_reported_at=None,
        )
        self._new_claims.add(device)
        return "new"

    async def insole(self, device: int) -> InsoleOwnershipRecord | None:
        return self._insoles.get(device)

    async def insoles(self) -> tuple[InsoleOwnershipRecord, ...]:
        return tuple(sorted(self._insoles.values(), key=lambda row: row.device))

    async def update_insole(self, record: InsoleOwnershipRecord) -> None:
        self._insoles[record.device] = record

    async def add_takeover(self, record: TakeoverRecord) -> None:
        self._takeovers.append(record)

    def commit(self) -> None:
        if self._org is not None:
            self._shared.orgs[self._tenant] = self._org
        self._shared.tablets.update(self._tablets)
        for device in self._new_claims:
            if device in self._shared.insoles:  # lost a race to another tenant
                raise RuntimeError("device was claimed concurrently")
        self._shared.insoles.update(self._insoles)
        self._shared.takeovers.extend(self._takeovers)


class InMemoryInsoleAuthorityRepository:
    def __init__(self) -> None:
        self._shared = _Shared()

    @property
    def takeovers(self) -> tuple[TakeoverRecord, ...]:
        return tuple(self._shared.takeovers)

    @asynccontextmanager
    async def writer(self, tenant_id: UUID) -> AsyncIterator[_InMemoryTransaction]:
        lock = self._shared.locks.setdefault(tenant_id, asyncio.Lock())
        async with lock:
            transaction = _InMemoryTransaction(self._shared, tenant_id)
            yield transaction
            transaction.commit()

    async def tablets(self, tenant_id: UUID) -> tuple[TabletRecord, ...]:
        return tuple(sorted(
            (row for row in self._shared.tablets.values() if row.tenant_id == tenant_id),
            key=lambda row: row.tablet,
        ))

    async def device_owner(self, device: int) -> UUID | None:
        record = self._shared.insoles.get(device)
        return None if record is None else record.tenant_id

    async def release_device(self, tenant_id: UUID, device: int) -> bool:
        record = self._shared.insoles.get(device)
        if record is None or record.tenant_id != tenant_id:
            return False
        del self._shared.insoles[device]
        return True

    async def reset_identity(self, tenant_id: UUID, device: int) -> bool:
        record = self._shared.insoles.get(device)
        if record is None or record.tenant_id != tenant_id:
            return False
        self._shared.insoles[device] = replace(
            record, identity_key=None, identity_reported_at=None
        )
        return True


__all__ = [
    "AuthorityTransaction",
    "ClaimResult",
    "InMemoryInsoleAuthorityRepository",
    "InsoleAuthorityRepository",
    "InsoleOwnershipRecord",
    "OrgRecord",
    "TabletRecord",
    "TakeoverRecord",
]
