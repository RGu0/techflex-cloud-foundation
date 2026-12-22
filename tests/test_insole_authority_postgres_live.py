"""RAY-1171: insole authority persistence against live PostgreSQL role pools.

Runs the service on the PostgreSQL repositories (activation role, RLS) and
the in-memory ones with the same script, so both implementations agree.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
import hashlib
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from techflex_cloud_foundation.contracts.access_control import PlatformRole
from techflex_cloud_foundation.contracts.insole_authority import (
    BindLicenceRequest,
    InsoleCredentialRequest,
    InsoleIdentityRequest,
    PlatformInsoleActionRequest,
)
from techflex_cloud_foundation.platform_errors import (
    InsoleIdentityChanged,
    InsoleOwnedElsewhere,
    TerminalRevoked,
)
from techflex_cloud_foundation.server.access_auth import (
    PlatformAccessContext,
    TerminalAccessContext,
)
from techflex_cloud_foundation.server.access_control.postgres import PostgresAccessRepository
from techflex_cloud_foundation.server.access_control.repository import (
    InMemoryAccessRepository,
    TenantSeed,
    TerminalRecord,
    TerminalRefreshSessionRecord,
)
from techflex_cloud_foundation.server.insole_authority.postgres import (
    PostgresInsoleAuthorityRepository,
    from_db,
    to_db,
)
from techflex_cloud_foundation.server.insole_authority.repository import (
    InMemoryInsoleAuthorityRepository,
)
from techflex_cloud_foundation.server.insole_authority.service import InsoleAuthorityService
from techflex_cloud_foundation.server.postgres import tenant_transaction
from tests.test_ffp_postgres_access_repository import NOW, _group, _live_dsns
from tests.test_insole_authority import _b64, _p256, _test_signer

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "src/techflex_cloud_foundation/schema/sql/0024_insole_authority.sql"
RLS_TABLES = (
    "iam.insole_authority_orgs",
    "iam.insole_authority_terminals",
    "device.insole_authority_insoles",
    "device.insole_takeover_records",
)
HIGH_DEVICE = "f00084c2e4030337"  # top bit set: stored as a negative bigint


def test_migration_is_additive_rls_scoped_and_least_privilege() -> None:
    sql = MIGRATION.read_text(encoding="utf-8")
    assert sql.startswith("BEGIN;") and sql.rstrip().endswith("COMMIT;")
    assert "DROP " not in sql and "ALTER TABLE iam.access_terminals" not in sql
    for table in RLS_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in sql
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in sql
    assert "REVOKE ALL ON device.insole_owner_directory FROM PUBLIC;" in sql
    assert "TO ffp_tenant_app" not in sql and "TO ffp_platform_app" not in sql
    assert "GRANT ALL" not in sql


def test_u64_round_trips_through_bigint() -> None:
    for value in (1, 2**63 - 1, 2**63, 2**64 - 1, int(HIGH_DEVICE, 16)):
        stored = to_db(value)
        assert -(2**63) <= stored < 2**63
        assert from_db(stored) == value


class _Terminals:
    """The two TerminalAccessService reads the authority needs, over a repository."""

    def __init__(self, repository: Any) -> None:
        self._repository = repository

    async def active_terminal(self, context: TerminalAccessContext) -> TerminalRecord:
        terminal = await self._repository.terminal(context.client_installation_id)
        if terminal is None or terminal.status != "ACTIVE":
            raise TerminalRevoked("terminal was revoked")
        return terminal  # type: ignore[no-any-return]

    writable_terminal = active_terminal


def _context(terminal: TerminalRecord) -> TerminalAccessContext:
    return TerminalAccessContext(
        tenant_id=terminal.tenant_id,
        account_id=terminal.account_id,
        license_id=terminal.license_id,
        client_installation_id=terminal.client_installation_id,
        expires_at=NOW + timedelta(minutes=15),
    )


async def _activate(access: Any, tenant_id, group, name: str) -> TerminalRecord:
    terminal = TerminalRecord(
        tenant_id=tenant_id,
        client_installation_id=uuid4(),
        account_id=group.account_id,
        license_id=group.license_id,
        terminal_name=name,
        platform="android",
        status="ACTIVE",
        refresh_family_id=uuid4(),
        activated_at=NOW,
    )
    session = TerminalRefreshSessionRecord(
        refresh_session_id=uuid4(),
        tenant_id=tenant_id,
        account_id=group.account_id,
        client_installation_id=terminal.client_installation_id,
        refresh_family_id=terminal.refresh_family_id,
        refresh_token_hash=hashlib.sha256(os.urandom(32)).digest(),
        issued_at=NOW,
        idle_expires_at=NOW + timedelta(days=30),
        absolute_expires_at=NOW + timedelta(days=180),
    )
    await access.activate_terminal_atomically(terminal=terminal, session=session)
    return terminal


async def _exercise(access: Any, store: Any) -> None:
    clock = {"now": NOW}
    service = InsoleAuthorityService(
        store, _Terminals(access), access, signer=_test_signer(), now=lambda: clock["now"]
    )
    nonce = os.urandom(32)
    tenants = []
    for index in (71, 72):
        tenant = TenantSeed(uuid4(), f"RAY-1171 clinic {index} {uuid4()}")
        group = _group(index, run_nonce=nonce)
        await access.provision_tenant(tenant, group, created_at=NOW)
        await access.set_terminal_seats(license_id=group.license_id, seats=3, changed_at=NOW)
        tenants.append((tenant.tenant_id, group))
    (tenant_a, group_a), (tenant_b, group_b) = tenants
    a = await _activate(access, tenant_a, group_a, "Front desk")
    b = await _activate(access, tenant_a, group_a, "Gait lab")
    foreign = await _activate(access, tenant_b, group_b, "Elsewhere")

    def key() -> InsoleCredentialRequest:
        return InsoleCredentialRequest(public_key=_b64(_p256()))

    first = await service.credential(_context(a), key())
    second = await service.credential(_context(b), key())
    other = await service.credential(_context(foreign), key())
    assert first.org == second.org != other.org and first.tablet != second.tablet
    assert (first.certificate.epoch, first.certificate.min_epoch) == (1, 1)

    await access.revoke_terminal(
        tenant_id=tenant_a,
        account_id=group_a.account_id,
        client_installation_id=b.client_installation_id,
        revoked_at=NOW,
    )
    renewed = await service.credential(_context(a), key())
    assert (renewed.certificate.epoch, renewed.certificate.min_epoch) == (2, 1)
    assert (await service.credential(_context(a), key())).certificate.min_epoch == 2
    directory = await service.directory(_context(a))
    assert [t.terminal_name for t in directory.terminals] == ["Front desk"]

    bind = BindLicenceRequest(device=HIGH_DEVICE, org_seq=3)
    licence = await service.bind_licence(_context(a), bind)
    assert licence.org == first.org
    with pytest.raises(InsoleOwnedElsewhere):
        await service.bind_licence(_context(foreign), bind)
    istat = _b64(_p256())
    await service.report_identity(
        _context(a), HIGH_DEVICE, InsoleIdentityRequest(identity_key=istat)
    )
    with pytest.raises(InsoleIdentityChanged):
        await service.report_identity(
            _context(a), HIGH_DEVICE, InsoleIdentityRequest(identity_key=_b64(_p256()))
        )
    assert [i.identity_key for i in (await service.directory(_context(a))).insoles] == [istat]
    assert (await service.directory(_context(foreign))).insoles == ()

    operator = PlatformAccessContext(
        platform_identity_id=uuid4(),
        roles=frozenset({PlatformRole.OPERATIONS}),
        token_version=1,
        expires_at=NOW + timedelta(minutes=15),
    )
    await service.platform_release(
        operator, HIGH_DEVICE, PlatformInsoleActionRequest(reason_code="transfer")
    )
    moved = await service.bind_licence(_context(foreign), bind)
    assert moved.org == other.org
    assert (await service.directory(_context(a))).insoles == ()


def test_in_memory_repositories_follow_the_same_script() -> None:
    asyncio.run(_exercise(InMemoryAccessRepository(), InMemoryInsoleAuthorityRepository()))


@pytest.mark.skipif(_live_dsns() is None, reason="three PostgreSQL role DSNs are not configured")
def test_live_repositories_follow_the_same_script_under_rls() -> None:
    async def exercise() -> None:
        import asyncpg

        tenant_dsn, activation_dsn, platform_dsn = _live_dsns() or ("", "", "")
        pools = [
            await asyncpg.create_pool(dsn, min_size=1, max_size=4)
            for dsn in (tenant_dsn, activation_dsn, platform_dsn)
        ]
        try:
            access = PostgresAccessRepository(
                tenant_pool=pools[0], activation_pool=pools[1], platform_pool=pools[2]
            )
            await _exercise(access, PostgresInsoleAuthorityRepository(pools[1]))
            # Under another tenant's context the RLS tables show nothing.
            async with tenant_transaction(pools[1], uuid4()) as connection:
                for table in RLS_TABLES:
                    assert await connection.fetchval(f"SELECT count(*) FROM {table}") == 0
            # The tenant role has no access at all.
            async with pools[0].acquire() as connection:
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await connection.fetchval("SELECT count(*) FROM iam.insole_authority_orgs")
        finally:
            for pool in pools:
                await pool.close()

    asyncio.run(exercise())


def test_public_point_helper_is_uncompressed() -> None:
    raw = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    )
    assert raw[0] == 4 and len(raw) == 65
