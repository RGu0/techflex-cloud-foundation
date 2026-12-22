"""Insole-use certificates, supervisor password and bind licences (RAY-1171).

Smart-insole protocol V1.6 needs the cloud to sign three things: terminal
certificates (§3), supervisor certificates (role bit 0, §8 mode 1) and bind
licences (§9, type 1). Decisions taken with Ray on 2026-12-22:

* No dedicated supervisor tablet. Any terminal may also hold a supervisor key,
  registered after the institution's supervisor password is checked here; the
  key stays on the terminal, encrypted with that password.
* The first institution to ask for a bind licence owns the insole; others are
  refused until Platform operations release it.
* Revoking a terminal or changing the supervisor password raises the epoch at
  once. minEpoch follows when every other terminal has a certificate of the
  new epoch, or after seven days at the latest.

Every change of one institution happens inside the repository's per-tenant
writer. Revocations made elsewhere (terminal management, Platform operations)
are picked up lazily the next time any terminal of the institution calls.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hmac
import secrets
from typing import Any, Final
from uuid import UUID, uuid4

from techflex_cloud_foundation.contracts.access_control import AccountState, PlatformRole
from techflex_cloud_foundation.contracts.insole_authority import (
    SUPERVISOR_REVOCATION_GRACE_DAYS,
    BindLicenceRequest,
    BindLicenceResponse,
    CertificateRole,
    DirectoryInsole,
    DirectoryTerminal,
    InsoleCredentialRequest,
    InsoleCredentialResponse,
    InsoleDirectoryResponse,
    InsoleIdentityRequest,
    InsoleIdentityResponse,
    IssuedCertificate,
    PlatformInsoleActionRequest,
    PlatformInsoleActionResponse,
    SupervisorCredentialRequest,
    SupervisorPasswordRequest,
    SupervisorPasswordResponse,
    TakeoverRecordRequest,
    TakeoverRecordResponse,
)
from techflex_cloud_foundation.contracts.terminal_access import TerminalState
from techflex_cloud_foundation.platform_errors import (
    AccountPasswordRejected,
    InsoleAuthorityKeyInvalid,
    InsoleAuthorityUnavailable,
    InsoleIdentityChanged,
    InsoleNotOwned,
    InsoleOwnedElsewhere,
    RequestContractError,
    ResourceNotFound,
    SupervisorPasswordLocked,
    SupervisorPasswordNotSet,
    SupervisorPasswordRejected,
)
from techflex_cloud_foundation.server.access_auth import (
    PlatformAccessContext,
    TerminalAccessContext,
)
from techflex_cloud_foundation.server.access_control.passwords import (
    hash_password,
    verify_password,
)
from techflex_cloud_foundation.server.access_control.platform_service import (
    PlatformAuthorizationDenied,
)
from techflex_cloud_foundation.server.access_control.repository import (
    AuditEventRecord,
    TerminalRecord,
)

from .codec import (
    LICENCE_BIND,
    ROLE_SUPERVISOR,
    InsoleAuthoritySigner,
    P256KeyInvalid,
    decode_b64,
    encode_b64,
    p256_public_key,
    parse_u64_hex,
    u64_hex,
)
from .repository import (
    AuthorityTransaction,
    InsoleAuthorityRepository,
    OrgRecord,
    TabletRecord,
    TakeoverRecord,
)

_U63: Final = 2**63 - 1  # numbers are stored as PostgreSQL bigint
_WRITE_ROLES: Final = frozenset({PlatformRole.OWNER, PlatformRole.OPERATIONS})


def _random_number() -> int:
    return secrets.randbelow(_U63) + 1


class InsoleAuthorityService:
    _GRACE = timedelta(days=SUPERVISOR_REVOCATION_GRACE_DAYS)
    _FAILED_WINDOW = timedelta(minutes=15)
    _FAILED_LIMIT = 5
    _ALLOCATION_ATTEMPTS = 8

    def __init__(
        self,
        repository: InsoleAuthorityRepository,
        terminal_access: Any,
        access_repository: Any,
        *,
        signer: InsoleAuthoritySigner | None,
        now: Any = None,
        random_number: Any = None,
    ) -> None:
        # ``terminal_access`` supplies ``active_terminal``/``writable_terminal``;
        # ``access_repository`` supplies ``terminal``, ``account`` and ``append_audit``.
        self._repository = repository
        self._terminal_access = terminal_access
        self._access = access_repository
        self._signer = signer
        self._now = now or (lambda: datetime.now(UTC))
        self._random = random_number or _random_number

    # -- terminal operations -------------------------------------------------

    async def credential(
        self, context: TerminalAccessContext, request: InsoleCredentialRequest
    ) -> InsoleCredentialResponse:
        signer = self._signing_key()
        caller: TerminalRecord = await self._terminal_access.active_terminal(context)
        key = _public_key(request.public_key)
        now = self._now()
        states = await self._terminal_states(caller)
        async with self._repository.writer(caller.tenant_id) as tx:
            org = await self._reconciled_org(tx, caller.tenant_id, now, states)
            tablet = await self._tablet(tx, caller, now)
            if tablet.supervisor_public_key is not None and hmac.compare_digest(
                tablet.supervisor_public_key, key
            ):
                raise InsoleAuthorityKeyInvalid("terminal key must differ from the supervisor key")
            tablet = replace(tablet, public_key=key)
            response, org = await self._issue(tx, signer, org, tablet, caller, now)
        return response

    async def supervisor_credential(
        self, context: TerminalAccessContext, request: SupervisorCredentialRequest
    ) -> InsoleCredentialResponse:
        signer = self._signing_key()
        caller: TerminalRecord = await self._terminal_access.active_terminal(context)
        key = _public_key(request.public_key)
        now = self._now()
        rejected = False
        response: InsoleCredentialResponse | None = None
        states = await self._terminal_states(caller)
        async with self._repository.writer(caller.tenant_id) as tx:
            org = await self._reconciled_org(tx, caller.tenant_id, now, states)
            org = self._check_lock(org, now)
            if org.supervisor_password_hash is None:
                await tx.update_org(org)
                raise SupervisorPasswordNotSet("the institution has no supervisor password")
            if not verify_password(request.supervisor_password, org.supervisor_password_hash):
                await tx.update_org(self._failed(org, now))
                rejected = True
            else:
                org = replace(org, failed_attempts=0, failed_window_start=None)
                tablet = await self._tablet(tx, caller, now)
                if tablet.public_key is None:
                    raise InsoleAuthorityKeyInvalid("register the terminal key first")
                if hmac.compare_digest(tablet.public_key, key):
                    raise InsoleAuthorityKeyInvalid(
                        "supervisor key must differ from the terminal key"
                    )
                tablet = replace(
                    tablet,
                    supervisor_public_key=key,
                    supervisor_generation=org.supervisor_generation,
                )
                response, org = await self._issue(tx, signer, org, tablet, caller, now)
        if rejected:
            raise SupervisorPasswordRejected("supervisor password was rejected")
        assert response is not None
        return response

    async def set_supervisor_password(
        self, context: TerminalAccessContext, request: SupervisorPasswordRequest
    ) -> SupervisorPasswordResponse:
        caller: TerminalRecord = await self._terminal_access.active_terminal(context)
        if request.supervisor_password == request.account_password:
            raise RequestContractError("supervisor password must differ from the account password")
        account = await self._access.account(caller.account_id)
        now = self._now()
        rejected = False
        states = await self._terminal_states(caller)
        async with self._repository.writer(caller.tenant_id) as tx:
            org = await self._reconciled_org(tx, caller.tenant_id, now, states)
            org = self._check_lock(org, now)
            if (
                account.status is not AccountState.ACTIVE
                or account.password_hash is None
                or not verify_password(request.account_password, account.password_hash)
            ):
                org = self._failed(org, now)
                rejected = True
            else:
                previous = org.supervisor_password_hash
                org = replace(
                    org,
                    supervisor_password_hash=hash_password(request.supervisor_password),
                    supervisor_generation=org.supervisor_generation + 1,
                    failed_attempts=0,
                    failed_window_start=None,
                    updated_at=now,
                )
                if previous is not None:
                    # Certificates issued under the old password must stop working.
                    org = _raise_epoch(org, now)
            await tx.update_org(org)
        if rejected:
            raise AccountPasswordRejected("account password was rejected")
        return SupervisorPasswordResponse(epoch=org.epoch)

    async def bind_licence(
        self, context: TerminalAccessContext, request: BindLicenceRequest
    ) -> BindLicenceResponse:
        signer = self._signing_key()
        caller: TerminalRecord = await self._terminal_access.writable_terminal(context)
        device = parse_u64_hex(request.device)
        if device == 0:
            raise RequestContractError("device must be non-zero")
        now = self._now()
        states = await self._terminal_states(caller)
        async with self._repository.writer(caller.tenant_id) as tx:
            org = await self._reconciled_org(tx, caller.tenant_id, now, states)
            claim = await tx.claim_device(
                device, claimed_at=now, claimed_by=caller.client_installation_id
            )
            if claim == "foreign":
                raise InsoleOwnedElsewhere("insole belongs to another institution")
            await tx.update_org(org)
        signature = signer.licence(
            kind=LICENCE_BIND, device=device, org=org.org, tablet=0, seq=request.org_seq
        )
        return BindLicenceResponse(
            key_id=signer.key_id,
            device=request.device,
            org=u64_hex(org.org),
            seq=request.org_seq,
            signature=encode_b64(signature),
        )

    async def report_identity(
        self, context: TerminalAccessContext, device_hex: str, request: InsoleIdentityRequest
    ) -> InsoleIdentityResponse:
        caller: TerminalRecord = await self._terminal_access.active_terminal(context)
        device = _device(device_hex)
        key = _public_key(request.identity_key)
        now = self._now()
        async with self._repository.writer(caller.tenant_id) as tx:
            record = await tx.insole(device)
            if record is None:
                raise InsoleNotOwned("insole is not registered to this institution")
            if record.identity_key is None:
                await tx.update_insole(
                    replace(record, identity_key=key, identity_reported_at=now)
                )
            elif not hmac.compare_digest(record.identity_key, key):
                raise InsoleIdentityChanged("insole identity differs from the registered one")
        return InsoleIdentityResponse(device=u64_hex(device), identity_key=request.identity_key)

    async def directory(self, context: TerminalAccessContext) -> InsoleDirectoryResponse:
        caller: TerminalRecord = await self._terminal_access.active_terminal(context)
        now = self._now()
        states = await self._terminal_states(caller)
        async with self._repository.writer(caller.tenant_id) as tx:
            org = await self._reconciled_org(tx, caller.tenant_id, now, states)
            org = _advance(org, await tx.tablets(), now, self._GRACE)
            await tx.update_org(org)
            tablets = [row for row in await tx.tablets() if row.retired_at is None]
            insoles = await tx.insoles()
        terminals = []
        for row in tablets:
            terminal = states.get(row.client_installation_id)
            if terminal is not None and terminal.status == TerminalState.ACTIVE.value:
                terminals.append(
                    DirectoryTerminal(
                        tablet=u64_hex(row.tablet), terminal_name=terminal.terminal_name
                    )
                )
        return InsoleDirectoryResponse(
            org=u64_hex(org.org),
            epoch=org.epoch,
            min_epoch=org.min_epoch,
            supervisor_password_set=org.supervisor_password_hash is not None,
            terminals=tuple(terminals),
            insoles=tuple(
                DirectoryInsole(
                    device=u64_hex(row.device),
                    identity_key=None if row.identity_key is None else encode_b64(row.identity_key),
                )
                for row in insoles
            ),
        )

    async def record_takeover(
        self, context: TerminalAccessContext, request: TakeoverRecordRequest
    ) -> TakeoverRecordResponse:
        caller: TerminalRecord = await self._terminal_access.active_terminal(context)
        device = _device(request.device)
        now = self._now()
        async with self._repository.writer(caller.tenant_id) as tx:
            if await tx.insole(device) is None:
                raise InsoleNotOwned("insole is not registered to this institution")
            await tx.add_takeover(
                TakeoverRecord(
                    tenant_id=caller.tenant_id,
                    record_id=uuid4(),
                    device=device,
                    mode=request.mode.value,
                    right_seq=request.right_seq,
                    previous_holder=(
                        None if request.previous_holder is None
                        else parse_u64_hex(request.previous_holder)
                    ),
                    client_installation_id=caller.client_installation_id,
                    occurred_at=request.occurred_at.astimezone(UTC),
                    received_at=now,
                )
            )
        return TakeoverRecordResponse()

    # -- Platform operations -------------------------------------------------

    async def platform_release(
        self, context: PlatformAccessContext, device_hex: str, request: PlatformInsoleActionRequest
    ) -> PlatformInsoleActionResponse:
        """Free an insole so another institution may bind it (transfer, mistakes)."""
        return await self._platform_action(context, device_hex, request, "released")

    async def platform_reset_identity(
        self, context: PlatformAccessContext, device_hex: str, request: PlatformInsoleActionRequest
    ) -> PlatformInsoleActionResponse:
        """Accept a new iStat after a verified repair; the next report stores it."""
        return await self._platform_action(context, device_hex, request, "identity_reset")

    async def _platform_action(
        self,
        context: PlatformAccessContext,
        device_hex: str,
        request: PlatformInsoleActionRequest,
        action: str,
    ) -> PlatformInsoleActionResponse:
        if not context.roles.intersection(_WRITE_ROLES):
            raise PlatformAuthorizationDenied("platform role cannot manage insoles")
        device = _device(device_hex)
        tenant_id = await self._repository.device_owner(device)
        if tenant_id is None:
            raise ResourceNotFound("insole is not registered")
        done = (
            await self._repository.release_device(tenant_id, device)
            if action == "released"
            else await self._repository.reset_identity(tenant_id, device)
        )
        if not done:
            raise ResourceNotFound("insole is not registered")
        await self._access.append_audit(
            AuditEventRecord(
                event_id=uuid4(),
                actor_id=context.platform_identity_id,
                action=f"insole.{action}",
                tenant_id=tenant_id,
                resource_id=None,
                occurred_at=self._now(),
                details=(("device", u64_hex(device)), ("reason_code", request.reason_code)),
            )
        )
        return PlatformInsoleActionResponse(device=u64_hex(device), action=action)  # type: ignore[arg-type]

    # -- internals -----------------------------------------------------------

    def _signing_key(self) -> InsoleAuthoritySigner:
        if self._signer is None:
            raise InsoleAuthorityUnavailable("insole authorization key is not configured")
        return self._signer

    async def _terminal_states(
        self, caller: TerminalRecord
    ) -> dict[UUID, TerminalRecord | None]:
        """Terminal records of the institution's live tablets, read before the writer.

        Read first so the writer never waits for a second pooled connection.
        A tablet created after this read is skipped until the next call.
        """
        states: dict[UUID, TerminalRecord | None] = {}
        for row in await self._repository.tablets(caller.tenant_id):
            if (
                row.retired_at is None
                and row.client_installation_id != caller.client_installation_id
            ):
                states[row.client_installation_id] = await self._access.terminal(
                    row.client_installation_id
                )
        states[caller.client_installation_id] = caller
        return states

    async def _reconciled_org(
        self,
        tx: AuthorityTransaction,
        tenant_id: UUID,
        now: datetime,
        states: dict[UUID, TerminalRecord | None],
    ) -> OrgRecord:
        """The institution's numbers, with revocations made elsewhere applied."""
        org = await tx.org()
        if org is None:
            for _ in range(self._ALLOCATION_ATTEMPTS):
                candidate = OrgRecord(
                    tenant_id=tenant_id, org=self._random(), epoch=1, min_epoch=1,
                    pending_min_epoch=None, pending_since=None,
                    supervisor_password_hash=None, supervisor_generation=0,
                    failed_attempts=0, failed_window_start=None, updated_at=now,
                )
                if await tx.insert_org(candidate):
                    return candidate
            raise RuntimeError("could not allocate an organisation number")
        revoked = False
        for row in await tx.tablets():
            if row.retired_at is not None or row.client_installation_id not in states:
                continue
            terminal = states[row.client_installation_id]
            if (
                terminal is None
                or terminal.tenant_id != tenant_id
                or terminal.status != TerminalState.ACTIVE.value
            ):
                await tx.update_tablet(replace(row, retired_at=now, updated_at=now))
                revoked = True
        return _raise_epoch(org, now) if revoked else org

    async def _tablet(
        self, tx: AuthorityTransaction, caller: TerminalRecord, now: datetime
    ) -> TabletRecord:
        for row in await tx.tablets():
            if row.client_installation_id == caller.client_installation_id:
                if row.retired_at is None:
                    return row
                break  # revoked, then activated again: a new number, no keys
        for _ in range(self._ALLOCATION_ATTEMPTS):
            candidate = TabletRecord(
                tenant_id=caller.tenant_id,
                client_installation_id=caller.client_installation_id,
                tablet=self._random(),
                public_key=None, certificate_epoch=None,
                supervisor_public_key=None, supervisor_generation=None,
                supervisor_certificate_epoch=None, retired_at=None, updated_at=now,
            )
            if await tx.insert_tablet(candidate):
                return candidate
        raise RuntimeError("could not allocate a terminal number")

    async def _issue(
        self,
        tx: AuthorityTransaction,
        signer: InsoleAuthoritySigner,
        org: OrgRecord,
        tablet: TabletRecord,
        caller: TerminalRecord,
        now: datetime,
    ) -> tuple[InsoleCredentialResponse, OrgRecord]:
        assert tablet.public_key is not None
        certificate = self._certificate(signer, org, tablet.tablet, 0, tablet.public_key)
        tablet = replace(tablet, certificate_epoch=org.epoch, updated_at=now)
        supervisor = None
        if _supervisor_valid(org, tablet):
            assert tablet.supervisor_public_key is not None
            supervisor = self._certificate(
                signer, org, tablet.tablet, ROLE_SUPERVISOR, tablet.supervisor_public_key
            )
            tablet = replace(tablet, supervisor_certificate_epoch=org.epoch)
        await tx.update_tablet(tablet)
        org = _advance(org, await tx.tablets(), now, self._GRACE)
        await tx.update_org(org)
        return (
            InsoleCredentialResponse(
                org=u64_hex(org.org),
                tablet=u64_hex(tablet.tablet),
                terminal_name=caller.terminal_name,
                certificate=certificate,
                supervisor_certificate=supervisor,
                supervisor_password_set=org.supervisor_password_hash is not None,
            ),
            org,
        )

    @staticmethod
    def _certificate(
        signer: InsoleAuthoritySigner, org: OrgRecord, tablet: int, role: int, key: bytes
    ) -> IssuedCertificate:
        raw = signer.certificate(
            role=role, org=org.org, tablet=tablet,
            epoch=org.epoch, min_epoch=org.min_epoch, public_key=key,
        )
        return IssuedCertificate(
            role=CertificateRole.SUPERVISOR if role else CertificateRole.TERMINAL,
            key_id=signer.key_id,
            epoch=org.epoch,
            min_epoch=org.min_epoch,
            certificate=encode_b64(raw),
        )

    def _check_lock(self, org: OrgRecord, now: datetime) -> OrgRecord:
        window = org.failed_window_start
        if window is not None and now - window >= self._FAILED_WINDOW:
            org = replace(org, failed_attempts=0, failed_window_start=None)
        if org.failed_attempts >= self._FAILED_LIMIT:
            raise SupervisorPasswordLocked("too many wrong passwords; try again later")
        return org

    @staticmethod
    def _failed(org: OrgRecord, now: datetime) -> OrgRecord:
        return replace(
            org,
            failed_attempts=org.failed_attempts + 1,
            failed_window_start=org.failed_window_start or now,
            updated_at=now,
        )


def _supervisor_valid(org: OrgRecord, tablet: TabletRecord) -> bool:
    return (
        org.supervisor_password_hash is not None
        and tablet.supervisor_public_key is not None
        and tablet.supervisor_generation == org.supervisor_generation
    )


def _raise_epoch(org: OrgRecord, now: datetime) -> OrgRecord:
    epoch = org.epoch + 1
    return replace(org, epoch=epoch, pending_min_epoch=epoch, pending_since=now, updated_at=now)


def _advance(
    org: OrgRecord, tablets: tuple[TabletRecord, ...], now: datetime, grace: timedelta
) -> OrgRecord:
    """Move minEpoch up once every live key holds the pending epoch, or after the grace."""
    pending = org.pending_min_epoch
    if pending is None:
        return org
    renewed = all(
        (row.certificate_epoch or 0) >= pending
        and (not _supervisor_valid(org, row) or (row.supervisor_certificate_epoch or 0) >= pending)
        for row in tablets
        if row.retired_at is None and row.public_key is not None
    )
    assert org.pending_since is not None
    if renewed or now >= org.pending_since + grace:
        return replace(
            org, min_epoch=pending, pending_min_epoch=None, pending_since=None, updated_at=now
        )
    return org


def _public_key(value: str) -> bytes:
    try:
        return p256_public_key(decode_b64(value, length=64, name="public key"))
    except (P256KeyInvalid, ValueError) as exc:
        raise InsoleAuthorityKeyInvalid(str(exc)) from exc


def _device(value: str) -> int:
    try:
        device = parse_u64_hex(value)
    except ValueError as exc:
        raise RequestContractError("device must be 16 lowercase hexadecimal digits") from exc
    if device == 0:
        raise RequestContractError("device must be non-zero")
    return device


__all__ = ["InsoleAuthorityService"]
