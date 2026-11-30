from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from techflex_cloud_foundation.contracts.access_control import PlatformRole
from techflex_cloud_foundation.platform_errors import TenantAccessDenied
from techflex_cloud_foundation.server.access_auth import PlatformAccessContext
from techflex_cloud_foundation.server.principal import IngestionPrincipal


@pytest.mark.anyio
async def test_only_authorized_valid_review_can_produce_a_report():
    from techflex_cloud_foundation.server.pending_force_plate_review import (
        PendingReviewRequest,
        PendingReviewService,
        ReviewRecord,
    )

    now = datetime.now(UTC)
    terminal = IngestionPrincipal(uuid4(), uuid4(), now + timedelta(minutes=3), False, True)
    session_id = uuid4()
    request = PendingReviewRequest(
        manifest_sha256="a" * 64, verdict="VALID", completed=(True, True, True, True),
    )
    actor_id = uuid4()
    owner = PlatformAccessContext(actor_id, frozenset({PlatformRole.OWNER}), 1, terminal.expires_at)
    denied = PlatformAccessContext(
        uuid4(), frozenset({PlatformRole.SUPPORT}), 1, terminal.expires_at,
    )
    events = []

    async def require_capture(context, key, digest):
        assert (context, key, digest) == (terminal, session_id, request.manifest_sha256)

    async def get(context, key, digest):
        return None

    async def read_artifacts(context, key, digest):
        assert (context, key, digest) == (terminal, session_id, request.manifest_sha256)
        return SimpleNamespace()

    async def decide(context, key, review, actor):
        events.append(("decided", actor))
        return ReviewRecord(verdict=review.verdict, decided_at=now)

    async def publish(context, key, review, report):
        events.append(("published", report["session_id"]))
        return ReviewRecord(verdict=review.verdict, decided_at=now, report=report)

    async def process(context, key, review, artifacts):
        assert events == [("decided", actor_id)]
        return {"session_id": str(key), "kind": "BASIC", "status": "BASIC_READY"}

    service = PendingReviewService(
        SimpleNamespace(
            read_pending_artifacts=read_artifacts, require_pending_capture=require_capture,
        ),
        SimpleNamespace(decide=decide, publish=publish, get=get),
        process,
        allowed_tenants=frozenset({terminal.tenant_id}),
    )
    with pytest.raises(TenantAccessDenied):
        await service.submit(terminal, denied, session_id, request)
    assert not events
    result = await service.submit(terminal, owner, session_id, request)
    assert result.report_status == "READY"
    assert events == [("decided", actor_id), ("published", str(session_id))]


@pytest.mark.anyio
async def test_review_routes_verify_terminal_and_separate_reviewer_tokens():
    from httpx import ASGITransport, AsyncClient

    from techflex_cloud_foundation.server.access_auth import PlatformAccessTokenIssuer
    from techflex_cloud_foundation.server.app import ServiceContainer, create_app
    from techflex_cloud_foundation.server.auth import TerminalTokenIssuer
    from techflex_cloud_foundation.server.pending_force_plate_review import (
        PendingReviewService,
        ReviewRecord,
    )

    tenant_id, installation, session_id = uuid4(), uuid4(), uuid4()
    terminal_tokens = TerminalTokenIssuer(
        secret=b"x" * 32, key_id="test/1", token_ttl=timedelta(minutes=3),
    )
    platform_tokens = PlatformAccessTokenIssuer(secret=b"y" * 32, key_id="platform-test/1")

    async def verify(token):
        return platform_tokens.verify(token)

    async def validate_capture(terminal, key, digest):
        assert terminal.tenant_id == tenant_id
        assert terminal.terminal_id == installation
        assert (key, digest) == (session_id, "a" * 64)

    async def get(terminal, key, digest):
        return None

    async def decide(terminal, key, body, actor):
        return ReviewRecord(verdict=body.verdict, decided_at=datetime.now(UTC))

    async def unused(*args):
        pytest.fail("an invalid decision must not open data or generate a report")

    service = PendingReviewService(
        SimpleNamespace(require_pending_capture=validate_capture, read_pending_artifacts=unused),
        SimpleNamespace(get=get, decide=decide, publish=unused),
        unused, allowed_tenants=frozenset({tenant_id}),
    )
    app = create_app(ServiceContainer(
        token_issuer=terminal_tokens, platform_tokens=platform_tokens,
        platform_identities=SimpleNamespace(verify_access_token=verify), pending_review=service,
    ))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        path = f"/v1/sessions/{session_id}/pending-review"
        headers = {
            "Authorization": f"Bearer {terminal_tokens.issue(tenant_id, installation)}",
            "X-Terminal-ID": str(installation),
        }
        pending = await client.get(path, params={"manifest_sha256": "a" * 64}, headers=headers)
        assert pending.status_code == 200
        assert pending.json()["data"]["report_status"] == "PENDING"
        body = {"manifest_sha256": "a" * 64, "verdict": "INVALID", "completed": [True] * 4}
        missing = await client.post(path, json=body, headers=headers)
        assert missing.status_code == 422
        reviewer = platform_tokens.issue(
            platform_identity_id=uuid4(), roles=(PlatformRole.OWNER,), token_version=1,
        )
        rejected = await client.post(
            path, json=body, headers={**headers, "X-Review-Authorization": f"Bearer {reviewer}"},
        )
        assert rejected.status_code == 200
        assert rejected.json()["data"]["report_status"] == "UNAVAILABLE"
