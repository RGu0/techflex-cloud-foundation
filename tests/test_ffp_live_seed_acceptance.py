from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
from uuid import uuid4

import httpx
import pytest

import scripts.verify_seed_live as verify_seed_live
from scripts.verify_seed_live import (
    AcceptanceState,
    Api,
    _after,
    _before,
    _cleanup,
    _close_tenant_with_token,
    _verify_d10_identity_access,
)

ROOT = Path(__file__).resolve().parents[1]


def _bash_is_usable() -> bool:
    if shutil.which("bash") is None:
        return False
    if os.name != "nt":
        return True
    # Windows resolves a bare "bash" through System32 first, which can be the
    # WSL launcher with no distribution; probe it exactly as the tests call it.
    try:
        return subprocess.run(["bash", "-c", "true"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


requires_bash = pytest.mark.skipif(
    not _bash_is_usable(),
    reason="live seed acceptance shell helpers require a working bash",
)


def test_acceptance_evidence_excludes_all_replayable_credentials() -> None:
    state = AcceptanceState(
        tenant_id=uuid4(),
        account_name="acceptance-tenant",
        account_password="secret-password-value",
        hardware_id="usb-serial-0123456789abcdef0123",
        hardware_asset_id=uuid4(),
        installation_id=uuid4(),
        session_id=uuid4(),
        platform_login="seed-owner",
        activation_code="secret-activation-code",
        access_token="secret-access-token",
        refresh_token="secret-refresh-token",
    )

    serialized = json.dumps(state.evidence(), sort_keys=True)

    assert state.evidence() == {
        "tenant_provisioned": True,
        "activation_completed": True,
        "session_metadata_created": True,
        "secrets_included": False,
    }
    for secret in (
        state.account_name,
        state.account_password,
        state.hardware_id,
        str(state.hardware_asset_id),
        str(state.installation_id),
        str(state.session_id),
        state.platform_login,
        state.activation_code,
        state.access_token,
        state.refresh_token,
    ):
        assert secret not in serialized


def test_api_waits_for_auth_rate_limit_and_retries_the_request() -> None:
    attempts = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, request=request)
        return httpx.Response(200, request=request, json={"data": {"status": "ok"}})

    api = Api(
        "https://seed.example:7443",
        Path("unused-with-mock-transport.pem"),
        transport=httpx.MockTransport(handler),
        sleep=delays.append,
    )
    try:
        response, payload = api.request("POST", "/v1/access/login", expected=200)
    finally:
        api.close()

    assert response.status_code == 200
    assert payload == {"status": "ok"}
    assert attempts == 2
    assert delays == [13.0]


def test_d10_probe_records_only_redacted_endpoint_outcomes() -> None:
    calls: list[tuple[str, str, object]] = []

    class RecordingApi:
        def request(self, method: str, path: str, **kwargs):
            calls.append((method, path, kwargs.get("expected")))
            if method == "POST" and path == "/v1/platform/sensitive-access-grants":
                return object(), {"grant_id": str(uuid4())}
            if method == "GET" and "grant_id=" in path:
                if len([item for item in calls if item[0] == "GET"]) == 1:
                    return object(), None
                return object(), {
                    "display_name": "synthetic-only-name",
                    "contact": "synthetic-only-contact",
                }
            raise AssertionError(f"unexpected request: {method} {path}")

    result = _verify_d10_identity_access(
        RecordingApi(),
        tenant_id=uuid4(),
        subject_id=uuid4(),
        platform_token="private-platform-token",
        identity_marker="synthetic-only-name",
    )

    assert result == {
        "invalid_grant_denied": True,
        "valid_grant_disclosed": True,
    }
    assert calls[0][2] == 403
    assert calls[1][2] == 201
    assert calls[2][2] == 200
    assert "synthetic-only-name" not in json.dumps(result)
    assert "private-platform-token" not in json.dumps(result)


def test_d10_probe_rejects_denial_response_that_carries_identity_data() -> None:
    class LeakingDenialApi:
        def __init__(self) -> None:
            self.get_calls = 0

        def request(self, method: str, path: str, **_kwargs):
            if method == "GET":
                self.get_calls += 1
                if self.get_calls == 1:
                    return object(), {"display_name": "must-not-disclose"}
                return object(), {"display_name": "synthetic-only-name"}
            if method == "POST":
                assert path == "/v1/platform/sensitive-access-grants"
                return object(), {"grant_id": str(uuid4())}
            raise AssertionError(f"unexpected request: {method} {path}")

    with pytest.raises(RuntimeError, match="identity data"):
        _verify_d10_identity_access(
            LeakingDenialApi(),
            tenant_id=uuid4(),
            subject_id=uuid4(),
            platform_token="private-platform-token",
            identity_marker="must-not-disclose",
        )


@requires_bash
def test_acceptance_cleanup_preserves_failed_state_and_removes_successful_state(
    tmp_path: Path,
) -> None:
    script = ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"
    state = tmp_path / "private-state.json"
    restart_marker = tmp_path / "restart-complete"
    state.write_text("private")
    restart_marker.write_text("")

    failed = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_cleanup 1 "$2" "$3"',
            "bash",
            str(script),
            str(state),
            str(restart_marker),
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert failed.returncode == 0, failed.stderr
    assert state.read_text() == "private"
    assert restart_marker.exists()
    succeeded = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_cleanup 0 "$2" "$3"',
            "bash",
            str(script),
            str(state),
            str(restart_marker),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert succeeded.returncode == 0, succeeded.stderr
    assert not state.exists()
    assert not restart_marker.exists()


@requires_bash
def test_acceptance_resume_phase_is_derived_from_private_state(tmp_path: Path) -> None:
    script = ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"
    state = tmp_path / "private-state.json"
    restart_marker = tmp_path / "restart-complete"

    def phase() -> str:
        result = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; acceptance_phase "$2" "$3"',
                "bash",
                str(script),
                str(state),
                str(restart_marker),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    assert phase() == "before-restart"
    state.write_text("private")
    assert phase() == "restart-required"
    restart_marker.write_text("")
    assert phase() == "after-restart"


@requires_bash
def test_acceptance_public_junit_path_is_next_to_redacted_json(tmp_path: Path) -> None:
    script = ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"
    evidence = tmp_path / "aliyun-seed-summary.json"
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_public_junit_path "$2"',
            "bash",
            str(script),
            str(evidence),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.strip() == str(tmp_path / "aliyun-seed-summary-postgres.xml")


def test_after_restart_resume_does_not_reacquire_a_hardware_lease(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "private-state.json"
    evidence_path = tmp_path / "evidence.json"
    state = AcceptanceState(
        tenant_id=uuid4(),
        account_name="acceptance-tenant",
        account_password="secret-password-value",
        hardware_id="usb-serial-0123456789abcdef0123",
        hardware_asset_id=uuid4(),
        installation_id=uuid4(),
        session_id=uuid4(),
        platform_login="seed-owner",
        activation_code="secret-activation-code",
        access_token="secret-access-token",
        refresh_token="secret-refresh-token",
    )
    state.write_private(state_path)
    evidence_path.write_text(
        json.dumps(
            {
                "restart_persistence_verified": False,
                "postgres_role_parity_verified": False,
            }
        )
    )
    requested_paths: list[str] = []

    class RecordingApi:
        def request(self, method: str, path: str, **kwargs):
            requested_paths.append(path)
            if path == "/v1/access/login":
                return object(), {"access_token": "replacement-access-token"}
            if path.startswith("/v1/access/hardware-lease"):
                raise AssertionError("resume must not reacquire a hardware lease")
            return object(), None

    _after(RecordingApi(), state_path, evidence_path)

    assert requested_paths[0] == "/v1/access/login"
    assert requested_paths[1].startswith("/v1/terminals/")
    assert requested_paths[1].endswith("/heartbeats")
    assert requested_paths[2] == f"/v1/sessions/{state.session_id}/status"
    assert all("hardware-lease" not in path for path in requested_paths)
    evidence = json.loads(evidence_path.read_text())
    assert evidence["restart_persistence_verified"] is True
    assert evidence["replacement_projection_after_restart"] is True


def test_seed_probe_expects_suspended_bare_session_denial_without_persistence() -> None:
    # RAY-513 R5: after suspension a bare POST /v1/sessions is 403 and creates
    # nothing; the 2026-09 probe still expected 201 (the defect RAY-120 found).
    source = (Path(__file__).parents[1] / "scripts" / "verify_seed_live.py").read_text()
    denied = source[source.index('denied_session = session.model_copy'):]
    denied = denied[: denied.index('"action": "RESTORE"')]
    assert "expected=403" in denied
    assert "expected=201" not in denied
    assert '/v1/sessions/{denied_session.session_id}/status' in denied
    assert "expected=404" in denied


# RAY-1152: every acceptance tenant is closed, on success and on failure.


class _Response:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class _TenantApi:
    """Records requests; answers the platform login and tenant CLOSE."""

    def __init__(
        self,
        *,
        close_status: int = 200,
        fail_close: bool = False,
        close_answers: list[tuple[int, object | None]] | None = None,
    ) -> None:
        self.requests: list[tuple[str, str, dict | None]] = []
        self._fail_close = fail_close
        # RAY-1159: a 409 carries the platform's error message.
        default = (409, _conflict(ALREADY_CLOSED)) if close_status == 409 else (200, None)
        self._close_answers = list(close_answers or [default])

    def request(self, method: str, path: str, **kwargs):
        self.requests.append((method, path, kwargs.get("json_body")))
        if path == "/health/ready":
            return _Response(200), {"status": "ready"}
        if path == "/v1/platform/login":
            return _Response(200), {"access_token": "platform-token"}
        if method == "POST" and path == "/v1/platform/tenants":
            return _Response(201), {
                "tenant_id": str(TENANT_ID),
                "license_id": str(uuid4()),
                "activation_code": "secret-activation-code",
            }
        if method == "PATCH" and path.startswith("/v1/platform/tenants/"):
            if self._fail_close:
                raise RuntimeError(f"{method} {path} returned HTTP 503")
            status, payload = (
                self._close_answers.pop(0)
                if len(self._close_answers) > 1
                else self._close_answers[0]
            )
            return _Response(status), payload
        raise AssertionError(f"unexpected request {method} {path}")

    def closes(self) -> list[tuple[str, dict | None]]:
        return [
            (path, body)
            for method, path, body in self.requests
            if method == "PATCH" and path.startswith("/v1/platform/tenants/")
        ]


TENANT_ID = uuid4()
ALREADY_CLOSED = "only an active or suspended tenant can be closed"
CONCURRENT = "tenant status changed concurrently"


def _conflict(message: str) -> dict:
    return {"error": {"code": "E-PLT-409-TENANT-STATE", "message": message}, "meta": {}}


def _private_state(path: Path) -> AcceptanceState:
    state = AcceptanceState(
        tenant_id=TENANT_ID,
        account_name="acceptance-tenant",
        account_password="secret-password-value",
        hardware_id="usb-serial-0123456789abcdef0123",
        hardware_asset_id=uuid4(),
        installation_id=uuid4(),
        session_id=uuid4(),
        platform_login="seed-owner",
        activation_code="secret-activation-code",
        access_token="secret-access-token",
        refresh_token="secret-refresh-token",
    )
    state.write_private(path)
    return state


@pytest.fixture
def platform_password(monkeypatch: pytest.MonkeyPatch) -> None:
    async def supplied(login_name: str, **kwargs) -> str:
        return "platform-password"

    monkeypatch.setattr(verify_seed_live, "_platform_password", supplied)


@pytest.mark.parametrize(("status", "outcome"), [(200, "closed"), (409, "already_closed")])
def test_tenant_close_sends_cleanup_reason_and_accepts_already_closed(
    status: int, outcome: str
) -> None:
    api = _TenantApi(close_status=status)

    assert _close_tenant_with_token(api, TENANT_ID, "platform-token") == outcome
    assert api.closes() == [
        (
            f"/v1/platform/tenants/{TENANT_ID}",
            {"action": "CLOSE", "reason_code": "live-acceptance-cleanup"},
        )
    ]


def test_cleanup_closes_state_tenant_and_marks_evidence(
    tmp_path: Path, platform_password: None, capsys: pytest.CaptureFixture[str]
) -> None:
    state_path = tmp_path / "private-state.json"
    evidence_path = tmp_path / "evidence.json"
    _private_state(state_path)
    evidence_path.write_text(json.dumps({"tenant_closed": False}))
    api = _TenantApi()

    assert _cleanup(api, state_path, evidence_path) == "closed"

    assert api.requests[0][1] == "/v1/platform/login"
    assert len(api.closes()) == 1
    assert json.loads(evidence_path.read_text())["tenant_closed"] is True
    output = capsys.readouterr().out
    assert f"tenant_close=closed tenant_id={TENANT_ID}" in output
    assert "secret" not in output


def test_cleanup_of_an_already_closed_tenant_succeeds(
    tmp_path: Path, platform_password: None
) -> None:
    state_path = tmp_path / "private-state.json"
    _private_state(state_path)

    assert _cleanup(_TenantApi(close_status=409), state_path, tmp_path / "absent.json") == (
        "already_closed"
    )
    assert not (tmp_path / "absent.json").exists()


def test_cleanup_failure_names_the_tenant_left_open(
    tmp_path: Path, platform_password: None
) -> None:
    state_path = tmp_path / "private-state.json"
    evidence_path = tmp_path / "evidence.json"
    _private_state(state_path)
    evidence_path.write_text(json.dumps({"tenant_closed": False}))

    with pytest.raises(RuntimeError, match=str(TENANT_ID)):
        _cleanup(_TenantApi(fail_close=True), state_path, evidence_path)
    assert json.loads(evidence_path.read_text())["tenant_closed"] is False


def test_before_failure_closes_the_tenant_and_keeps_the_original_error(
    tmp_path: Path, platform_password: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "private-state.json"

    def fail(*args, **kwargs) -> None:
        assert (tmp_path / "pending-tenant.json").exists()
        raise ValueError("lifecycle step failed")

    monkeypatch.setattr(verify_seed_live, "_exercise_tenant", fail)
    api = _TenantApi()

    with pytest.raises(ValueError, match="lifecycle step failed"):
        _before(api, state_path, tmp_path / "evidence.json", "seed-owner")
    assert api.closes() == [
        (
            f"/v1/platform/tenants/{TENANT_ID}",
            {"action": "CLOSE", "reason_code": "live-acceptance-cleanup"},
        )
    ]
    # The close logs in again rather than reuse a possibly expired token.
    logins = [path for _, path, _ in api.requests if path == "/v1/platform/login"]
    assert len(logins) == 2
    # Closed: nothing is left for the exit trap to close again.
    assert not (tmp_path / "pending-tenant.json").exists()
    assert not state_path.exists()


def test_before_failure_with_failed_close_leaves_a_record_cleanup_can_use(
    tmp_path: Path,
    platform_password: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_path = tmp_path / "private-state.json"

    def fail(*args, **kwargs) -> None:
        raise ValueError("lifecycle step failed")

    monkeypatch.setattr(verify_seed_live, "_exercise_tenant", fail)

    with pytest.raises(ValueError, match="lifecycle step failed"):
        _before(
            _TenantApi(fail_close=True),
            state_path,
            tmp_path / "evidence.json",
            "seed-owner",
        )
    error = capsys.readouterr().err
    assert f"tenant_close=failed tenant_id={TENANT_ID}" in error
    assert "--cleanup" in error
    assert "platform-password" not in error
    assert not state_path.exists()

    # --cleanup then finds the tenant from the pending record and closes it.
    api = _TenantApi()
    assert _cleanup(api, state_path, tmp_path / "evidence.json") == "closed"
    assert len(api.closes()) == 1
    assert not (tmp_path / "pending-tenant.json").exists()


def test_successful_before_hands_the_tenant_to_the_private_state(
    tmp_path: Path, platform_password: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "private-state.json"

    def succeed(*args, **kwargs) -> None:
        _private_state(state_path)

    monkeypatch.setattr(verify_seed_live, "_exercise_tenant", succeed)
    api = _TenantApi()

    _before(api, state_path, tmp_path / "evidence.json", "seed-owner")

    assert api.closes() == []
    assert state_path.exists()
    assert not (tmp_path / "pending-tenant.json").exists()


def test_cleanup_reports_closed_even_if_evidence_is_unreadable(
    tmp_path: Path, platform_password: None, capsys: pytest.CaptureFixture[str]
) -> None:
    state_path = tmp_path / "private-state.json"
    evidence_path = tmp_path / "evidence.json"
    _private_state(state_path)
    evidence_path.write_text("{not json")

    assert _cleanup(_TenantApi(), state_path, evidence_path) == "closed"
    captured = capsys.readouterr()
    assert f"tenant_close=closed tenant_id={TENANT_ID}" in captured.out
    assert "evidence_update=failed" in captured.err


@requires_bash
@pytest.mark.parametrize(
    ("exit_status", "before", "files", "command", "after", "ran"),
    [
        (1, "not-attempted", ("state",), "true", "closed", True),
        (1, "not-attempted", ("pending",), "true", "closed", True),
        (1, "not-attempted", ("state",), "false", "failed", True),
        (1, "not-attempted", (), "true", "not-attempted", False),
        (1, "failed", ("state",), "true", "failed", False),
        (1, "closed", ("state",), "true", "closed", False),
        (0, "not-attempted", ("state",), "true", "not-attempted", False),
    ],
)
def test_exit_trap_closes_once_and_only_after_a_failure(
    tmp_path: Path,
    exit_status: int,
    before: str,
    files: tuple[str, ...],
    command: str,
    after: str,
    ran: bool,
) -> None:
    script = ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"
    state = tmp_path / "private-state.json"
    pending = tmp_path / "pending-tenant.json"
    marker = tmp_path / "close-ran"
    if "state" in files:
        state.write_text("private")
    if "pending" in files:
        pending.write_text("{}")

    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; tenant_close="$2"; marker="$6"; outcome="$7"\n'
            'close() { touch "$marker"; "$outcome"; }\n'
            'acceptance_close_on_exit "$3" "$4" "$5" close\n'
            'echo "$tenant_close"',
            "bash",
            str(script),
            before,
            str(exit_status),
            str(state),
            str(pending),
            str(marker),
            command,
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.strip() == after
    assert marker.exists() is ran


@requires_bash
@pytest.mark.parametrize(
    ("tenant_close", "state_kept", "hint"),
    [("closed", False, "tenant=closed"), ("failed", True, "--cleanup CA_CERT")],
)
def test_failed_run_discards_state_only_after_its_tenant_is_closed(
    tmp_path: Path, tenant_close: str, state_kept: bool, hint: str
) -> None:
    script = ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"
    state = tmp_path / "private-state.json"
    restart_marker = tmp_path / "restart-complete"
    pending = tmp_path / "pending-tenant.json"
    state.write_text("private")
    restart_marker.write_text("")
    pending.write_text("{}")

    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_cleanup 1 "$2" "$3" "" "$4" "$5"',
            "bash",
            str(script),
            str(state),
            str(restart_marker),
            tenant_close,
            str(pending),
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert state.exists() is state_kept
    assert restart_marker.exists() is state_kept
    assert pending.exists() is state_kept
    assert hint in result.stderr


def test_successful_run_closes_its_tenant_before_backup_and_evidence() -> None:
    source = (ROOT / "deploy/aliyun/seed/run-live-acceptance.sh").read_text()
    main = source[source.index('phase="$(acceptance_phase'):]
    close = main.index("run_seed_python cleanup")
    assert close < main.index("systemctl start feetforceplate-backup.service")
    assert close < main.index('"$evidence_file" "$redacted_output"')


def test_before_refuses_to_overwrite_an_open_pending_tenant(
    tmp_path: Path, platform_password: None
) -> None:
    pending = tmp_path / "pending-tenant.json"
    pending.write_text(json.dumps({"tenant_id": str(TENANT_ID), "platform_login": "seed-owner"}))
    api = _TenantApi()

    with pytest.raises(RuntimeError, match="--cleanup"):
        _before(api, tmp_path / "private-state.json", tmp_path / "evidence.json", "seed-owner")
    assert api.requests == []
    assert json.loads(pending.read_text())["tenant_id"] == str(TENANT_ID)


def test_cleanup_with_unreadable_state_says_to_close_manually(
    tmp_path: Path, platform_password: None
) -> None:
    (tmp_path / "pending-tenant.json").write_text("{not json")

    with pytest.raises(RuntimeError, match="close the 'Aliyun acceptance' tenant manually"):
        _cleanup(_TenantApi(), tmp_path / "private-state.json", tmp_path / "evidence.json")


@requires_bash
@pytest.mark.parametrize(
    ("files", "blocked"),
    [((), False), (("pending",), True), (("state", "pending"), False), (("state",), False)],
)
def test_normal_run_is_blocked_only_by_a_pending_tenant_without_state(
    tmp_path: Path, files: tuple[str, ...], blocked: bool
) -> None:
    script = ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"
    state = tmp_path / "private-state.json"
    pending = tmp_path / "pending-tenant.json"
    if "state" in files:
        state.write_text("private")
    if "pending" in files:
        pending.write_text("{}")

    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_pending_blocks_run "$2" "$3"',
            "bash",
            str(script),
            str(state),
            str(pending),
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert (result.returncode == 0) is blocked


# RAY-1159 -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("answers", "outcome", "attempts"),
    [
        ([(409, _conflict(ALREADY_CLOSED))], "already_closed", 1),
        ([(409, _conflict(CONCURRENT)), (200, None)], "closed", 2),
        ([(409, _conflict(CONCURRENT)), (409, _conflict(ALREADY_CLOSED))], "already_closed", 2),
    ],
)
def test_tenant_close_confirms_a_409_from_its_message(
    answers: list[tuple[int, object | None]], outcome: str, attempts: int
) -> None:
    api = _TenantApi(close_answers=answers)

    assert _close_tenant_with_token(api, TENANT_ID, "platform-token") == outcome
    assert len(api.closes()) == attempts


@pytest.mark.parametrize(
    ("answers", "attempts"),
    [
        ([(409, _conflict(CONCURRENT)), (409, _conflict(CONCURRENT))], 2),
        ([(409, _conflict("some other conflict"))], 1),
        ([(409, None)], 1),
        ([(409, {"error": "not an object"})], 1),
    ],
)
def test_tenant_close_treats_an_unconfirmed_409_as_not_closed(
    answers: list[tuple[int, object | None]], attempts: int
) -> None:
    api = _TenantApi(close_answers=answers)

    with pytest.raises(RuntimeError, match=f"tenant {TENANT_ID} CLOSE returned HTTP 409"):
        _close_tenant_with_token(api, TENANT_ID, "platform-token")
    assert len(api.closes()) == attempts


def test_cleanup_keeps_the_records_when_a_409_does_not_confirm_the_close(
    tmp_path: Path, platform_password: None
) -> None:
    state_path = tmp_path / "private-state.json"
    pending = tmp_path / "pending-tenant.json"
    _private_state(state_path)
    pending.write_text(json.dumps({"tenant_id": str(TENANT_ID), "platform_login": "seed-owner"}))
    api = _TenantApi(close_answers=[(409, _conflict("some other conflict"))])

    with pytest.raises(RuntimeError, match=f"tenant {TENANT_ID} was not closed"):
        _cleanup(api, state_path, tmp_path / "evidence.json")
    assert state_path.exists()
    assert pending.exists()


@pytest.mark.parametrize(
    "state",
    [
        {"tenant_id": 7},
        [],
        "just a string",
        {"unexpected": "field"},
    ],
)
def test_cleanup_with_a_wrongly_typed_state_says_to_close_manually(
    tmp_path: Path, platform_password: None, state: object
) -> None:
    state_path = tmp_path / "private-state.json"
    state_path.write_text(json.dumps(state))
    api = _TenantApi()

    with pytest.raises(RuntimeError, match="close the 'Aliyun acceptance' tenant manually"):
        _cleanup(api, state_path, tmp_path / "evidence.json")
    assert api.requests == []


def test_cleanup_with_a_wrongly_typed_platform_login_says_to_close_manually(
    tmp_path: Path, platform_password: None
) -> None:
    state_path = tmp_path / "private-state.json"
    _private_state(state_path)
    value = json.loads(state_path.read_text())
    value["platform_login"] = 7
    state_path.write_text(json.dumps(value))

    with pytest.raises(RuntimeError, match="manually"):
        _cleanup(_TenantApi(), state_path, tmp_path / "evidence.json")


def test_cleanup_falls_back_to_the_pending_record_when_the_state_is_unreadable(
    tmp_path: Path, platform_password: None, capsys: pytest.CaptureFixture[str]
) -> None:
    state_path = tmp_path / "private-state.json"
    pending = tmp_path / "pending-tenant.json"
    state_path.write_text("{truncated")
    pending.write_text(json.dumps({"tenant_id": str(TENANT_ID), "platform_login": "seed-owner"}))
    api = _TenantApi()

    assert _cleanup(api, state_path, tmp_path / "evidence.json") == "closed"

    assert api.closes()[0][0] == f"/v1/platform/tenants/{TENANT_ID}"
    assert not pending.exists()
    captured = capsys.readouterr()
    assert "acceptance_state=unreadable using=pending-tenant" in captured.err
    assert f"tenant_close=closed tenant_id={TENANT_ID}" in captured.out


@pytest.mark.parametrize("pending", ["{truncated", json.dumps({"tenant_id": 7, "platform_login": "x"})])
def test_cleanup_with_state_and_pending_both_unreadable_says_to_close_manually(
    tmp_path: Path, platform_password: None, pending: str
) -> None:
    (tmp_path / "private-state.json").write_text("{truncated")
    (tmp_path / "pending-tenant.json").write_text(pending)
    api = _TenantApi()

    with pytest.raises(RuntimeError, match="manually"):
        _cleanup(api, tmp_path / "private-state.json", tmp_path / "evidence.json")
    assert api.requests == []


def test_before_refusal_names_the_open_tenant_and_the_cleanup_command(
    tmp_path: Path, platform_password: None
) -> None:
    (tmp_path / "pending-tenant.json").write_text(
        json.dumps({"tenant_id": str(TENANT_ID), "platform_login": "seed-owner"})
    )

    with pytest.raises(RuntimeError) as refused:
        _before(_TenantApi(), tmp_path / "private-state.json", tmp_path / "e.json", "seed-owner")
    assert f"tenant_id={TENANT_ID}" in str(refused.value)
    assert "run-live-acceptance.sh --cleanup CA_CERT" in str(refused.value)


def test_before_refusal_still_refuses_when_the_pending_record_is_unreadable(
    tmp_path: Path, platform_password: None
) -> None:
    (tmp_path / "pending-tenant.json").write_text("{truncated")
    api = _TenantApi()

    with pytest.raises(RuntimeError, match="tenant_id=unreadable"):
        _before(api, tmp_path / "private-state.json", tmp_path / "e.json", "seed-owner")
    assert api.requests == []


@requires_bash
@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (json.dumps({"tenant_id": str(TENANT_ID), "platform_login": "seed-owner"}), str(TENANT_ID)),
        ("{truncated", "unreadable"),
        (None, "unreadable"),
    ],
)
def test_shell_refusal_reads_the_pending_tenant_id(
    tmp_path: Path, content: str | None, expected: str
) -> None:
    pending = tmp_path / "pending-tenant.json"
    if content is not None:
        pending.write_text(content)

    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_pending_tenant_id "$2"',
            "bash",
            str(ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"),
            str(pending),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.strip() == expected


def test_shell_refusal_message_names_the_tenant() -> None:
    source = (ROOT / "deploy/aliyun/seed/run-live-acceptance.sh").read_text()
    refusal = source[source.index("if acceptance_pending_blocks_run"):]
    refusal = refusal[: refusal.index("fi\n")]
    assert 'tenant_id=$(acceptance_pending_tenant_id "$pending_file")' in refusal


def test_run_lock_is_taken_before_the_exit_trap_and_the_venv_removal() -> None:
    source = (ROOT / "deploy/aliyun/seed/run-live-acceptance.sh").read_text()
    main = source[source.index("main() {"):]
    lock = main.index('acceptance_lock "$acceptance_root/.run.lock" || exit 2')
    # Both a normal run and --cleanup pass through the lock.
    assert lock < main.index('rm -rf -- "$acceptance_venv"')
    assert lock < main.index("trap cleanup EXIT")
    assert lock < main.index('if [[ "$cleanup_only" -eq 1 ]]')


@requires_bash
@pytest.mark.skipif(shutil.which("flock") is None, reason="flock (util-linux) is not installed")
def test_run_lock_refuses_a_second_holder(tmp_path: Path) -> None:
    lock = tmp_path / ".run.lock"
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_lock "$2" || exit 9; '
            '( acceptance_lock "$2" ) && echo second=acquired || echo second=refused',
            "bash",
            str(ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"),
            str(lock),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.strip() == "second=refused"
    assert "another run-live-acceptance.sh is running" in result.stderr


@requires_bash
def test_run_lock_without_flock_says_so(tmp_path: Path) -> None:
    empty_path = tmp_path / "bin"
    empty_path.mkdir()
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; PATH="$3"; acceptance_lock "$2"',
            "bash",
            str(ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"),
            str(tmp_path / ".run.lock"),
            str(empty_path),
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    assert "flock (util-linux) is not installed" in result.stderr
    assert "another run-live-acceptance.sh is running" not in result.stderr


@requires_bash
@pytest.mark.skipif(shutil.which("flock") is None, reason="flock (util-linux) is not installed")
def test_run_lock_refuses_a_symbolic_link(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    lock = tmp_path / ".run.lock"
    lock.symlink_to(target)
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; acceptance_lock "$2"',
            "bash",
            str(ROOT / "deploy/aliyun/seed/run-live-acceptance.sh"),
            str(lock),
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    assert "is a symbolic link" in result.stderr
    assert not target.exists()


def test_service_user_commands_do_not_inherit_the_run_lock() -> None:
    source = (ROOT / "deploy/aliyun/seed/run-live-acceptance.sh").read_text()
    main = source[source.index("main() {"):]
    runuser_calls = main.count("runuser -u")
    # Each runuser call ends at a line starting with "' bash" (its argv).
    closers = [line for line in main.splitlines() if line.lstrip().startswith("' bash")]
    assert len(closers) == runuser_calls
    assert all(line.rstrip().endswith("9>&-") for line in closers)
