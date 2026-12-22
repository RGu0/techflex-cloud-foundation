"""RAY-1171: insole-use certificates, supervisor password and bind licences.

Byte layouts are checked against the smart-insole protocol V1.6 test vectors
(tests/fixtures/insole_authority_v16_vectors.json, public test key 0). The API
flow runs over HTTP against the in-memory repositories.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import struct
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from httpx import ASGITransport, AsyncClient
import pytest

from techflex_cloud_foundation.contracts.access_control import PlatformRole, ProvisionTenantRequest
from techflex_cloud_foundation.contracts.insole_authority import PlatformInsoleActionRequest
from techflex_cloud_foundation.server.access_auth import (
    LicenseDocumentSigner,
    PlatformAccessContext,
    RefreshTokenFactory,
    TenantAccessTokenIssuer,
    TerminalAccessTokenIssuer,
    TerminalRefreshTokenFactory,
)
from techflex_cloud_foundation.server.access_control.platform_service import (
    PlatformAuthorizationDenied,
    PlatformProvisioningService,
)
from techflex_cloud_foundation.server.access_control.repository import InMemoryAccessRepository
from techflex_cloud_foundation.server.access_control.tenant_service import (
    TenantAuthenticationService,
)
from techflex_cloud_foundation.server.access_control.terminal_service import TerminalAccessService
from techflex_cloud_foundation.server.app import ServiceContainer, create_app
from techflex_cloud_foundation.server.insole_authority.codec import (
    InsoleAuthoritySigner,
    P256KeyInvalid,
    licence_message,
    load_signer_file,
    p256_public_key,
    verify_certificate,
)
from techflex_cloud_foundation.server.insole_authority.repository import (
    InMemoryInsoleAuthorityRepository,
)
from techflex_cloud_foundation.server.insole_authority.service import InsoleAuthorityService

FIXTURE = Path(__file__).parent / "fixtures" / "insole_authority_v16_vectors.json"
VECTORS = json.loads(FIXTURE.read_text(encoding="utf-8"))
LOGIN_KEY = b"login-lookup-key-must-contain-32-bytes"
ACTIVATION_KEY = b"activation-key-must-contain-at-least-32-bytes"
TOKEN_SECRET = b"tenant-token-secret-must-be-at-least-32-bytes"
PASSWORD = "correct-horse-battery-staple"
SUPERVISOR = "supervisor-password-0001"
DEVICE = "000084c2e4030337"


def _test_signer() -> InsoleAuthoritySigner:
    seed = bytes.fromhex(VECTORS["authorityTestKey"]["seed"])
    return InsoleAuthoritySigner.create(
        key_id=0, private_key=Ed25519PrivateKey.from_private_bytes(seed), allow_test_key=True
    )


def _p256() -> bytes:
    point = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    )
    return point[1:]


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


# ------------------------------------------------------------------ byte layout


def test_certificates_match_the_protocol_vectors_byte_for_byte() -> None:
    signer = _test_signer()
    assert signer.public_key.hex() == VECTORS["authorityTestKey"]["publicKey"]
    for case in VECTORS["certificates"]:
        cert = signer.certificate(
            role=case["role"],
            org=int(case["org"]),
            tablet=int(case["tablet"]),
            epoch=case["epoch"],
            min_epoch=case["minEpoch"],
            public_key=bytes.fromhex(case["tStat"]),
        )
        assert len(cert) == 156
        assert cert[92:].hex() == case["sig"], case["id"]
        assert struct.unpack_from("<BBBBQQII", cert) == (
            1,
            case["keyId"],
            case["role"],
            0,
            int(case["org"]),
            int(case["tablet"]),
            case["epoch"],
            case["minEpoch"],
        )
        assert verify_certificate(cert, signer.public_key)


def test_licences_match_the_protocol_vectors_byte_for_byte() -> None:
    signer = _test_signer()
    for case in VECTORS["licences"]:
        fields = dict(
            kind=case["type"],
            device=int(case["device"]),
            org=int(case["org"]),
            tablet=int(case["tablet"]),
            seq=case["seq"],
        )
        assert licence_message(key_id=0, **fields).hex() == case["message"]
        assert signer.licence(**fields).hex() == case["signature"], case["id"]


def test_the_public_test_key_never_signs_outside_tests() -> None:
    seed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTORS["authorityTestKey"]["seed"]))
    with pytest.raises(ValueError, match="test key"):
        InsoleAuthoritySigner.create(key_id=0, private_key=seed)
    with pytest.raises(ValueError, match="test key"):
        InsoleAuthoritySigner.create(key_id=1, private_key=seed)
    with pytest.raises(ValueError, match="1 or 2"):
        InsoleAuthoritySigner.create(key_id=3, private_key=Ed25519PrivateKey.generate())
    assert (
        InsoleAuthoritySigner.create(key_id=2, private_key=Ed25519PrivateKey.generate()).key_id == 2
    )


def test_p256_keys_off_the_curve_are_refused() -> None:
    good = _p256()
    assert p256_public_key(good) == good
    for bad in (good[:63], b"\x00" * 64, good[:32] + bytes(32), b"\xff" * 64):
        with pytest.raises(P256KeyInvalid):
            p256_public_key(bad)


@pytest.mark.skipif(os.name == "nt", reason="POSIX owner-only mode")
def test_signer_file_must_be_private(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes_raw()
    path = tmp_path / "insole-authority.key"
    path.write_text(base64.b64encode(seed).decode() + "\n", encoding="ascii")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="0600"):
        load_signer_file(path, key_id=1)
    path.chmod(0o600)
    signer = load_signer_file(path, key_id=1)
    assert signer.public_key == key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


# ------------------------------------------------------------------------- API


class _AuthorityApi(unittest.IsolatedAsyncioTestCase):
    signer: InsoleAuthoritySigner | None

    async def asyncSetUp(self) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.repository = InMemoryAccessRepository()
        private_key = Ed25519PrivateKey.generate()
        license_signer = LicenseDocumentSigner(
            private_key=private_key,
            key_id="license/2-key-1",
            public_keys={
                "license/2-key-1": private_key.public_key().public_bytes(
                    Encoding.Raw, PublicFormat.Raw
                )
            },
        )
        tenant_tokens = TenantAccessTokenIssuer(secret=TOKEN_SECRET, key_id="tenant/1")
        terminal_tokens = TerminalAccessTokenIssuer(secret=TOKEN_SECRET, key_id="tenant/1")
        self.platform = PlatformProvisioningService(
            self.repository,
            login_lookup_hmac_key=LOGIN_KEY,
            activation_hmac_key=ACTIVATION_KEY,
            license_signer=license_signer,
            now=lambda: self.now,
        )
        self.terminal_access = TerminalAccessService(
            self.repository,
            login_lookup_hmac_key=LOGIN_KEY,
            terminal_tokens=terminal_tokens,
            refresh_tokens=TerminalRefreshTokenFactory(
                digest_key=b"refresh-digest-key-must-be-at-least-32-bytes"
            ),
            license_signer=license_signer,
            now=lambda: self.now,
        )
        self.store = InMemoryInsoleAuthorityRepository()
        self.signer = self.make_signer()
        self.authority = InsoleAuthorityService(
            self.store,
            self.terminal_access,
            self.repository,
            signer=self.signer,
            now=lambda: self.now,
        )
        app = create_app(
            ServiceContainer(
                tenant_access=TenantAuthenticationService(
                    self.repository,
                    login_lookup_hmac_key=LOGIN_KEY,
                    activation_hmac_key=ACTIVATION_KEY,
                    tenant_tokens=tenant_tokens,
                    refresh_tokens=RefreshTokenFactory(
                        digest_key=b"refresh-digest-key-must-be-at-least-32-bytes"
                    ),
                    license_signer=license_signer,
                    now=lambda: self.now,
                ),
                tenant_tokens=tenant_tokens,
                terminal_access=self.terminal_access,
                terminal_tokens=terminal_tokens,
                insole_authority=self.authority,
            )
        )
        self.client = AsyncClient(transport=ASGITransport(app=app), base_url="https://cloud.test")
        self.clinic = await self._account(
            "Seed Clinic", "seed-clinic", "usb-serial-0123456789abcdef0123"
        )
        other = await self._account(
            "Other Clinic", "other-clinic", "usb-serial-fedcba98765432100123"
        )
        self.a = await self._terminal(self.clinic, "Front desk")
        self.b = await self._terminal(self.clinic, "Gait lab")
        self.foreign = await self._terminal(other, "Elsewhere")

    def make_signer(self) -> InsoleAuthoritySigner | None:
        return _test_signer()

    async def asyncTearDown(self) -> None:
        await self.client.aclose()

    async def _account(self, tenant: str, account: str, hardware: str) -> str:
        provisioned = await self.platform.provision_tenant(
            self.operator(),
            ProvisionTenantRequest(
                tenant_name=tenant,
                account_name=account,
                hardware_id=hardware,
                license_period_months=12,
            ),
        )
        activated = await self.client.post(
            "/v1/access/activate",
            json={
                "account_name": provisioned.account_name,
                "activation_code": provisioned.activation_code,
                "password": PASSWORD,
                "password_confirmation": PASSWORD,
                "hardware_id": provisioned.hardware_id,
                "client_installation_id": str(uuid4()),
            },
        )
        assert activated.status_code == 201, activated.text
        await self.repository.set_terminal_seats(
            license_id=provisioned.license_id, seats=5, changed_at=self.now
        )
        return provisioned.account_name

    def operator(self, role: PlatformRole = PlatformRole.OPERATIONS) -> PlatformAccessContext:
        return PlatformAccessContext(
            platform_identity_id=uuid4(),
            roles=frozenset({role}),
            token_version=1,
            expires_at=self.now + timedelta(minutes=15),
        )

    async def _terminal(self, account_name: str, name: str) -> dict:
        response = await self.client.post(
            "/v1/access/terminal-activate",
            json={
                "account_name": account_name,
                "password": PASSWORD,
                "terminal_name": name,
                "client_installation_id": str(uuid4()),
                "platform": "android",
            },
        )
        assert response.status_code == 201, response.text
        terminal = response.json()["data"]
        terminal["key"] = _p256()
        return terminal

    @staticmethod
    def bearer(terminal: dict) -> dict[str, str]:
        return {"Authorization": f"Bearer {terminal['access_token']}"}

    async def call(self, method: str, path: str, terminal: dict, body: dict | None = None):
        return await self.client.request(
            method, f"/v1/insole-authority{path}", json=body, headers=self.bearer(terminal)
        )

    async def credential(self, terminal: dict) -> dict:
        response = await self.call(
            "POST", "/credential", terminal, {"public_key": _b64(terminal["key"])}
        )
        assert response.status_code == 200, response.text
        return response.json()["data"]

    def error(self, response, status: int, code: str) -> None:
        assert response.status_code == status, response.text
        assert response.json()["error"]["code"] == code

    def parsed(self, issued: dict) -> tuple:
        raw = base64.b64decode(issued["certificate"])
        assert self.signer is not None and verify_certificate(raw, self.signer.public_key)
        return struct.unpack_from("<BBBBQQII", raw) + (raw[28:92],)


class TerminalCertificates(_AuthorityApi):
    async def test_each_terminal_gets_its_own_number_in_one_organisation(self) -> None:
        first = await self.credential(self.a)
        again = await self.credential(self.a)
        other = await self.credential(self.b)
        foreign = await self.credential(self.foreign)
        assert first["org"] == again["org"] == other["org"] != foreign["org"]
        assert first["tablet"] == again["tablet"] != other["tablet"]
        ver, key_id, role, _, org, tablet, epoch, min_epoch, key = self.parsed(first["certificate"])
        assert (ver, key_id, role, epoch, min_epoch) == (1, 0, 0, 1, 1)
        assert (f"{org:016x}", f"{tablet:016x}") == (first["org"], first["tablet"])
        assert key == self.a["key"]
        assert first["terminal_name"] == "Front desk"
        assert first["supervisor_certificate"] is None
        assert first["supervisor_password_set"] is False

    async def test_a_bad_public_key_is_refused(self) -> None:
        response = await self.call(
            "POST", "/credential", self.a, {"public_key": _b64(b"\x01" * 64)}
        )
        self.error(response, 422, "E-IAU-422-PUBLIC-KEY")

    async def test_revoked_terminal_gets_no_certificate(self) -> None:
        await self.credential(self.b)
        revoked = await self.client.post(
            f"/v1/access/terminals/{self.b['client_installation_id']}/revoke",
            headers=self.bearer(self.a),
        )
        assert revoked.status_code == 200, revoked.text
        response = await self.call(
            "POST", "/credential", self.b, {"public_key": _b64(self.b["key"])}
        )
        self.error(response, 401, "E-TRM-401-REVOKED")

    async def test_revocation_raises_epoch_then_min_epoch_after_every_renewal(self) -> None:
        c = await self._terminal(self.clinic, "Spare")
        for terminal in (self.a, self.b, c):
            assert (await self.credential(terminal))["certificate"]["epoch"] == 1
        await self.client.post(
            f"/v1/access/terminals/{c['client_installation_id']}/revoke",
            headers=self.bearer(self.a),
        )
        renewed_a = (await self.credential(self.a))["certificate"]
        assert (renewed_a["epoch"], renewed_a["min_epoch"]) == (2, 1)
        # B has not renewed yet, so minEpoch waits.
        assert (await self.credential(self.a))["certificate"]["min_epoch"] == 1
        renewed_b = (await self.credential(self.b))["certificate"]
        assert (renewed_b["epoch"], renewed_b["min_epoch"]) == (2, 1)
        # Every live terminal holds epoch 2 now: the next certificates carry minEpoch 2.
        final = (await self.credential(self.a))["certificate"]
        assert (final["epoch"], final["min_epoch"]) == (2, 2)
        directory = (await self.call("GET", "/directory", self.b)).json()["data"]
        assert sorted(t["terminal_name"] for t in directory["terminals"]) == [
            "Front desk",
            "Gait lab",
        ]

    async def test_min_epoch_follows_after_seven_days_without_renewal(self) -> None:
        for terminal in (self.a, self.b):
            await self.credential(terminal)
        c = await self._terminal(self.clinic, "Lost")
        await self.credential(c)
        await self.client.post(
            f"/v1/access/terminals/{c['client_installation_id']}/revoke",
            headers=self.bearer(self.a),
        )
        await self.credential(self.a)  # B stays offline
        self.now += timedelta(days=6, hours=23)
        assert (await self.credential(self.a))["certificate"]["min_epoch"] == 1
        self.now += timedelta(hours=2)
        await self.credential(self.a)
        assert (await self.credential(self.a))["certificate"]["min_epoch"] == 2
        # B renews late and simply gets the new numbers.
        late = (await self.credential(self.b))["certificate"]
        assert (late["epoch"], late["min_epoch"]) == (2, 2)


class SupervisorPassword(_AuthorityApi):
    async def set_password(
        self, terminal: dict, password: str = SUPERVISOR, account: str = PASSWORD
    ):
        return await self.call(
            "PUT",
            "/supervisor-password",
            terminal,
            {"account_password": account, "supervisor_password": password},
        )

    async def supervisor(self, terminal: dict, key: bytes, password: str = SUPERVISOR):
        return await self.call(
            "POST",
            "/supervisor-credential",
            terminal,
            {"public_key": _b64(key), "supervisor_password": password},
        )

    async def test_any_terminal_becomes_supervisor_with_the_password(self) -> None:
        await self.credential(self.a)
        self.error(await self.supervisor(self.a, _p256()), 409, "E-IAU-409-SUPERVISOR-NOT-SET")
        self.error(
            await self.set_password(self.a, account="wrong-account-password"),
            403,
            "E-IAU-403-ACCOUNT-PASSWORD",
        )
        self.error(await self.set_password(self.a, password=PASSWORD), 400, "E-API-400")
        response = await self.set_password(self.b)
        assert response.status_code == 200, response.text
        assert response.json()["data"]["epoch"] == 1  # the first password revokes nothing

        supervisor_key = _p256()
        self.error(await self.supervisor(self.a, self.a["key"]), 422, "E-IAU-422-PUBLIC-KEY")
        self.error(
            await self.supervisor(self.a, supervisor_key, "wrong-supervisor-pw"),
            403,
            "E-IAU-403-SUPERVISOR-PASSWORD",
        )
        granted = await self.supervisor(self.a, supervisor_key)
        assert granted.status_code == 200, granted.text
        data = granted.json()["data"]
        normal = self.parsed(data["certificate"])
        boss = self.parsed(data["supervisor_certificate"])
        assert data["supervisor_certificate"]["role"] == "supervisor"
        assert (normal[2], boss[2]) == (0, 1)  # role bit 0
        assert normal[4:6] == boss[4:6]  # same org and tablet
        assert (normal[8], boss[8]) == (self.a["key"], supervisor_key)
        # Renewal keeps the supervisor certificate without the password.
        renewed = await self.credential(self.a)
        assert renewed["supervisor_certificate"] is not None
        # The terminal key may not be the supervisor key.
        same = await self.call("POST", "/credential", self.a, {"public_key": _b64(supervisor_key)})
        self.error(same, 422, "E-IAU-422-PUBLIC-KEY")
        # Another terminal without the password stays an ordinary one.
        assert (await self.credential(self.b))["supervisor_certificate"] is None

    async def test_changing_the_password_drops_supervisor_keys_and_raises_the_epoch(self) -> None:
        await self.set_password(self.a)
        await self.credential(self.a)
        await self.supervisor(self.a, _p256())
        changed = await self.set_password(self.b, password="another-supervisor-pw")
        assert changed.json()["data"]["epoch"] == 2
        renewed = await self.credential(self.a)
        assert renewed["supervisor_certificate"] is None
        assert renewed["certificate"]["epoch"] == 2
        self.error(await self.supervisor(self.a, _p256()), 403, "E-IAU-403-SUPERVISOR-PASSWORD")
        again = await self.supervisor(self.a, _p256(), "another-supervisor-pw")
        assert again.json()["data"]["supervisor_certificate"]["epoch"] == 2

    async def test_wrong_passwords_lock_for_fifteen_minutes(self) -> None:
        await self.set_password(self.a)
        await self.credential(self.a)
        for _ in range(5):
            self.error(
                await self.supervisor(self.a, _p256(), "wrong-supervisor-pw"),
                403,
                "E-IAU-403-SUPERVISOR-PASSWORD",
            )
        locked = await self.supervisor(self.a, _p256())
        self.error(locked, 429, "E-IAU-429-LOCKED")
        assert locked.json()["error"]["retryable"] is True
        self.now += timedelta(minutes=15)
        assert (await self.supervisor(self.a, _p256())).status_code == 200


class Insoles(_AuthorityApi):
    async def bind(self, terminal: dict, device: str = DEVICE, seq: int = 7):
        return await self.call(
            "POST", "/bind-licences", terminal, {"device": device, "org_seq": seq}
        )

    async def test_first_institution_owns_the_insole(self) -> None:
        cred = await self.credential(self.a)
        response = await self.bind(self.a)
        assert response.status_code == 200, response.text
        licence = response.json()["data"]
        assert licence["org"] == cred["org"] and licence["tablet"] == "0" * 16
        message = licence_message(
            key_id=0, kind=1, device=int(DEVICE, 16), org=int(cred["org"], 16), tablet=0, seq=7
        )
        Ed25519PublicKey.from_public_bytes(self.signer.public_key).verify(  # type: ignore[union-attr]
            base64.b64decode(licence["signature"]), message
        )
        assert (await self.bind(self.b, seq=8)).status_code == 200  # same institution
        self.error(await self.bind(self.foreign), 409, "E-IAU-409-OWNED-ELSEWHERE")
        self.error(await self.bind(self.a, device="0" * 16), 400, "E-API-400")

        released = await self.authority.platform_release(
            self.operator(), DEVICE, PlatformInsoleActionRequest(reason_code="transfer")
        )
        assert released.action == "released"
        assert (await self.bind(self.foreign)).status_code == 200
        self.error(await self.bind(self.a), 409, "E-IAU-409-OWNED-ELSEWHERE")
        with pytest.raises(PlatformAuthorizationDenied):
            await self.authority.platform_release(
                self.operator(PlatformRole.SUPPORT),
                DEVICE,
                PlatformInsoleActionRequest(reason_code="x"),
            )

    async def test_identity_is_kept_and_a_change_is_refused_until_reset(self) -> None:
        istat, repaired = _b64(_p256()), _b64(_p256())
        path = f"/insoles/{DEVICE}/identity"
        self.error(
            await self.call("PUT", path, self.a, {"identity_key": istat}),
            409,
            "E-IAU-409-NOT-OWNED",
        )
        await self.bind(self.a)
        assert (await self.call("PUT", path, self.a, {"identity_key": istat})).status_code == 200
        assert (await self.call("PUT", path, self.b, {"identity_key": istat})).status_code == 200
        self.error(
            await self.call("PUT", path, self.b, {"identity_key": repaired}),
            409,
            "E-IAU-409-IDENTITY-CHANGED",
        )
        directory = (await self.call("GET", "/directory", self.b)).json()["data"]
        assert directory["insoles"] == [{"device": DEVICE, "identity_key": istat}]
        await self.authority.platform_reset_identity(
            self.operator(), DEVICE, PlatformInsoleActionRequest(reason_code="repair")
        )
        assert (await self.call("PUT", path, self.b, {"identity_key": repaired})).status_code == 200
        foreign = (await self.call("GET", "/directory", self.foreign)).json()["data"]
        assert foreign["insoles"] == []

    async def test_takeovers_are_recorded(self) -> None:
        await self.bind(self.a)
        response = await self.call(
            "POST",
            "/takeovers",
            self.b,
            {
                "device": DEVICE,
                "mode": "supervisor",
                "right_seq": 42,
                "previous_holder": "00000000000000a1",
                "occurred_at": self.now.isoformat(),
            },
        )
        assert response.status_code == 201, response.text
        (record,) = self.store.takeovers
        assert (record.mode, record.right_seq, record.previous_holder) == ("supervisor", 42, 0xA1)
        self.error(
            await self.call(
                "POST",
                "/takeovers",
                self.foreign,
                {
                    "device": DEVICE,
                    "mode": "take",
                    "right_seq": 1,
                    "occurred_at": self.now.isoformat(),
                },
            ),
            409,
            "E-IAU-409-NOT-OWNED",
        )


class WithoutKey(_AuthorityApi):
    def make_signer(self) -> InsoleAuthoritySigner | None:
        return None

    async def test_signing_routes_answer_unavailable_and_reads_still_work(self) -> None:
        response = await self.call(
            "POST", "/credential", self.a, {"public_key": _b64(self.a["key"])}
        )
        self.error(response, 503, "E-IAU-503-UNAVAILABLE")
        self.error(
            await self.call("POST", "/bind-licences", self.a, {"device": DEVICE, "org_seq": 1}),
            503,
            "E-IAU-503-UNAVAILABLE",
        )
        assert (await self.call("GET", "/directory", self.a)).status_code == 200


def test_signer_seed_differs_from_the_license_key(tmp_path: Path) -> None:
    from techflex_cloud_foundation.server.seed import SeedSettings

    license_seed = os.urandom(32)
    path = tmp_path / "insole-authority.key"
    path.write_text(base64.b64encode(license_seed).decode(), encoding="ascii")
    path.chmod(0o600)

    class _Settings:
        insole_authority_key_file = path
        insole_authority_key_id = 1
        license_private_key_b64 = base64.b64encode(license_seed).decode()

        def license_private_key(self) -> Ed25519PrivateKey:
            return Ed25519PrivateKey.from_private_bytes(license_seed)

    with pytest.raises(ValueError, match="License key"):
        SeedSettings.insole_authority_signer(_Settings())  # type: ignore[arg-type]
    _Settings.insole_authority_key_file = None  # type: ignore[assignment]
    assert SeedSettings.insole_authority_signer(_Settings()) is None  # type: ignore[arg-type]
