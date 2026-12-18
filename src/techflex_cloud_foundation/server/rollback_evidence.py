"""Optional, incident-scoped observation of the force-plate completion gate."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit
from uuid import UUID

from techflex_cloud_foundation.contracts.cloud import IngestStatus, SessionCreateRequest
from techflex_cloud_foundation.server.principal import IngestionPrincipal
from techflex_cloud_foundation.server.repository import SessionRecord


@dataclass(frozen=True)
class Attempt:
    operation_id: UUID
    attempt_count: int
    manifest_sha256: str

    @classmethod
    def parse(cls, operation: str, count: str, digest: str) -> Attempt | None:
        if not re.fullmatch("[1-9][0-9]{0,8}", count) or not re.fullmatch("[0-9a-f]{64}", digest):
            return None
        try:
            uid = UUID(operation)
        except ValueError:
            return None
        if str(uid) != operation or not uid.int:
            return None
        return cls(uid, int(count), digest)


@dataclass(frozen=True)
class RollbackEvidence:
    """One operator-declared window on one seed origin, shared across restarts."""

    target: str
    incident_id: UUID
    starts: datetime
    ends: datetime
    ledger: Path

    def __post_init__(self) -> None:
        parsed = urlsplit(self.target)
        if (
            not parsed.hostname
            or self.target != f"https://{parsed.hostname}:7443"
            or not self.incident_id.int
            or self.starts.utcoffset() is None
            or self.ends.utcoffset() is None
            or not timedelta(0) < self.ends - self.starts <= timedelta(days=7)
            or not self.ledger.is_absolute()
        ):
            raise ValueError("invalid rollback evidence window")

    def _binding(
        self, principal: IngestionPrincipal, session: SessionRecord, attempt: Attempt
    ) -> str | None:
        request = session.request
        now = datetime.now(UTC)
        if (
            not isinstance(request, SessionCreateRequest)
            or not self.starts <= now < self.ends
            or principal.expires_at <= now
            or not principal.allow_upload
            or not principal.account_id
            or principal.terminal_access
            or principal.tenant_id != session.tenant_id
            or request.versions.payload_schema != "raw-segment/1"
            or principal.terminal_id != request.client_installation_id
            or principal.terminal_id != request.terminal_id
            or session.ingest_status != IngestStatus.RECEIVING
            or session.manifest_sha256 is not None
            or session.expected_manifest_sha256 not in (None, attempt.manifest_sha256)
        ):
            return None
        # Do not persist patient identifiers, credentials or even plaintext queue IDs.
        identity = (
            self.target, self.incident_id, self.starts.isoformat(), self.ends.isoformat(),
            principal.tenant_id, principal.terminal_id, principal.account_id,
            principal.license_id, principal.hardware_id, request.session_id,
            session.request_sha256, attempt.operation_id, attempt.attempt_count,
        )
        return hashlib.sha256(json.dumps(identity, default=str).encode()).hexdigest()

    def _private_store(self) -> bool:
        if not hasattr(os, "geteuid"):
            return False
        try:
            return (
                self.ledger.parent.is_dir()
                and not self.ledger.parent.is_symlink()
                and self.ledger.parent.stat().st_uid == os.geteuid()
                and self.ledger.parent.stat().st_mode & 0o077 == 0
                and not self.ledger.is_symlink()
                and (
                    not self.ledger.exists()
                    or (
                        self.ledger.is_file()
                        and self.ledger.stat().st_nlink == 1
                        and self.ledger.stat().st_uid == os.geteuid()
                        and self.ledger.stat().st_mode & 0o022 == 0
                    )
                )
            )
        except (OSError, RuntimeError, AttributeError):
            return False

    def record_rejection(
        self, principal: IngestionPrincipal, session: SessionRecord, attempt: Attempt
    ) -> None:
        key = self._binding(principal, session, attempt)
        if not key or not self._private_store():
            return
        try:
            self.ledger.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            if not self._private_store():
                return
        except OSError:
            return
        try:
            with closing(sqlite3.connect(self.ledger, timeout=0.2)) as db, db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS refusals "
                    "(binding TEXT PRIMARY KEY, digest TEXT NOT NULL)"
                )
                # A conflicting retry permanently disqualifies this binding.
                db.execute(
                    "INSERT INTO refusals VALUES (?, ?) ON CONFLICT(binding) DO UPDATE "
                    "SET digest='' WHERE refusals.digest != excluded.digest",
                    (key, attempt.manifest_sha256),
                )
        except sqlite3.Error:
            # Never turn a definitive refusal into an upload retry.
            return

    def read(
        self, principal: IngestionPrincipal, session: SessionRecord, attempt: Attempt,
        restored: bool,
    ) -> dict[str, object] | None:
        key = self._binding(principal, session, attempt)
        if not key or not self._private_store():
            return None
        try:
            uri = self.ledger.as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as db:
                match = db.execute(
                    "SELECT digest FROM refusals WHERE binding=?", (key,)
                ).fetchone()
        except sqlite3.Error:
            return None
        now = datetime.now(UTC)
        expires = min(self.ends, principal.expires_at, now + timedelta(seconds=60))
        if match != (attempt.manifest_sha256,) or not self.starts <= now < expires:
            return None
        return {
            "target": self.target,
            "incident_id": str(self.incident_id),
            "session_id": str(session.request.session_id),
            "operation_id": str(attempt.operation_id),
            "attempt_count": attempt.attempt_count,
            "manifest_sha256": attempt.manifest_sha256,
            "compatibility": "restored" if restored else "incompatible",
            "cause_verified": True,
            "identity_matches": True,
            "authorized": True,
            "expires_at": expires.isoformat(),
        }
