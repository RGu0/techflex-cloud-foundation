"""Byte layouts and signatures of smart-insole protocol V1.6 (§3, §8).

The insole verifies these bytes, so they are built here exactly as the
protocol states: little-endian integers, Ed25519 (RFC 8032, no prehash) over
an ASCII domain label followed by the signed fields.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hmac
import os
from pathlib import Path
import struct
from typing import Final

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CERTIFICATE_VERSION: Final = 1
CERTIFICATE_SIZE: Final = 156
ROLE_SUPERVISOR: Final = 0x01
LICENCE_BIND: Final = 1
U64_MAX: Final = 2**64 - 1
U32_MAX: Final = 2**32 - 1
# keyId 0 is the public test key of protocol §3; it may only sign in test builds.
TEST_KEY_ID: Final = 0
PRODUCTION_KEY_IDS: Final = frozenset({1, 2})
# Public key of the protocol's published test seed ("authority key 0").
TEST_PUBLIC_KEY: Final = bytes.fromhex(
    "e379872da5fa898998b0194bcb67a729fcb152afe2418b33809038d76fa802dc"
)

_CERT_HEAD = struct.Struct("<BBBBQQII")
_LICENCE = struct.Struct("<BBQQQI")


class P256KeyInvalid(ValueError):
    """The 64 bytes are not an uncompressed P-256 point on the curve."""


def p256_public_key(raw: bytes) -> bytes:
    """Validate X||Y (big-endian, 32 B each) and return it unchanged."""
    if len(raw) != 64:
        raise P256KeyInvalid("P-256 public key must be 64 bytes")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + raw)
    except ValueError as exc:
        raise P256KeyInvalid("P-256 public key is not a point on the curve") from exc
    return raw


def decode_b64(value: str, *, length: int, name: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{name} must be base64") from exc
    if len(raw) != length:
        raise ValueError(f"{name} must decode to {length} bytes")
    return raw


def encode_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def u64_hex(value: int) -> str:
    return f"{value:016x}"


def parse_u64_hex(value: str) -> int:
    if len(value) != 16 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("expected 16 lowercase hexadecimal digits")
    return int(value, 16)


def certificate_body(
    *, key_id: int, role: int, org: int, tablet: int, epoch: int, min_epoch: int, public_key: bytes
) -> bytes:
    if not (0 < org <= U64_MAX and 0 < tablet <= U64_MAX):
        raise ValueError("org and tablet must be non-zero u64")
    if not 0 <= min_epoch <= epoch <= U32_MAX:
        raise ValueError("minEpoch must not exceed epoch")
    if role not in (0, ROLE_SUPERVISOR):
        raise ValueError("role must be 0 or the supervisor bit")
    return _CERT_HEAD.pack(
        CERTIFICATE_VERSION, key_id, role, 0, org, tablet, epoch, min_epoch
    ) + p256_public_key(public_key)


def licence_message(
    *, key_id: int, kind: int, device: int, org: int, tablet: int, seq: int
) -> bytes:
    if not (0 <= device <= U64_MAX and 0 < org <= U64_MAX and 0 <= tablet <= U64_MAX):
        raise ValueError("device, org and tablet must be u64; org non-zero")
    if not 0 <= seq <= U32_MAX:
        raise ValueError("seq must be u32")
    return b"SI16-LIC" + _LICENCE.pack(key_id, kind, device, org, tablet, seq)


@dataclass(frozen=True, slots=True)
class InsoleAuthoritySigner:
    """Signs certificates and licences with one authorization key.

    Holds the private key in memory only. Production builds of the insole
    compile public keys 1 and 2; key 0 is the published test key and is
    accepted only when ``allow_test_key`` is set (tests and local mocks).
    """

    key_id: int
    private_key: Ed25519PrivateKey

    @classmethod
    def create(
        cls, *, key_id: int, private_key: Ed25519PrivateKey, allow_test_key: bool = False
    ) -> InsoleAuthoritySigner:
        public = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        is_test = key_id == TEST_KEY_ID or hmac.compare_digest(public, TEST_PUBLIC_KEY)
        if is_test and not allow_test_key:
            raise ValueError("the public protocol test key cannot sign outside tests")
        if not is_test and key_id not in PRODUCTION_KEY_IDS:
            raise ValueError("authorization key id must be 1 or 2")
        if is_test and key_id != TEST_KEY_ID:
            raise ValueError("the protocol test key has key id 0")
        return cls(key_id=key_id, private_key=private_key)

    @property
    def public_key(self) -> bytes:
        return self.private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def certificate(
        self, *, role: int, org: int, tablet: int, epoch: int, min_epoch: int, public_key: bytes
    ) -> bytes:
        body = certificate_body(
            key_id=self.key_id, role=role, org=org, tablet=tablet,
            epoch=epoch, min_epoch=min_epoch, public_key=public_key,
        )
        signed = body + self.private_key.sign(b"SI16-CERT" + body)
        assert len(signed) == CERTIFICATE_SIZE
        return signed

    def licence(self, *, kind: int, device: int, org: int, tablet: int, seq: int) -> bytes:
        message = licence_message(
            key_id=self.key_id, kind=kind, device=device, org=org, tablet=tablet, seq=seq
        )
        return self.private_key.sign(message)


def verify_certificate(certificate: bytes, public_key: bytes) -> bool:
    if len(certificate) != CERTIFICATE_SIZE:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            certificate[92:], b"SI16-CERT" + certificate[:92]
        )
    except Exception:
        return False
    return True


def load_signer_file(path: Path | str, *, key_id: int) -> InsoleAuthoritySigner:
    """Load a base64 Ed25519 seed from a 0600 file owned by the service user.

    The mode and owner are POSIX checks; Windows has no such mode bits.
    """
    resolved = Path(path).expanduser().resolve()
    status = resolved.stat()
    if os.name != "nt" and status.st_mode & 0o777 != 0o600:
        raise ValueError("insole authority key file permissions must be exactly 0600")
    if hasattr(os, "getuid") and status.st_uid != os.getuid():
        raise ValueError("insole authority key file must be owned by the service user")
    seed = decode_b64(
        resolved.read_text(encoding="ascii").strip(), length=32, name="insole authority key"
    )
    return InsoleAuthoritySigner.create(
        key_id=key_id, private_key=Ed25519PrivateKey.from_private_bytes(seed)
    )


__all__ = [
    "CERTIFICATE_SIZE",
    "InsoleAuthoritySigner",
    "LICENCE_BIND",
    "P256KeyInvalid",
    "ROLE_SUPERVISOR",
    "TEST_KEY_ID",
    "TEST_PUBLIC_KEY",
    "certificate_body",
    "decode_b64",
    "encode_b64",
    "licence_message",
    "load_signer_file",
    "p256_public_key",
    "parse_u64_hex",
    "u64_hex",
    "verify_certificate",
]
