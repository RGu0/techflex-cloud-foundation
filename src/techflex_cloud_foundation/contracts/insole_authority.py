"""Insole-use certificates, supervisor password and bind licences (RAY-1171).

Wire contract for smart-insole protocol V1.6 §3, §8 and §9. Organisation,
terminal and device numbers are u64 on the insole and travel here as 16
lowercase hexadecimal digits; certificates, keys and signatures as base64.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from .access_control import PasswordValue
from .cloud import ContractModel
from .terminal_access import TerminalName

U64Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16}$")]
# 64 B (P-256 X||Y) is 88 base64 characters; 156 B is 208.
P256PublicKeyB64 = Annotated[str, StringConstraints(min_length=88, max_length=88)]
# The supervisor password protects a key that can be attacked offline on a
# stolen tablet, so it follows the account password rule of 12+ characters.
SupervisorPassword = PasswordValue

SUPERVISOR_REVOCATION_GRACE_DAYS = 7


class CertificateRole(StrEnum):
    TERMINAL = "terminal"
    SUPERVISOR = "supervisor"


class InsoleCredentialRequest(ContractModel):
    """Register (or confirm) the terminal's static key and fetch its certificates."""

    public_key: P256PublicKeyB64


class SupervisorCredentialRequest(ContractModel):
    """Register this terminal's supervisor key after the password is checked."""

    public_key: P256PublicKeyB64
    supervisor_password: SupervisorPassword


class SupervisorPasswordRequest(ContractModel):
    """Set or change the institution's supervisor password.

    Needs the institution account password again, so a terminal left unlocked
    cannot change it.
    """

    account_password: PasswordValue
    supervisor_password: SupervisorPassword


class IssuedCertificate(ContractModel):
    role: CertificateRole
    key_id: Annotated[int, Field(ge=0, le=255)]
    epoch: Annotated[int, Field(ge=0)]
    min_epoch: Annotated[int, Field(ge=0)]
    certificate: Annotated[str, StringConstraints(min_length=208, max_length=208)]


class InsoleCredentialResponse(ContractModel):
    org: U64Hex
    tablet: U64Hex
    terminal_name: TerminalName
    certificate: IssuedCertificate
    # Present while this terminal holds a supervisor key registered under the
    # current supervisor password; gone after the password changes.
    supervisor_certificate: IssuedCertificate | None = None
    supervisor_password_set: bool


class SupervisorPasswordResponse(ContractModel):
    supervisor_password_set: Literal[True] = True
    epoch: Annotated[int, Field(ge=0)]


class BindLicenceRequest(ContractModel):
    device: U64Hex
    # orgSeq from the AUTH_FINISH response of protocol §4.
    org_seq: Annotated[int, Field(ge=0, le=2**32 - 1)]


class BindLicenceResponse(ContractModel):
    key_id: Annotated[int, Field(ge=0, le=255)]
    type: Literal[1] = 1
    device: U64Hex
    org: U64Hex
    tablet: Literal["0000000000000000"] = "0000000000000000"
    seq: Annotated[int, Field(ge=0, le=2**32 - 1)]
    signature: Annotated[str, StringConstraints(min_length=88, max_length=88)]


class InsoleIdentityRequest(ContractModel):
    # iStat from the AUTH_START response, P-256 X||Y.
    identity_key: P256PublicKeyB64


class InsoleIdentityResponse(ContractModel):
    device: U64Hex
    identity_key: P256PublicKeyB64


class DirectoryTerminal(ContractModel):
    tablet: U64Hex
    terminal_name: TerminalName


class DirectoryInsole(ContractModel):
    device: U64Hex
    identity_key: P256PublicKeyB64 | None = None


class InsoleDirectoryResponse(ContractModel):
    """What a terminal needs to name holders and to check iStat offline."""

    org: U64Hex
    epoch: Annotated[int, Field(ge=0)]
    min_epoch: Annotated[int, Field(ge=0)]
    supervisor_password_set: bool
    terminals: tuple[DirectoryTerminal, ...]
    insoles: tuple[DirectoryInsole, ...]


class TakeoverMode(StrEnum):
    TAKE = "take"            # 3C mode 0
    SUPERVISOR = "supervisor"  # 3C mode 1
    TICKET = "ticket"        # 3C mode 2
    LICENCE = "licence"      # 3C mode 3


class TakeoverRecordRequest(ContractModel):
    """A takeover the terminal performed, uploaded when it is next online."""

    device: U64Hex
    mode: TakeoverMode
    right_seq: Annotated[int, Field(ge=0, le=2**32 - 1)]
    previous_holder: U64Hex | None = None
    occurred_at: datetime


class TakeoverRecordResponse(ContractModel):
    recorded: Literal[True] = True


class PlatformInsoleActionRequest(ContractModel):
    reason_code: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)
    ]


class PlatformInsoleActionResponse(ContractModel):
    device: U64Hex
    action: Literal["released", "identity_reset"]


__all__ = [
    "BindLicenceRequest",
    "BindLicenceResponse",
    "CertificateRole",
    "DirectoryInsole",
    "DirectoryTerminal",
    "InsoleCredentialRequest",
    "InsoleCredentialResponse",
    "InsoleDirectoryResponse",
    "InsoleIdentityRequest",
    "InsoleIdentityResponse",
    "IssuedCertificate",
    "PlatformInsoleActionRequest",
    "PlatformInsoleActionResponse",
    "SUPERVISOR_REVOCATION_GRACE_DAYS",
    "SupervisorCredentialRequest",
    "SupervisorPasswordRequest",
    "SupervisorPasswordResponse",
    "TakeoverMode",
    "TakeoverRecordRequest",
    "TakeoverRecordResponse",
    "U64Hex",
]
