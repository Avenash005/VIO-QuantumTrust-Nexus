"""External trust configuration and 2-of-3 Ed25519 transaction evidence."""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .audit import _encode

if TYPE_CHECKING:
    from .ledger import Transfer


class ApprovalError(ValueError):
    """The submitted or recorded approvals did not meet the trusted policy."""


@dataclass(frozen=True)
class ApprovalPolicy:
    version: int
    approvers: Mapping[str, Ed25519PublicKey]
    revoked: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        approvers = dict(self.approvers)
        revoked = frozenset(self.revoked)
        if type(self.version) is not int or self.version < 1:
            raise ValueError("Policy version must be a positive integer")
        if len(approvers) != 3 or any(not isinstance(name, str) or not name or
                                      not isinstance(key, Ed25519PublicKey) for name, key in approvers.items()):
            raise ValueError("A policy requires three named Ed25519 keys")
        if len({key.public_bytes_raw() for key in approvers.values()}) != 3 or not revoked <= approvers.keys():
            raise ValueError("Approver keys must be distinct and revocations must name known approvers")
        object.__setattr__(self, "approvers", MappingProxyType(approvers))
        object.__setattr__(self, "revoked", revoked)


@dataclass(frozen=True)
class Authorization:
    ledger_id: str
    opening_balances: Mapping[str, int]
    policies: tuple[ApprovalPolicy, ...]

    def __post_init__(self) -> None:
        policies = tuple(self.policies)
        versions = [policy.version for policy in policies]
        if not isinstance(self.ledger_id, str) or not self.ledger_id:
            raise ValueError("A protected ledger requires an external ledger ID")
        if not versions or versions != sorted(set(versions)):
            raise ValueError("Policy history must have strictly increasing versions")
        object.__setattr__(self, "policies", policies)
        object.__setattr__(self, "opening_balances", MappingProxyType(dict(self.opening_balances)))

    @property
    def active(self) -> ApprovalPolicy:
        return self.policies[-1]


@dataclass(frozen=True)
class Approval:
    signer_id: str
    signature: bytes


def _approval_payload(ledger_id: str, version: int, transfer: "Transfer", signer_id: str) -> bytes:
    return _encode(["vio.authorization.approval.v1", ledger_id, version, signer_id,
                    transfer.transaction_id, transfer.sender, transfer.recipient, transfer.amount])


def sign_approval(ledger_id: str, version: int, transfer: "Transfer", signer_id: str,
                  key: Ed25519PrivateKey) -> Approval:
    return Approval(signer_id, key.sign(_approval_payload(ledger_id, version, transfer, signer_id)))


def verify_approvals(ledger_id: str, policy: ApprovalPolicy, transfer: "Transfer",
                     approvals: Sequence[Approval]) -> bytes:
    verified = {}
    for approval in approvals:
        if (not isinstance(approval, Approval) or not isinstance(approval.signer_id, str)
                or not isinstance(approval.signature, bytes) or len(approval.signature) != 64):
            raise ApprovalError("Malformed approval")
        signer = approval.signer_id
        if signer in verified:
            raise ApprovalError("Duplicate approver")
        if signer in policy.revoked or signer not in policy.approvers:
            raise ApprovalError("Revoked or unknown approver")
        try:
            policy.approvers[signer].verify(approval.signature, _approval_payload(ledger_id, policy.version,
                                                                                 transfer, signer))
        except InvalidSignature as error:
            raise ApprovalError("Invalid approval signature") from error
        verified[signer] = approval.signature.hex()
    if len(verified) < 2:
        raise ApprovalError("Two independent approvals are required")
    return _encode([policy.version, sorted(verified.items())])


def verify_evidence(authorization: Authorization, transfer: "Transfer", evidence: bytes) -> int:
    try:
        version, entries = json.loads(evidence)
        if type(version) is not int:
            raise ApprovalError("Invalid recorded policy version")
        policy = next((policy for policy in authorization.policies if policy.version == version), None)
        if policy is None:
            raise ApprovalError("Unknown recorded policy version")
        approvals = [Approval(signer, bytes.fromhex(signature)) for signer, signature in entries]
        if evidence != verify_approvals(authorization.ledger_id, policy, transfer, approvals):
            raise ApprovalError("Noncanonical approval evidence")
    except ApprovalError:
        raise
    except (ValueError, TypeError) as error:
        raise ApprovalError("Malformed stored approval evidence") from error
    return version
