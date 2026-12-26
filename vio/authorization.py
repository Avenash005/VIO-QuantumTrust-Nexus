"""External trust configuration and 2-of-3 transaction evidence."""

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .signatures import (Algorithm, Signature, SignatureKeys, SignatureMode, encode as _encode,
                         read_signatures, sign_bundle, signature_rows, verify_bundle)

if TYPE_CHECKING:
    from .ledger import Transfer


class ApprovalError(ValueError):
    """The submitted or recorded approvals did not meet the trusted policy."""


@dataclass(frozen=True)
class ApprovalPolicy:
    version: int
    approvers: Mapping[str, Ed25519PublicKey | SignatureKeys]
    revoked: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        approvers = dict(self.approvers)
        revoked = frozenset(self.revoked)
        if type(self.version) is not int or not 0 < self.version <= 2**63 - 1:
            raise ValueError("Policy version must be a positive integer")
        if len(approvers) != 3 or any(not isinstance(name, str) or not name or
                                      not isinstance(key, (Ed25519PublicKey, SignatureKeys))
                                      for name, key in approvers.items()):
            raise ValueError("A policy requires three named authorities")
        formats = {key.mode if isinstance(key, SignatureKeys) else None for key in approvers.values()}
        if len(formats) != 1:
            raise ValueError("Authorities must use the same signature suite and format")
        bindings = [binding for key in approvers.values() for binding in _key_bindings(key)]
        if len(set(bindings)) != len(bindings) or not revoked <= approvers.keys():
            raise ValueError("Approver keys must be distinct and revocations must name known approvers")
        object.__setattr__(self, "approvers", MappingProxyType(approvers))
        object.__setattr__(self, "revoked", revoked)

    @property
    def bundled(self) -> bool:
        return isinstance(next(iter(self.approvers.values())), SignatureKeys)

    @property
    def mode(self) -> SignatureMode:
        key = next(iter(self.approvers.values()))
        return key.mode if isinstance(key, SignatureKeys) else SignatureMode.CLASSICAL


def _key_bindings(key: Ed25519PublicKey | SignatureKeys) -> tuple:
    if isinstance(key, SignatureKeys):
        return key.bindings()
    return ((Algorithm.ED25519.value, hashlib.sha256(key.public_bytes_raw()).hexdigest()),)


@dataclass(frozen=True)
class Authorization:
    ledger_id: str
    opening_balances: Mapping[str, int]
    policies: tuple[ApprovalPolicy, ...]
    active_version: Callable[[], int] | None = None

    def __post_init__(self) -> None:
        policies = tuple(self.policies)
        versions = [policy.version for policy in policies]
        if not isinstance(self.ledger_id, str) or not self.ledger_id:
            raise ValueError("A protected ledger requires an external ledger ID")
        if not versions or versions != sorted(set(versions)):
            raise ValueError("Policy history must have strictly increasing versions")
        modes = list(SignatureMode)
        for previous, current in zip(policies, policies[1:]):
            if (previous.bundled and not current.bundled
                    or modes.index(current.mode) < modes.index(previous.mode)):
                raise ValueError("Signature policy downgrade is forbidden")
        if policies[-1].bundled and not callable(self.active_version):
            raise ValueError("Signature bundles require a trusted active policy version source")
        object.__setattr__(self, "policies", policies)
        object.__setattr__(self, "opening_balances", MappingProxyType(dict(self.opening_balances)))

    @property
    def active(self) -> ApprovalPolicy:
        return self.policies[-1]

    def assert_active(self) -> None:
        if self.active_version is not None:
            version = self.active_version()
            if type(version) is not int or version != self.active.version:
                raise ApprovalError("Configured policy version is not the trusted active version")

    def fingerprint(self, version: int) -> str:
        history = [[policy.version, policy.bundled, policy.mode, sorted(policy.revoked),
                    [[name, _key_bindings(key)] for name, key in sorted(policy.approvers.items())]]
                   for policy in self.policies if policy.version <= version]
        return hashlib.sha256(_encode(["vio.authorization.policy-history.v1", self.ledger_id, history])).hexdigest()


@dataclass(frozen=True)
class Approval:
    signer_id: str
    signature: bytes | tuple[Signature, ...]


def _approval_fields(ledger_id: str, version: int, transfer: "Transfer", signer_id: str) -> list[object]:
    return ["vio.authorization.approval.v1", ledger_id, version, signer_id,
            transfer.transaction_id, transfer.sender, transfer.recipient, transfer.amount]


def sign_approval(ledger_id: str, version: int, transfer: "Transfer", signer_id: str,
                  key: Ed25519PrivateKey | Mapping) -> Approval:
    fields = _approval_fields(ledger_id, version, transfer, signer_id)
    if isinstance(key, Mapping):
        fields[0] = "vio.authorization.approval.v2"
        return Approval(signer_id, sign_bundle(key, fields))
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Legacy approvals require an Ed25519 key")
    return Approval(signer_id, key.sign(_encode(fields)))


def verify_approvals(ledger_id: str, policy: ApprovalPolicy, transfer: "Transfer",
                     approvals: Sequence[Approval]) -> bytes:
    verified = {}
    for approval in approvals:
        if not isinstance(approval, Approval) or not isinstance(approval.signer_id, str):
            raise ApprovalError("Malformed approval")
        signer = approval.signer_id
        if signer in verified:
            raise ApprovalError("Duplicate approver")
        if signer in policy.revoked or signer not in policy.approvers:
            raise ApprovalError("Revoked or unknown approver")
        key = policy.approvers[signer]
        fields = _approval_fields(ledger_id, policy.version, transfer, signer)
        try:
            if isinstance(key, SignatureKeys):
                fields[0] = "vio.authorization.approval.v2"
                verify_bundle(key, fields, approval.signature)
                verified[signer] = signature_rows(approval.signature)
            else:
                if not isinstance(approval.signature, bytes) or len(approval.signature) != 64:
                    raise ApprovalError("Malformed approval")
                key.verify(approval.signature, _encode(fields))
                verified[signer] = approval.signature.hex()
        except InvalidSignature as error:
            raise ApprovalError("Invalid approval signature") from error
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
        approvals = [Approval(signer, read_signatures(signature) if policy.bundled else bytes.fromhex(signature))
                     for signer, signature in entries]
        if evidence != verify_approvals(authorization.ledger_id, policy, transfer, approvals):
            raise ApprovalError("Noncanonical approval evidence")
    except ApprovalError:
        raise
    except (ValueError, TypeError) as error:
        raise ApprovalError("Malformed stored approval evidence") from error
    return version
