"""Versioned transaction hashing and independently signed checkpoints."""

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .signatures import SignatureKeys, encode as _encode, read_signatures, sign_bundle, signature_rows, verify_bundle


class AuditVerificationError(ValueError):
    """The ledger or its trusted checkpoint could not be verified."""


@dataclass(frozen=True)
class AuditHead:
    sequence: int
    digest: str
    balance_digest: str | None = None


GENESIS = AuditHead(0, "0" * 64)
CHECKPOINT_DOMAIN = "vio.audit.checkpoint.v1"
BALANCE_CHECKPOINT_DOMAIN = "vio.audit.checkpoint.v2"


def record_digest(sequence: int, transaction_id: str, sender: str, recipient: str,
                  amount: int, previous_digest: str, evidence: bytes | None = None) -> str:
    domain = "vio.audit.transfer.v1" if evidence is None else "vio.audit.approved-transfer.v1"
    record = [domain, sequence, transaction_id, sender, recipient, amount, previous_digest]
    if evidence is not None:
        record.append(evidence.hex())
    return hashlib.sha256(_encode(record)).hexdigest()


def balance_digest(ledger_id: str, balances: dict[str, int]) -> str:
    return hashlib.sha256(_encode(["vio.audit.balances.v1", ledger_id, sorted(balances.items())])).hexdigest()


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _checkpoint_payload(ledger_id: str, head: AuditHead) -> list[object]:
    if (not isinstance(ledger_id, str) or not ledger_id
            or type(head.sequence) is not int or head.sequence < 0
            or not _is_digest(head.digest)):
        raise AuditVerificationError("Invalid checkpoint fields")
    if head.balance_digest is None:
        if head.sequence == 0 and head != GENESIS:
            raise AuditVerificationError("Invalid checkpoint genesis")
        return [CHECKPOINT_DOMAIN, ledger_id, head.sequence, head.digest]
    if not _is_digest(head.balance_digest) or (head.sequence == 0 and head.digest != head.balance_digest):
        raise AuditVerificationError("Invalid checkpoint balance digest")
    return [BALANCE_CHECKPOINT_DOMAIN, ledger_id, head.sequence, head.digest, head.balance_digest]


def sign_checkpoint(head: AuditHead, ledger_id: str, private_key: Ed25519PrivateKey | Mapping,
                    *, policy_version: int | None = None) -> bytes:
    """Sign a verified head for retention outside the database's trust domain."""
    payload = _checkpoint_payload(ledger_id, head)
    if isinstance(private_key, Mapping):
        if type(policy_version) is not int or policy_version < 1:
            raise ValueError("A checkpoint signature bundle requires a positive policy version")
        fields = ["vio.audit.checkpoint.signatures.v1", policy_version, payload]
        return _encode([fields, signature_rows(sign_bundle(private_key, fields))])
    if policy_version is not None or not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Legacy checkpoints require an Ed25519 key and no policy version")
    return _encode([payload, private_key.sign(_encode(payload)).hex()])


@dataclass(frozen=True)
class CheckpointPolicy:
    version: int
    keys: SignatureKeys

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version < 1 or not isinstance(self.keys, SignatureKeys):
            raise ValueError("Invalid trusted checkpoint policy")


@dataclass(frozen=True)
class TrustedCheckpoint:
    """Retained checkpoint bytes and independently configured signer and ledger ID."""

    content: bytes
    ledger_id: str
    public_key: Ed25519PublicKey | CheckpointPolicy

    def verify(self) -> AuditHead:
        try:
            fields, signatures = json.loads(self.content)
            if isinstance(self.public_key, CheckpointPolicy):
                domain, version, payload = fields
                if (domain != "vio.audit.checkpoint.signatures.v1" or type(version) is not int
                        or version != self.public_key.version):
                    raise AuditVerificationError("Checkpoint signature policy version does not match")
            else:
                payload = fields
            _, ledger_id, sequence, digest, *balances = payload
            head = AuditHead(sequence, digest, *balances)
            if payload != _checkpoint_payload(ledger_id, head) or ledger_id != self.ledger_id:
                raise AuditVerificationError("Checkpoint domain or ledger ID does not match")
            if isinstance(self.public_key, CheckpointPolicy):
                bundle = read_signatures(signatures)
                canonical = signature_rows(bundle)
                verify_bundle(self.public_key.keys, fields, bundle)
            elif isinstance(self.public_key, Ed25519PublicKey) and isinstance(signatures, str):
                signature = bytes.fromhex(signatures)
                canonical = signature.hex()
                self.public_key.verify(signature, _encode(fields))
            else:
                raise AuditVerificationError("Checkpoint signature format does not match its trusted policy")
            if self.content != _encode([fields, canonical]):
                raise AuditVerificationError("Malformed checkpoint encoding")
        except AuditVerificationError:
            raise
        except InvalidSignature as error:
            raise AuditVerificationError("Invalid checkpoint signature") from error
        except (ValueError, TypeError, AttributeError) as error:
            raise AuditVerificationError("Malformed checkpoint") from error
        return head
