"""Versioned transaction hashing and independently signed checkpoints."""

import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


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


def _encode(values: list[object]) -> bytes:
    return json.dumps(values, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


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


def sign_checkpoint(head: AuditHead, ledger_id: str, private_key: Ed25519PrivateKey) -> bytes:
    """Sign a verified head for retention outside the database's trust domain."""
    payload = _checkpoint_payload(ledger_id, head)
    return _encode([payload, private_key.sign(_encode(payload)).hex()])


@dataclass(frozen=True)
class TrustedCheckpoint:
    """Retained checkpoint bytes and independently configured signer and ledger ID."""

    content: bytes
    ledger_id: str
    public_key: Ed25519PublicKey

    def verify(self) -> AuditHead:
        try:
            fields, signature_hex = json.loads(self.content)
            _, ledger_id, sequence, digest, *balances = fields
            head = AuditHead(sequence, digest, *balances)
            payload = _checkpoint_payload(ledger_id, head)
            if fields != payload or ledger_id != self.ledger_id:
                raise AuditVerificationError("Checkpoint domain or ledger ID does not match")
            if (not isinstance(signature_hex, str) or not re.fullmatch(r"[0-9a-f]{128}", signature_hex)
                    or self.content != _encode([payload, signature_hex])):
                raise AuditVerificationError("Malformed checkpoint encoding")
            self.public_key.verify(bytes.fromhex(signature_hex), _encode(payload))
        except AuditVerificationError:
            raise
        except InvalidSignature as error:
            raise AuditVerificationError("Invalid checkpoint signature") from error
        except (ValueError, TypeError, AttributeError) as error:
            raise AuditVerificationError("Malformed checkpoint") from error
        return head
