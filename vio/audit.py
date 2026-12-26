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


GENESIS = AuditHead(0, "0" * 64)
CHECKPOINT_DOMAIN = "vio.audit.checkpoint.v1"


def _encode(values: list[object]) -> bytes:
    return json.dumps(values, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def record_digest(sequence: int, transaction_id: str, sender: str, recipient: str,
                  amount: int, previous_digest: str) -> str:
    record = ["vio.audit.transfer.v1", sequence, transaction_id, sender, recipient, amount, previous_digest]
    return hashlib.sha256(_encode(record)).hexdigest()


def _checkpoint_payload(ledger_id: str, head: AuditHead) -> list[object]:
    if (not isinstance(ledger_id, str) or not ledger_id
            or type(head.sequence) is not int or head.sequence < 0
            or not isinstance(head.digest, str) or not re.fullmatch(r"[0-9a-f]{64}", head.digest)
            or (head.sequence == 0 and head != GENESIS)):
        raise AuditVerificationError("Invalid checkpoint fields")
    return [CHECKPOINT_DOMAIN, ledger_id, head.sequence, head.digest]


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
            (domain, ledger_id, sequence, digest), signature_hex = json.loads(self.content)
            head = AuditHead(sequence, digest)
            payload = _checkpoint_payload(ledger_id, head)
            if domain != CHECKPOINT_DOMAIN or ledger_id != self.ledger_id:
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
