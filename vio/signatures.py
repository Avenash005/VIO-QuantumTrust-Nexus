"""Algorithm dispatch and policy-bound signature bundles backed by PyCA."""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa


class Algorithm(StrEnum):
    ED25519 = "Ed25519"
    ML_DSA_65 = "ML-DSA-65"


class SignatureMode(StrEnum):
    CLASSICAL = "classical"
    HYBRID = "hybrid"
    POST_QUANTUM = "post-quantum"


SUITES = {
    SignatureMode.CLASSICAL: (Algorithm.ED25519,),
    SignatureMode.HYBRID: (Algorithm.ED25519, Algorithm.ML_DSA_65),
    SignatureMode.POST_QUANTUM: (Algorithm.ML_DSA_65,),
}


def encode(values: list[object]) -> bytes:
    text = json.dumps(values, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if text.isascii():
        return text.encode("ascii")
    # An explicit surrogate pair and a single non-BMP scalar otherwise get the same JSON escapes.
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("Authenticated records require Unicode scalar values") from error
    return json.dumps(values, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


@dataclass(frozen=True)
class SignatureProvider:
    private_type: type
    public_type: type

    def generate(self):
        return self.private_type.generate()

    def sign(self, key, message: bytes) -> bytes:
        if not isinstance(key, self.private_type):
            raise ValueError("Private key does not match signature algorithm")
        return key.sign(message)

    def verify(self, key, signature: bytes, message: bytes) -> None:
        if not isinstance(key, self.public_type):
            raise ValueError("Public key does not match signature algorithm")
        key.verify(signature, message)


PROVIDERS = {
    Algorithm.ED25519: SignatureProvider(ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey),
    Algorithm.ML_DSA_65: SignatureProvider(mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
}


@dataclass(frozen=True)
class SignatureKeys:
    mode: SignatureMode
    keys: Mapping

    def __post_init__(self) -> None:
        mode = SignatureMode(self.mode)
        keys = {Algorithm(algorithm): key for algorithm, key in self.keys.items()}
        if set(keys) != set(SUITES[mode]) or any(
            not isinstance(key, PROVIDERS[algorithm].public_type) for algorithm, key in keys.items()
        ):
            raise ValueError("Public keys do not match the required signature suite")
        object.__setattr__(self, "mode", mode)
        object.__setattr__(self, "keys", MappingProxyType(keys))

    def bindings(self) -> tuple[tuple[str, str], ...]:
        return tuple((algorithm.value, hashlib.sha256(self.keys[algorithm].public_bytes_raw()).hexdigest())
                     for algorithm in SUITES[self.mode])


@dataclass(frozen=True)
class Signature:
    algorithm: str
    key_id: str
    value: bytes


def signature_rows(bundle: tuple[Signature, ...]) -> list[list[str]]:
    return [[signature.algorithm, signature.key_id, signature.value.hex()] for signature in bundle]


def read_signatures(rows: list) -> tuple[Signature, ...]:
    return tuple(Signature(algorithm, key_id, bytes.fromhex(value)) for algorithm, key_id, value in rows)


def sign_bundle(keys: Mapping, fields: list[object]) -> tuple[Signature, ...]:
    keys = {Algorithm(algorithm): key for algorithm, key in keys.items()}
    mode = next((mode for mode, suite in SUITES.items() if set(keys) == set(suite)), None)
    if mode is None or any(not isinstance(key, PROVIDERS[algorithm].private_type) for algorithm, key in keys.items()):
        raise ValueError("Private keys do not match a supported signature suite")
    public = SignatureKeys(mode, {algorithm: key.public_key() for algorithm, key in keys.items()})
    bindings = public.bindings()
    payload = encode([*fields, bindings])
    return tuple(Signature(algorithm, key_id, PROVIDERS[algorithm].sign(keys[algorithm], payload))
                 for algorithm, key_id in bindings)


def verify_bundle(keys: SignatureKeys, fields: list[object], bundle: tuple[Signature, ...]) -> None:
    bindings = keys.bindings()
    if (not isinstance(bundle, tuple) or any(not isinstance(signature, Signature) or
            not isinstance(signature.value, bytes) for signature in bundle)
            or tuple((signature.algorithm, signature.key_id) for signature in bundle) != bindings):
        raise InvalidSignature("Required algorithms or key identifiers do not match")
    payload = encode([*fields, bindings])
    for signature in bundle:
        PROVIDERS[signature.algorithm].verify(keys.keys[signature.algorithm], signature.value, payload)
