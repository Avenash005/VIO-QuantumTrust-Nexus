"""Standalone ML-KEM-768 demonstration and synthetic crypto benchmark."""

import argparse
import platform
from hmac import compare_digest
from statistics import median
from timeit import repeat

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from .signatures import PROVIDERS


def key_establishment_demo() -> tuple[int, int]:
    recipient = MLKEM768PrivateKey.generate()
    public_key = recipient.public_key()
    sender_secret, ciphertext = public_key.encapsulate()
    recipient_secret = recipient.decapsulate(ciphertext)
    if not compare_digest(sender_secret, recipient_secret):
        raise RuntimeError("ML-KEM shared secrets did not agree")
    return len(sender_secret), len(ciphertext)


def benchmark(samples: int = 1000, batches: int = 7) -> None:
    def micros(operation) -> float:
        operation()
        return median(repeat(operation, number=samples, repeat=batches)) * 1e6 / samples

    print(f"{platform.platform()} {platform.machine()}, Python {platform.python_version()}, "
          f"cryptography {cryptography.__version__}, {backend.openssl_version_text()}")
    message = b"VIO synthetic benchmark"
    print(f"Median of {batches} batch means, {samples} calls per batch, {len(message)}-byte message.")
    for algorithm, provider in PROVIDERS.items():
        private = provider.generate()
        public = private.public_key()
        signature = provider.sign(private, message)
        signing = micros(lambda: provider.sign(private, message))
        verification = micros(lambda: provider.verify(public, signature, message))
        print(f"{algorithm}: public {len(public.public_bytes_raw())} B, private seed {len(private.private_bytes_raw())} B, "
              f"signature {len(signature)} B, sign {signing:.2f} us, verify {verification:.2f} us")
    private = MLKEM768PrivateKey.generate()
    public = private.public_key()
    secret, ciphertext = public.encapsulate()
    encapsulation = micros(public.encapsulate)
    decapsulation = micros(lambda: private.decapsulate(ciphertext))
    print(f"ML-KEM-768: public {len(public.public_bytes_raw())} B, private seed {len(private.private_bytes_raw())} B, "
          f"ciphertext {len(ciphertext)} B, secret {len(secret)} B, encapsulate {encapsulation:.2f} us, "
          f"decapsulate {decapsulation:.2f} us")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark", action="store_true", help="Measure the underlying cryptographic operations")
    args = parser.parse_args()
    secret_size, ciphertext_size = key_establishment_demo()
    print(f"ML-KEM-768 established matching {secret_size}-byte secrets using a {ciphertext_size}-byte ciphertext.")
    print("This demonstration establishes a key. It does not encrypt an application message or authenticate a peer.")
    if args.benchmark:
        benchmark()


if __name__ == "__main__":
    main()
