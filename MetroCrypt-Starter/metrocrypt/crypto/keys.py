from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
MAX_STATION_CODE = 65535

@dataclass(frozen=True)
class EndpointKeys:
    exchange: X25519PrivateKey = field(repr=False)
    signing: Ed25519PrivateKey = field(repr=False)

    @classmethod
    def generate(cls) -> "EndpointKeys":
        exchange_key = X25519PrivateKey.generate()
        signing_key = Ed25519PrivateKey.generate()

        return cls(
            exchange=exchange_key,
            signing=signing_key,
        )



@dataclass(frozen=True)
class PublicEndpoint:
    exchange: X25519PublicKey
    signing: Ed25519PublicKey


@dataclass(frozen=True)
class PublicDirectory:
    ali: PublicEndpoint
    mohsen: PublicEndpoint
    stations: Mapping[int, Ed25519PublicKey]
    control: Ed25519PublicKey


@dataclass(frozen=True)
class Keys:
    ali: EndpointKeys = field(repr=False)
    mohsen: EndpointKeys = field(repr=False)
    stations: Mapping[int, Ed25519PrivateKey] = field(repr=False)
    control: Ed25519PrivateKey = field(repr=False)
    public: PublicDirectory


def _validate_station_code(code: int) -> None:
    if type(code) is not int or not 0 <= code <= MAX_STATION_CODE:
        raise ValueError("Invalid station code")

def generate_keys(stations: Iterable[int], public_path: str | Path | None = None) -> Keys:
    # TODO: Validate station codes and generate independent Ed25519 keys for each station and control.
    # TODO: Give Ali and Mohsen both key pairs. Derive a directory of public keys from these identities.
    # TODO: Save the public directory when a path is supplied.
    raise NotImplementedError


def save_public_keys(directory: PublicDirectory, path: str | Path) -> None:
    # TODO: Encode each raw 32-byte public key as hex and station codes as decimal strings.
    # TODO: Write the four sections ali, mohsen, stations and control in UTF-8 JSON.
    raise NotImplementedError


def load_public_keys(path: str | Path) -> PublicDirectory:
    # TODO: Validate the directory shape, station codes, hex data and raw key sizes.
    # TODO: Reconstruct the correct public-key class for each role and algorithm.
    raise NotImplementedError

