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
    if isinstance(stations, (str, bytes)):
        raise ValueError("Stations must be an iterable of integer codes")

    try:
        station_codes = list(stations)
    except TypeError:
        raise ValueError("Invalid stations")

    seen = set()

    for code in station_codes:
        _validate_station_code(code)

        if code in seen:
            raise ValueError("Duplicate station code")

        seen.add(code)

    # Generate independent endpoint keys.
    ali = EndpointKeys.generate()
    mohsen = EndpointKeys.generate()

    # Generate an independent signing key for every station.
    station_keys = {
        code: Ed25519PrivateKey.generate()
        for code in station_codes
    }

    # Generate the control signing key.
    control_key = Ed25519PrivateKey.generate()

    # Build the public directory.
    public_directory = PublicDirectory(
        ali=PublicEndpoint(
            exchange=ali.exchange.public_key(),
            signing=ali.signing.public_key(),
        ),
        mohsen=PublicEndpoint(
            exchange=mohsen.exchange.public_key(),
            signing=mohsen.signing.public_key(),
        ),
        stations={
            code: key.public_key()
            for code, key in station_keys.items()
        },
        control=control_key.public_key(),
    )

    result = Keys(
        ali=ali,
        mohsen=mohsen,
        stations=station_keys,
        control=control_key,
        public=public_directory,
    )

    if public_path is not None:
        save_public_keys(public_directory, public_path)

    return result

def _raw_public_bytes(key) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

def save_public_keys(directory: PublicDirectory, path: str | Path) -> None:
    if not isinstance(directory, PublicDirectory):
        raise ValueError("Invalid public directory")

    # Validate station codes and key types.
    if not isinstance(directory.stations, Mapping):
        raise ValueError("Invalid stations mapping")

    ali = directory.ali
    mohsen = directory.mohsen

    if not isinstance(ali, PublicEndpoint):
        raise ValueError("Invalid Ali public keys")

    if not isinstance(mohsen, PublicEndpoint):
        raise ValueError("Invalid Mohsen public keys")

    if not isinstance(ali.exchange, X25519PublicKey):
        raise ValueError("Invalid Ali exchange key")

    if not isinstance(ali.signing, Ed25519PublicKey):
        raise ValueError("Invalid Ali signing key")

    if not isinstance(mohsen.exchange, X25519PublicKey):
        raise ValueError("Invalid Mohsen exchange key")

    if not isinstance(mohsen.signing, Ed25519PublicKey):
        raise ValueError("Invalid Mohsen signing key")

    if not isinstance(directory.control, Ed25519PublicKey):
        raise ValueError("Invalid control key")

    stations_data = {}

    for code, key in directory.stations.items():
        _validate_station_code(code)

        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Invalid station public key")

        stations_data[str(code)] = _raw_public_bytes(key).hex()

    data = {
        "ali": {
            "x25519": _raw_public_bytes(ali.exchange).hex(),
            "ed25519": _raw_public_bytes(ali.signing).hex(),
        },
        "mohsen": {
            "x25519": _raw_public_bytes(mohsen.exchange).hex(),
            "ed25519": _raw_public_bytes(mohsen.signing).hex(),
        },
        "stations": stations_data,
        "control": _raw_public_bytes(directory.control).hex(),
    }

    file_path = Path(path)

    file_path.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8",
    )
    


def load_public_keys(path: str | Path) -> PublicDirectory:
    # TODO: Validate the directory shape, station codes, hex data and raw key sizes.
    # TODO: Reconstruct the correct public-key class for each role and algorithm.
    raise NotImplementedError

