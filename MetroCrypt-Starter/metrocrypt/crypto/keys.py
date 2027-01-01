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
    


def _decode_public_key(value: str, key_class):
    if not isinstance(value, str):
        raise ValueError("Public key must be a hexadecimal string")

    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise ValueError("Invalid hexadecimal public key")

    if len(raw) != 32:
        raise ValueError("Public key must contain exactly 32 bytes")

    try:
        return key_class.from_public_bytes(raw)
    except (ValueError, TypeError):
        raise ValueError("Invalid public key")


def load_public_keys(path: str | Path) -> PublicDirectory:

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Cannot read public keys file")

    if not isinstance(data, dict):
        raise ValueError("Invalid public directory")

    required_sections = {"ali", "mohsen", "stations", "control"}

    if set(data.keys()) != required_sections:
        raise ValueError("Invalid public directory sections")

    # Validate Ali's keys.
    ali_data = data["ali"]

    if not isinstance(ali_data, dict):
        raise ValueError("Invalid Ali section")

    if set(ali_data.keys()) != {"x25519", "ed25519"}:
        raise ValueError("Invalid Ali keys")

    ali = PublicEndpoint(
        exchange=_decode_public_key(
            ali_data["x25519"],
            X25519PublicKey,
        ),
        signing=_decode_public_key(
            ali_data["ed25519"],
            Ed25519PublicKey,
        ),
    )

    # Validate Mohsen's keys.
    mohsen_data = data["mohsen"]

    if not isinstance(mohsen_data, dict):
        raise ValueError("Invalid Mohsen section")

    if set(mohsen_data.keys()) != {"x25519", "ed25519"}:
        raise ValueError("Invalid Mohsen keys")

    mohsen = PublicEndpoint(
        exchange=_decode_public_key(
            mohsen_data["x25519"],
            X25519PublicKey,
        ),
        signing=_decode_public_key(
            mohsen_data["ed25519"],
            Ed25519PublicKey,
        ),
    )

    # Validate station keys.
    stations_data = data["stations"]

    if not isinstance(stations_data, dict):
        raise ValueError("Invalid stations section")

    station_keys = {}

    for code_string, encoded_key in stations_data.items():

        if not isinstance(code_string, str):
            raise ValueError("Invalid station code")

        try:
            code = int(code_string)
        except ValueError:
            raise ValueError("Invalid station code")

        _validate_station_code(code)

        if str(code) != code_string:
            raise ValueError("Station codes must be decimal strings")

        station_keys[code] = _decode_public_key(
            encoded_key,
            Ed25519PublicKey,
        )

    # Validate control key.
    control = _decode_public_key(
        data["control"],
        Ed25519PublicKey,
    )

    return PublicDirectory(
        ali=ali,
        mohsen=mohsen,
        stations=station_keys,
        control=control,
    )

