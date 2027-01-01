from dataclasses import dataclass
import hashlib
import struct
import json

HASH_BYTES = 32
SIGNATURE_BYTES = 64
HEADER_BYTES = 124
STAMP_BYTES = 112


@dataclass(frozen=True)
class Header:
    msg_id: bytes
    a: int
    b: int
    t_0: int
    nonce: bytes
    C: bytes
    tag: bytes
    sig_0: bytes


@dataclass(frozen=True)
class Record:
    i: int
    prev: int
    station: int
    next: int
    t_i: int
    h_prev: bytes
    sig_i: bytes


@dataclass(frozen=True)
class Passport:
    header: Header
    records: tuple[Record, ...] = ()

def _check_int(value, bits):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ValueError("Invalid unsigned integer")


def _check_bytes(value, length, name):
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(f"Invalid {name}")


def header_hash(header: Header) -> bytes:
    if not isinstance(header, Header):
        raise ValueError("Invalid header")

    _check_bytes(header.msg_id, 16, "msg_id")

    if not isinstance(header.C, bytes):
        raise ValueError("Invalid ciphertext")

    _check_int(header.a, 16)
    _check_int(header.b, 16)
    _check_int(header.t_0, 64)

    packed = struct.pack(
        ">HHQ",
        header.a,
        header.b,
        header.t_0
    )

    ciphertext_hash = hashlib.sha256(header.C).digest()
    data = header.msg_id + packed + ciphertext_hash

    return hashlib.sha256(data).digest()


def record_hash(record: Record) -> bytes:
    if not isinstance(record, Record):
        raise ValueError("Invalid record")

    _check_int(record.i, 16)
    _check_int(record.prev, 16)
    _check_int(record.station, 16)
    _check_int(record.next, 16)
    _check_int(record.t_i, 64)

    _check_bytes(record.h_prev, HASH_BYTES, "h_prev")

    packed = struct.pack(
        ">HHHHQ32s",
        record.i,
        record.prev,
        record.station,
        record.next,
        record.t_i,
        record.h_prev
    )

    data = record.h_prev + packed

    return hashlib.sha256(data).digest()


def serialize(packet: Passport) -> bytes:
    if not isinstance(packet, Passport):
        raise ValueError("Invalid passport")

    h = packet.header

    if not isinstance(h, Header):
        raise ValueError("Invalid header")

    _check_bytes(h.msg_id, 16, "msg_id")
    _check_bytes(h.nonce, 12, "nonce")
    _check_bytes(h.tag, 16, "tag")
    _check_bytes(h.sig_0, SIGNATURE_BYTES, "sig_0")

    _check_int(h.a, 16)
    _check_int(h.b, 16)
    _check_int(h.t_0, 64)

    if not isinstance(h.C, bytes) or len(h.C) >= (1 << 32):
        raise ValueError("Invalid ciphertext")

    if not isinstance(packet.records, tuple):
        raise ValueError("Records must be a tuple")

    header_part = struct.pack(
        ">16sHHQ12sI",
        h.msg_id,
        h.a,
        h.b,
        h.t_0,
        h.nonce,
        len(h.C)
    )

    result = (
        header_part
        + h.C
        + h.tag
        + h.sig_0
    )

    for record in packet.records:

        if not isinstance(record, Record):
            raise ValueError("Invalid record")

        _check_int(record.i, 16)
        _check_int(record.prev, 16)
        _check_int(record.station, 16)
        _check_int(record.next, 16)
        _check_int(record.t_i, 64)

        _check_bytes(record.h_prev, HASH_BYTES, "h_prev")
        _check_bytes(record.sig_i, SIGNATURE_BYTES, "sig_i")

        stamp_body = struct.pack(
            ">HHHHQ32s",
            record.i,
            record.prev,
            record.station,
            record.next,
            record.t_i,
            record.h_prev
        )

        result += stamp_body + record.sig_i

    return result


def deserialize(data: bytes) -> Passport:
    if not isinstance(data, bytes):
        raise ValueError("Input must be bytes")

    if len(data) < HEADER_BYTES:
        raise ValueError("Incomplete header")

    header_format = ">16sHHQ12sI"
    header_size = struct.calcsize(header_format)

    msg_id, a, b, t_0, nonce, C_length = struct.unpack(
        header_format,
        data[:header_size]
    )

    expected_length = HEADER_BYTES + C_length

    if len(data) < expected_length:
        raise ValueError("Incomplete ciphertext or header")

    remaining = len(data) - expected_length

    if remaining % STAMP_BYTES != 0:
        raise ValueError("Incomplete record")

    C_start = header_size
    C_end = C_start + C_length

    C = data[C_start:C_end]

    tag = data[C_end:C_end + 16]
    sig_0 = data[C_end + 16:C_end + 16 + SIGNATURE_BYTES]

    header = Header(
        msg_id=msg_id,
        a=a,
        b=b,
        t_0=t_0,
        nonce=nonce,
        C=C,
        tag=tag,
        sig_0=sig_0
    )

    records = []
    offset = expected_length

    record_format = ">HHHHQ32s"

    for _ in range(remaining // STAMP_BYTES):

        body = data[offset:offset + 48]

        i, prev, station, next_station, t_i, h_prev = struct.unpack(
            record_format,
            body
        )

        sig_i = data[offset + 48:offset + STAMP_BYTES]

        record = Record(
            i=i,
            prev=prev,
            station=station,
            next=next_station,
            t_i=t_i,
            h_prev=h_prev,
            sig_i=sig_i
        )

        records.append(record)

        offset += STAMP_BYTES

    return Passport(
        header=header,
        records=tuple(records)
    )


def serialize_json(packet: Passport) -> str:
    packet_bytes = serialize(packet)

    envelope = {
        "format": "metrocrypt-passport-v1",
        "packet_hex": packet_bytes.hex()
    }

    return json.dumps(envelope)


def deserialize_json(data: str) -> Passport:
    if not isinstance(data, str):
        raise ValueError("Input must be a string")

    try:
        envelope = json.loads(data)

    except (json.JSONDecodeError, TypeError):
        raise ValueError("Invalid JSON")

    if not isinstance(envelope, dict):
        raise ValueError("Invalid JSON envelope")

    if envelope.get("format") != "metrocrypt-passport-v1":
        raise ValueError("Unsupported format")

    packet_hex = envelope.get("packet_hex")

    if not isinstance(packet_hex, str):
        raise ValueError("Invalid packet_hex")

    try:
        packet_bytes = bytes.fromhex(packet_hex)

    except ValueError:
        raise ValueError("Invalid hexadecimal data")

    return deserialize(packet_bytes)
