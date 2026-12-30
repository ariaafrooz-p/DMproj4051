from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


DEFAULT_MAP = Path(__file__).resolve().parents[2] / "data" / "tehran_metro.json"
DEFAULT_TRANSFER_SECONDS = 60
NO_STATION = 0
END = 0xFFFF


@dataclass(frozen=True)
class Station:
    id: str
    name: str
    line: str | None = None

    @property
    def label(self) -> str:
        # DONE: Return the stable station_id@line label, or the bare ID for a numbered map.
        if self.line is None:
            return self.id
        return f"{self.id}@{self.line}"

def station_code(value: int) -> int:
    # DONE: Accept strict integers 1..65534. Reserve 0 and 65535 for wire sentinels.
    if not isinstance(value, int) or value < 1 or value > 65534 or isinstance(value, bool):
        raise ValueError(f"Invalid station code: {value!r}")
    return value


def positive_seconds(value: int) -> int:
    # DONE: Reject zero, negative, floating-point, boolean and string weights.
    if not isinstance(value, int) or value <= 0 or isinstance(value, bool):
        raise ValueError(f"Invalid weight: {value!r}")
    return value

class Graph(dict[int, dict[int, int]]):
    def __init__(self, stations: Mapping[int, Station]):
        # DONE: Create an empty adjacency entry for each station, including isolated stations.
        super().__init__({station_code(code): {} for code in stations})
        # DONE: Build stations (code -> Station) and codes (label -> code) as separate indexes.
        self.stations=dict(stations)
        self.codes={station.label: code for code, station in stations.items()}

    def add_edge(self, a: int, b: int, seconds: int) -> None:
        # DONE: Insert the matching positive weight in both adjacency entries.
        positive_seconds(seconds)
        if a not in self or b not in self:
            raise ValueError(f"Unknown station code(s): {a!r}, {b!r}")
        if a == b:
            raise ValueError(f"Self-edge not allowed: {a!r}")
        self[a][b] = seconds
        self[b][a] = seconds

    def resolve(self, value: str) -> int:
        # DONE: Resolve a numeric code or a qualified station_id@line.
        text = str(value)
        if text.isdecimal() and int(text) in self:
            return int(text)
        if text in self.codes:
            return self.codes[text]
        # DONE: Resolve a bare ID only when there is one active vertex for that station.
        matching_codes = [code for code, station in self.stations.items() if station.id == text]
        if len(matching_codes) == 1:
            return matching_codes[0]
        # DONE: Distinguish an unknown station from an ambiguous interchange.
        if matching_codes:
            what_labels_they_should_use=", ".join(self.stations[code].label for code in matching_codes)
            raise ValueError(f"multiple stations match {text!r}; use one of the following : {what_labels_they_should_use} ")
        raise ValueError(f"no match was found for {text} in stations")





def load_graph(path: str | Path | Mapping = DEFAULT_MAP, *,
               transfer_seconds: int = DEFAULT_TRANSFER_SECONDS) -> Graph:
    # TODO: Validate the root object, station rows and edge arrays before building adjacency.
    # TODO: Support the proposal's [code, code, seconds] edges and optional isolated stations.
    # TODO: Validate Tehran IDs, line memberships, planned_lines and open/planned edge status.
    # TODO: Reject unknown endpoints, duplicate station IDs, self-edges and duplicate track pairs.
    # TODO: Remove planned tracks. Contract degree-two planned stops on open tracks, summing weights.
    # TODO: Assign numeric codes to active station-line pairs in station ID / numeric line order.
    # TODO: Connect all active vertices of an interchange with edges of transfer_seconds.
    # TODO: Reject a map with no active vertices and surface an actionable input error.
    raise NotImplementedError


@dataclass(frozen=True)
class ClosureNotice:
    a: int
    b: int
    signature: bytes

    def body(self) -> bytes:
        # TODO: Encode the sorted pair of station codes as two big-endian unsigned shorts.
        raise NotImplementedError

    @classmethod
    def issue(cls, a: int, b: int, key: Ed25519PrivateKey) -> "ClosureNotice":
        # TODO: Sign the canonical notice body with the control-centre key.
        raise NotImplementedError


def apply_closure(g: Graph, notice: ClosureNotice, control_public_key: Ed25519PublicKey) -> Graph:
    # TODO: Validate the signature and active edge before changing adjacency.
    # TODO: Return an independent graph with both directions removed and station codes preserved.
    raise NotImplementedError
