from collections.abc import Mapping
from dataclasses import dataclass
from itertools import combinations
import json
import struct
from pathlib import Path

from cryptography.exceptions import InvalidSignature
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

# TODO: Support the proposal's [code, code, seconds] edges and optional isolated stations.
# TODO: Validate Tehran IDs, line memberships, planned_lines and open/planned edge status.
# TODO: Reject unknown endpoints, duplicate station IDs, self-edges and duplicate track pairs.
# TODO: Remove planned tracks. Contract degree-two planned stops on open tracks, summing weights.
# TODO: Assign numeric codes to active station-line pairs in station ID / numeric line order.
# TODO: Connect all active vertices of an interchange with edges of transfer_seconds.
# TODO: Reject a map with no active vertices and surface an actionable input error.
# TODO: Validate the root object, station rows and edge arrays before building adjacency.

def load_graph(path: str | Path | Mapping = DEFAULT_MAP, *,
               transfer_seconds: int = DEFAULT_TRANSFER_SECONDS) -> Graph:
    positive_seconds(transfer_seconds)
    if isinstance(path, Mapping):
        data=path
    else:
        try:
            with open(path, encoding="utf-8") as file:
                data=json.load(file)
        except (OSError, ValueError) as error:
             raise ValueError(f"cannot read map {path}: {error}") from error
    # DONE: Validate the root object, station rows and edge arrays before building adjacency.
    if not isinstance(data, Mapping):
        raise ValueError("Map must be an object")
    edges=data.get("edges")
    stations=data.get("stations", [])# the [] is the default; exists because a map only containing edges can be accepted eg: {"edges": [1, 2, 3]} ( 1 connected to 2 with 3s delay)
    if not isinstance(edges, list):
        raise ValueError("map must contain an edges list")
    if not isinstance(stations, list):
        raise ValueError("stations must be a list")
    rows=stations+edges
    if any(isinstance(row, Mapping) for row in rows):
        graph=_load_named(data, stations, transfer_seconds)
    else:
        graph=_load_numbered(data, stations, edges)
    # DONE: Reject a map with no active vertices and surface an actionable input error.
    if not graph:
        raise ValueError("Map has no active stations")
    return graph

# DONE: Support the proposal's [code, code, seconds] edges and optional isolated stations.
def _load_numbered(data : Mapping,  listed: list, edges) ->Graph:
    codes=[station_code(code) for code in listed]
    if len(codes) != len(set(codes)):
        raise ValueError("Duplicate station code")

    for row in edges:
        if not isinstance(row, (list, tuple)) or len(row) !=3:
            raise ValueError(f"Edge must be [code, code, seconds]: {row!r}")
        station_code(row[0])
        station_code(row[1])

    if "stations" not in data:
        codes=sorted({code for row in data["edges"] for code in row[:2]})

    graph=Graph({code: Station(str(code), str(code)) for code in codes})
    for a, b, seconds in data["edges"]:
        # DONE: Reject unknown endpoints, duplicate station IDs, self-edges and duplicate track pairs. (edges)
        if b in graph.get(a, {}):
            raise ValueError(f"Duplicate edge: {a}, {b}")
        graph.add_edge(a, b, seconds)
    return graph
    
def _load_named(all_data_dict: Mapping, stations: list, transfer_seconds: int) -> Graph:
    names = {}      # station id -> name
    vertices = set()  # (station id, line)
    planned = set()   # (station id, line) not open yet
    # DONE: Validate Tehran IDs, line memberships, planned_lines and open/planned edge status. (stations)
    for station in stations:
        if not isinstance(station, Mapping):
            raise ValueError(f"Station must be an object: {station!r}")
        station_id, name = station.get("id"), station.get("name")
        lines, closed = station.get("lines"), station.get("planned_lines", [])
        if not all(isinstance(text, str) and text for text in (station_id, name)):
            raise ValueError(f"Station needs a text id and name: {station!r}")
        # DONE: Reject duplicate station IDs.
        if station_id in names:
            raise ValueError(f"Duplicate station id: {station_id}")
        if not isinstance(lines, list) or not isinstance(closed, list) or not all(
                isinstance(line, str) and line.isdecimal() for line in lines + closed):
            raise ValueError(f"Invalid lines for station {station_id}")
        if not set(closed) <= set(lines):
            raise ValueError(f"planned_lines not in lines for station {station_id}")
        names[station_id] = name
        # A line can be listed twice where it branches; sets keep one copy.
        vertices.update((station_id, line) for line in lines)
        planned.update((station_id, line) for line in closed)

    # DONE: Validate Tehran IDs, line memberships, planned_lines and open/planned edge status. (edges)
    tracks = {vertex: {} for vertex in vertices}
    seen = set()
    for edge in all_data_dict["edges"]:
        if not isinstance(edge, Mapping):
            raise ValueError(f"Edge must be an object: {edge!r}")
        a_id, b_id, line = edge.get("a"), edge.get("b"), edge.get("line")
        if not all(isinstance(text, str) for text in (a_id, b_id, line)):
            raise ValueError(f"Invalid edge: {edge!r}")
        a, b = (a_id, line), (b_id, line)
        # DONE: Reject self-edges and duplicate track pairs. (edges)
        if a not in tracks or b not in tracks:
            raise ValueError(f"Unknown station or line in edge: {edge!r}")
        if a == b or frozenset((a, b)) in seen:
            raise ValueError(f"Self-edge or duplicate track: {edge!r}")
        seen.add(frozenset((a, b)))
        seconds = positive_seconds(edge.get("min_seconds"))
        if edge.get("status") not in ("open", "planned"):
            raise ValueError(f"Invalid edge status: {edge!r}")
        # DONE: Remove planned tracks. Contract degree-two planned stops on open tracks, summing weights. (planned tracks)
        if edge["status"] == "open":
            tracks[a][b] = tracks[b][a] = seconds

    # Skip over planned stops: A - X - B becomes A - B.
    # DONE: Remove planned tracks. Contract degree-two planned stops on open tracks, summing weights. (planned stops)
    for stop in sorted(planned):
        neighbors = tracks.pop(stop)
        if not neighbors:
            continue
        if len(neighbors) != 2:
            #we could also continue here since this is the conditions for the end of a line but since no planed stops with 1 connected is mentioned we leave leave it like this so it can be found later and not in the wind
            raise ValueError(f"Planned stop {stop} must have 0 or 2 open tracks")
        (a, first), (b, second) = neighbors.items()
        del tracks[a][stop], tracks[b][stop]
        if b in tracks[a]:
            raise ValueError(f"Removing {stop} would duplicate a track")
        tracks[a][b] = tracks[b][a] = first + second

    # DONE: Assign numeric codes to active station-line pairs in station ID / numeric line order.
    ordered = sorted(tracks, key=lambda vertex: (vertex[0], int(vertex[1])))
    codes = {vertex: code for code, vertex in enumerate(ordered, start=1)}
    graph = Graph({code: Station(station_id, names[station_id], line)
                   for (station_id, line), code in codes.items()})
    for a, neighbors in tracks.items():
        for b, seconds in neighbors.items():
            if codes[a] < codes[b]:
                graph.add_edge(codes[a], codes[b], seconds)
    # DONE: Connect all active vertices of an interchange with edges of transfer_seconds.
    for a, b in combinations(ordered, 2):
        if a[0] == b[0]:
            graph.add_edge(codes[a], codes[b], transfer_seconds)
    return graph


@dataclass(frozen=True)
class ClosureNotice:
    a: int
    b: int
    signature: bytes
    
    def body(self) -> bytes:
        # DONE: Encode the sorted pair of station codes as two big-endian unsigned shorts.
        return struct.pack(">HH", *sorted((self.a, self.b)))
    @classmethod
    def issue(cls, a: int, b: int, key: Ed25519PrivateKey) -> "ClosureNotice":
        # DONE: Sign the canonical notice body with the control-centre key.
        return cls(a, b, key.sign(cls(a, b, b"").body()))

def apply_closure(g: Graph, notice: ClosureNotice, control_public_key: Ed25519PublicKey) -> Graph:
    # DONE: Validate the signature and active edge before changing adjacency.
    try:
        control_public_key.verify(notice.signature, notice.body())
    except InvalidSignature as error:
        raise ValueError("closure notice has an invalid signature") from error
    if notice.b not in g.get(notice.a, {}):
        raise ValueError(f"no active edge between {notice.a} and {notice.b}")
    # DONE: Return an independent graph with both directions removed and station codes preserved.
    result = Graph(g.stations)
    closed = {notice.a, notice.b}
    for a, neighbors in g.items():
        for b, seconds in neighbors.items():
            if {a, b} != closed:
                result.add_edge(a, b, seconds)
    return result