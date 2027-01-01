from collections.abc import Iterable, Mapping, Sequence


Adjacency = Mapping[int, Mapping[int, int]]
Route = tuple[int, list[int]]


# TODO: Require a nonempty route over valid adjacent stations and sum each hop in order.
# TODO: Return zero for one valid station, and count repeated edges on looped routes.
def path_time(g: Adjacency, path: Sequence[int]) -> int:
    # خالی نبودن مسیر
    if len(path) == 0:
        raise ValueError("Path cannot be empty")
    # وجود ایستگاه ها
    for station in path:
        if station not in g:
            raise ValueError("Path contains an unknown station")
    # مجموع زمان
    total_time = 0
    # متوالی بودن ایستگاه ها
    for i in range(len(path) - 1):
        current_station = path[i]
        next_station = path[i + 1]

        if next_station not in g[current_station]:
            raise ValueError("Two consecutive stations are not connected")

        total_time += g[current_station][next_station] # وزن یال

    return total_time


def dijkstra(g: Adjacency, src: int, dst: int, banned_edges: Iterable[tuple[int, int]] = (),
             banned_nodes: Iterable[int] = ()) -> Route | None:
    # TODO: Use heapq, a distance map and predecessor links to compute weighted shortest paths.
    # TODO: Ignore stale queue entries, excluded nodes and the specified outgoing spur edges.
    # TODO: Reconstruct the path from dst, handling equal endpoints and unreachable destinations.
    raise NotImplementedError


def k_shortest_paths(g: Adjacency, src: int, dst: int, k: int) -> list[Route]:
    # TODO: Start with Dijkstra and generate spur paths for each root prefix as in Yen.
    # TODO: Exclude previously used continuations of that prefix and earlier root vertices.
    # TODO: Keep one candidate heap across iterations. Remove duplicate paths, including ties.
    # TODO: Stop at k or an empty heap. Keep equal-cost routes as distinct simple paths.
    raise NotImplementedError


def bfs(g: Adjacency, src: int, dst: int) -> list[int] | None:
    # TODO: Traverse with a FIFO queue and reconstruct a path with the fewest edges.
    raise NotImplementedError


def bridges(g: Adjacency) -> list[tuple[int, int]]:
    # TODO: Track discovery and low-link values for Tarjan DFS in every connected component.
    # TODO: Emit a canonical endpoint pair when removing that edge disconnects its component.
    raise NotImplementedError


# TODO: Detect a repeated station code anywhere in the observed path.
def has_loop(path: Sequence[int]) -> bool:
    return len(path) != len(set(path))