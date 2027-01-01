from collections.abc import Sequence
from dataclasses import dataclass
from .routing import Adjacency, dijkstra, has_loop, k_shortest_paths, path_time


@dataclass(frozen=True)
class Comparison:
    distance: int
    best: int
    best_path: tuple[int, ...]
    delta: int
    ratio: float | None
    rank: int | None
    elapsed: int
    delay: int
    loop: bool


# TODO: Require one timestamp per station and use the same graph as verification.
# TODO: Compute D, D*, delta, D/D* (undefined at D*=0), A and the signed residual A-D.
# TODO: Find the exact path in the first k simple paths. Use None for unavailable ranks.
# TODO: Preserve loop information independently of D and rank. A zero delta denotes optimality.
def compare(g: Adjacency, path: Sequence[int], timestamps: Sequence[int], k: int = 10) -> Comparison:
    if len(path) == 0:
        raise ValueError("Path cannot be empty")

    # تعداد ایستگاه‌های مسیر
    # تعداد زمان‌های ثبت شده
    if len(path) != len(timestamps):
        raise ValueError("There must be one timestamp for each station")
    # D
    distance = path_time(g, path)
    loop = has_loop(path)

    src = path[0]
    dst = path[-1]

    best_result = dijkstra(g, src, dst)

    if best_result is None:
        raise ValueError("No valid route exists between the stations")
    # D*
    best = best_result[0]
    best_path = tuple(best_result[1])
    # Δ = D - D*
    delta = distance - best
    # D* > 0
    if best == 0:
        ratio = None
    else:
        # ratio = D / D*
        ratio = distance / best

    shortest_paths = k_shortest_paths(g, src, dst, k)

    rank = None

    for i in range(len(shortest_paths)):
        if tuple(shortest_paths[i][1]) == tuple(path):
            rank = i + 1 # i -> 0 ===>> rank -> 1
            break
    # محاسبه زمان واقعی سپری‌شده
    # A = t_last - t_first
    elapsed = timestamps[-1] - timestamps[0]
    # wait = A - D
    delay = elapsed - distance

    return Comparison(
        distance=distance,
        best=best,
        best_path=best_path,
        delta=delta,
        ratio=ratio,
        rank=rank,
        elapsed=elapsed,
        delay=delay,
        loop=loop
    )