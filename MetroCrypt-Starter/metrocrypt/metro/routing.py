from collections.abc import Iterable, Mapping, Sequence
import heapq # انتخاب سریعتر کمترین زمان فعلی
from collections import deque # یک صف دوطرفه برای پیاده‌سازی صف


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


# TODO: Use heapq, a distance map and predecessor links to compute weighted shortest paths.
# TODO: Ignore stale queue entries, excluded nodes and the specified outgoing spur edges.
# TODO: Reconstruct the path from dst, handling equal endpoints and unreachable destinations.
def dijkstra(
    g: Adjacency,
    src: int, # مبدا
    dst: int, # مقصد
    banned_edges=(),
    banned_nodes=()
) -> Route | None:
    # وجود مبدا و مقصد
    if src not in g or dst not in g:
        return None
    # بررسی عضویت در set به‌طور میانگین O(1) است؛ درحالی‌که بررسی عضویت در لیست به‌طور معمول O(n) زمان می‌برد
    banned_edges = set(banned_edges)
    banned_nodes = set(banned_nodes)
    # مبدا و مقصد نباید بن باشند
    if src in banned_nodes or dst in banned_nodes:
        return None
    # مبدا و مقصد برابر
    if src == dst:
        return (0, [src])
    # ساخت صف
    queue = [ (0,(src,),src) ] # به ترتیب از چپ به راست : زمان - مسیر طی شده - نقطه کنونی
    best = {src: (0, (src,))} # بهترین مسیر تا ایستگاه
    # بررسی تا وقتی که صف خالی نشده
    while queue:
        distance, path, current = heapq.heappop(queue) # خارج کردن کوچک‌ترین عضو صف

        if best.get(current) != (distance, path):
            continue
        # تمام شدن کار با رسیدن به مقصد
        if current == dst:
            return (distance, list(path))

        for neighbor, weight in g[current].items():
            if neighbor in banned_nodes:
                continue

            if (current, neighbor) in banned_edges:
                continue
            # رد کردن ایستگاه تکراری
            if neighbor in path:
                continue

            new_distance = distance + weight
            new_path = path + (neighbor,)
            candidate = (new_distance, new_path)

            if neighbor not in best or candidate < best[neighbor]:
                best[neighbor] = candidate
                # وارد کردن
                heapq.heappush(
                    queue,
                    (new_distance, new_path, neighbor)
                )

    return None


# TODO: Start with Dijkstra and generate spur paths for each root prefix as in Yen.
# TODO: Exclude previously used continuations of that prefix and earlier root vertices.
# TODO: Keep one candidate heap across iterations. Remove duplicate paths, including ties.
# TODO: Stop at k or an empty heap. Keep equal-cost routes as distinct simple paths.
def k_shortest_paths(g: Adjacency, src: int, dst: int, k: int) -> list[Route]:
    if k <= 0:
        return []

    first_path = dijkstra(g, src, dst)

    if first_path is None:
        return []

    shortest_paths = [first_path] # برترین مسیر ها
    candidates = [] # تمام مسیر های ساخته شده
    candidate_paths = set() # جلوگیری از تکراری بودن

    for _ in range(1, k): # 1,2,3,...,k-1 -> yen / k -> dijkstra
        previous_path = shortest_paths[-1][1] # اخرین مسیر

        for i in range(len(previous_path) - 1):
            root_path = previous_path[:i + 1] # انتخاب بخشی از مسیر قبلی و ثابت موندن اون بخش
            spur_node = root_path[-1] # جایگزین کردن مسیر با چیز های جدید برای ساخت مسیر جدید

            banned_edges = set()
            banned_nodes = set(root_path[:-1]) # بن کردن قبلی ها => جلوگیری از ایجاد حلقه
            # جلوگیری از تولید دوباره مسیرهای قبلی
            for cost, path in shortest_paths:
                if path[:i + 1] == root_path and len(path) > i + 1:
                    banned_edges.add((path[i], path[i + 1]))
            # پیدا کردن مسیر جایگزین
            spur_result = dijkstra(
                g,
                spur_node,
                dst,
                banned_edges,
                banned_nodes
            )

            if spur_result is None:
                continue

            spur_path = spur_result[1]
            total_path = root_path[:-1] + spur_path
            total_path_tuple = tuple(total_path) # لیست‌ها قابل ذخیره شدن در مجموعه نیستند چون تغییرپذیرند

            if total_path_tuple in candidate_paths:
                continue

            total_cost = path_time(g, total_path)
            heapq.heappush(
                candidates,
                (total_cost, total_path_tuple)
            )
            candidate_paths.add(total_path_tuple)

        if not candidates:
            break

        cost, path = heapq.heappop(candidates)
        shortest_paths.append((cost, list(path)))

    return shortest_paths


# TODO: Traverse with a FIFO queue and reconstruct a path with the fewest edges.
def bfs(g: Adjacency, src: int, dst: int) -> list[int] | None:
    # BFS -> Breadth-First Search -> جست‌وجوی سطح‌به‌سطح
    # زمان براش مهم نیست فقط کمترین تعداد ایستگاه براش مهمه
    if src not in g or dst not in g:
        return None

    queue = deque([src]) # نگهداری ایستگاه‌هایی که باید بررسی شوند
    # اولین ایستگاهی که وارد صف شده، اولین ایستگاهی است که از صف خارج می‌شود.
    # FIFO -> First In, First Out
    visited = {src} # جلوگیری از بررسی دوباره ایستگاه‌ها
    #          set
    parent = {src: None} # نگهداری ایستگاه قبلی هر ایستگاه برای بازسازی مسیر

    while queue:
        current = queue.popleft() # خارج کردن اولین عضو صف (چپ‌ترین)

        if current == dst:
            path = []
            # حرکت برعکس یعنی از مقصد به مبدا
            while current is not None:
                path.append(current)
                current = parent[current]
            # برعکس میکنیم تا عادی شود یعنی از مبدا به مقصد شود
            return path[::-1]
    # else:
        for neighbor in g[current]:
            if neighbor not in visited:
                visited.add(neighbor)
                parent[neighbor] = current
                queue.append(neighbor)

    return None


# TODO: Track discovery and low-link values for Tarjan DFS in every connected component.
# TODO: Emit a canonical endpoint pair when removing that edge disconnects its component.
def bridges(g: Adjacency) -> list[tuple[int, int]]:
    # یالی است که اگر آن را از گراف حذف کنیم، ارتباط بین دو بخش گراف قطع شود

    discovery = {} # زمان اولین بازدید از هر ایستگاه
    low = {} # کمک می‌کند بفهمیم آیا از یک زیرشاخه می‌توانیم به یکی از ایستگاه‌های قبلی برگردیم یا خیر
    # برای هر ایستگاه، کمترین مقدار زمان بازدیدی را نگهداری می‌کند که آن ایستگاه از طریق مسیرهای DFS و یال‌های برگشتی می‌تواند به آن دسترسی داشته باشد
    parent = {}
    result = []
    time = 0

    def dfs(current):
    # DFS -> Depth-First Search -> جست‌وجوی عمقی
        nonlocal time

        time += 1
        discovery[current] = time
        low[current] = time

        for neighbor in g[current]:
            # اگر همسایه بازدید نشده
            if neighbor not in discovery:
                parent[neighbor] = current
                dfs(neighbor)

                low[current] = min(low[current], low[neighbor])

                if low[neighbor] > discovery[current]:
                    result.append(tuple(sorted((current, neighbor))))
            # اگر همسایه بازدید شده ولی =! والد فعلی
            elif neighbor != parent.get(current):
                low[current] = min(low[current], discovery[neighbor])
# اجرای DFS برای تمام گراف
    for station in g:
        if station not in discovery:
            parent[station] = None
            dfs(station)

    return sorted(result)


# TODO: Detect a repeated station code anywhere in the observed path.
def has_loop(path: Sequence[int]) -> bool:
    return len(path) != len(set(path))