"""Recursive discovery engine."""
import asyncio
from config.settings import Config
from discovery.page_extractor.page_extractor import extract_from_page


async def recursive_discover(start_url, max_depth=None, max_hosts=200):
    if max_depth is None:
        max_depth = Config.DISCOVERY_DEPTH
    visited = set()
    found_hosts = {}  # host -> depth
    queue = asyncio.Queue()
    await queue.put((start_url, 0))
    visited.add(start_url)
    results_by_depth = {0: set()}

    sem = asyncio.Semaphore(Config.MAX_CONCURRENCY)

    async def worker():
        while True:
            try:
                url, depth = await asyncio.wait_for(queue.get(), timeout=2)
            except asyncio.TimeoutError:
                return
            if depth > max_depth:
                queue.task_done()
                continue
            if len(found_hosts) >= max_hosts:
                queue.task_done()
                continue
            async with sem:
                extracted = await extract_from_page(url)
            hosts = extracted.get("hosts", [])
            for h in hosts:
                if h not in found_hosts:
                    found_hosts[h] = depth + 1
                    results_by_depth.setdefault(depth + 1, set()).add(h)
            # enqueue next depth pages for each host (only first few)
            if depth < max_depth:
                for h in hosts[:20]:
                    next_url = f"https://{h}"
                    if next_url not in visited:
                        visited.add(next_url)
                        await queue.put((next_url, depth + 1))
            queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(Config.MAX_CONCURRENCY)]
    # seed
    # Wait until queue drains
    await queue.join()
    for w in workers:
        w.cancel()
    return {
        "start_url": start_url,
        "max_depth": max_depth,
        "hosts": found_hosts,
        "by_depth": {k: sorted(v) for k, v in results_by_depth.items()},
        "total": len(found_hosts),
    }
