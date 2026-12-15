"""Background execution of investigations in a bounded worker pool."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from app.agents.investigation_graph import run_investigation

# One at a time: investigations share a single GPU. Other background work has its own pool.
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="investigation")
background = ThreadPoolExecutor(max_workers=2, thread_name_prefix="background")


def submit(investigation_id: str):
    return _executor.submit(run_investigation, investigation_id)
