from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from osint_api.schemas import ToolInfo, ToolResult

# Lazy semaphore: created on first use inside the running event loop.
# A module-level asyncio.Semaphore() created at import time is bound to whatever
# loop exists at that moment, which may differ from uvicorn's loop — causing
# "got Future attached to a different loop" errors that silently swallow results.
def _get_semaphore() -> asyncio.Semaphore:
    # Store the semaphore on the running loop itself so each asyncio.run() call
    # (which creates a new loop) gets its own fresh semaphore automatically.
    # asyncio.Semaphore has no ._loop in Python 3.10+, so we cannot check loop
    # membership on the semaphore object directly.
    loop = asyncio.get_running_loop()
    sem: asyncio.Semaphore | None = getattr(loop, "_osint_subprocess_sem", None)
    if sem is None:
        sem = asyncio.Semaphore(2)
        loop._osint_subprocess_sem = sem  # type: ignore[attr-defined]
    return sem


class BaseTool(ABC):
    info: ToolInfo

    @abstractmethod
    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        raise NotImplementedError


class SubprocessTool(BaseTool):
    """Base class for tools that spawn external subprocesses.
    Acquires the shared semaphore before running to cap concurrency."""

    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        async with _get_semaphore():
            return await self._run(target, target_type, max_results, **kwargs)

    @abstractmethod
    async def _run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        raise NotImplementedError
