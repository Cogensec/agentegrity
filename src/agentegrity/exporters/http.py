"""HTTP exporter — streams live session data to an agentegrity-pro backend.

Stdlib-only (the SDK declares no base dependencies) and fail-open: a backend
outage, a bad token, or a network partition must never surface in the
instrumented agent.

Delivery runs on a single background daemon thread fed by a FIFO queue, which
buys two properties the naive "POST inside the coroutine" approach cannot:

* **Ordering.** ``_BaseAdapter._notify_exporters`` schedules each callback with
  ``asyncio.ensure_future`` and never awaits it, so ``on_session_start`` and the
  first ``on_event`` are independent tasks that can finish out of order. The
  ingest API rejects an event for a session it has not seen yet
  (``404 unknown_session``), so a single ordered worker is a correctness
  requirement, not an optimization.
* **Delivery at exit.** ``close()`` likewise schedules ``on_session_end``
  without awaiting it. An ``atexit`` flush gives in-flight requests a bounded
  window to complete instead of dying with the event loop.

This mirrors the sender in ``agentegrity.core.telemetry``, which solves the same
problem the same way.
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import queue
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

_QUEUE_MAX = 1000
_FLUSH_DEADLINE_SECONDS = 5.0
# A signed policy is a few kilobytes; nothing larger is read from a response.
_MAX_RESPONSE_BYTES = 1024 * 1024

# Env vars, matching the names agentegrity-pro's docs/WIRING.md documents.
ENV_TOKEN = "AGENTEGRITY_TOKEN"
ENV_URL = "AGENTEGRITY_EXPORTER_URL"
ENV_URL_ALIAS = "AGENTEGRITY_URL"

# Hosts whose traffic never leaves the machine; the TypeScript reporter uses the same set.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def transport_problem(url: str) -> str | None:
    """Why ``url`` may not receive session data and a token, or ``None`` for HTTPS or loopback."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "https" and host:
        return None
    if parts.scheme == "http" and (host in _LOOPBACK_HOSTS or host.endswith(".localhost")):
        return None
    return (
        f"{url} is neither HTTPS nor a loopback address; session data and the "
        "ingest token are only sent over HTTPS or to this machine"
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: urllib copies the Authorization header to any redirect target."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def open_without_redirects(request: urllib.request.Request, timeout: float) -> Any:
    """Send a token-bearing request; a 3xx answer raises ``HTTPError`` instead of being followed."""
    return _OPENER.open(request, timeout=timeout)


class HTTPExporter:
    """A :class:`~agentegrity.SessionExporter` that POSTs to agentegrity-pro.

    Args:
        base_url: Backend origin, e.g. ``https://your-app.vercel.app``.
        token: Ingest token (``agk_live_…``), sent as a Bearer credential.
        timeout: Per-request timeout in seconds.

    Example::

        from agentegrity import HTTPExporter
        from agentegrity.openai_agents import register_exporter

        register_exporter(HTTPExporter("https://your-app", "agk_live_…"))

    Usually unnecessary: an adapter self-attaches one when ``AGENTEGRITY_TOKEN``
    and ``AGENTEGRITY_EXPORTER_URL`` are set in the environment.

    Raises ``ValueError`` when ``base_url`` is neither HTTPS nor loopback.
    """

    def __init__(self, base_url: str, token: str, *, timeout: float = 5.0) -> None:
        problem = transport_problem(base_url)
        if problem is not None:
            raise ValueError(problem)
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        # Called on the worker thread with the signed enforcement policy Pro
        # returns; verifying it is the receiver's job (agentegrity.hooks.enforcement).
        self.on_policy: Callable[[Any], Any] | None = None
        self._queue: queue.Queue[tuple[str, str, dict[str, Any] | None] | None] = queue.Queue(
            maxsize=_QUEUE_MAX
        )
        self._thread: threading.Thread | None = None
        self._thread_lock = threading.Lock()
        self._stopped = False
        self._dropped = 0

    # -- SessionExporter protocol (all three are async by contract) ---------
    async def on_session_start(
        self, session_id: str, adapter_name: str, profile: dict[str, Any]
    ) -> None:
        # AgentProfile.framework defaults to None unless the caller sets it,
        # but the adapter knows which framework it is instrumenting. Fill it in
        # so the dashboard can label and group the agent by framework instead of
        # showing an unidentified one. Copy rather than mutate the caller's dict.
        if not profile.get("framework"):
            profile = {**profile, "framework": adapter_name}
        self._enqueue(
            "POST",
            "/sessions",
            {
                "session_id": session_id,
                "adapter_name": adapter_name,
                "profile": profile,
            },
        )

    async def on_event(self, session_id: str, event: dict[str, Any]) -> None:
        self._enqueue(
            "POST",
            f"/sessions/{session_id}/events",
            {"session_id": session_id, "event": event},
        )

    async def on_session_end(self, session_id: str, summary: dict[str, Any]) -> None:
        self._enqueue(
            "POST",
            f"/sessions/{session_id}/end",
            {"session_id": session_id, "summary": summary},
        )

    def request_policy(self, session_id: str) -> None:
        """Queue ``GET /sessions/{id}/policy``; the answer goes to ``on_policy``."""
        self._enqueue("GET", f"/sessions/{session_id}/policy", None)

    def describe(self) -> dict[str, str]:
        """Identify this sink for ``get_summary()["exporters"]``.

        Reports the destination origin so an operator can see *where* session
        data is going. Never includes the bearer token: the summary is
        serialized to the sink itself and into logs.
        """
        return {"type": type(self).__name__, "target": self.base}

    # -- delivery ----------------------------------------------------------
    def _enqueue(self, method: str, path: str, body: dict[str, Any] | None) -> None:
        """Hand off to the worker. Never blocks the caller's event loop."""
        if self._stopped:
            return
        try:
            self._queue.put_nowait((method, path, body))
        except queue.Full:
            self._dropped += 1
            logger.warning(
                "agentegrity exporter: queue full, dropped %s (%d total)",
                path,
                self._dropped,
            )
            return
        self._ensure_thread()

    def _ensure_thread(self) -> None:
        with self._thread_lock:
            if self._thread is None and not self._stopped:
                self._thread = threading.Thread(
                    target=self._worker, name="agentegrity-exporter", daemon=True
                )
                self._thread.start()
                atexit.register(self._flush_at_exit)

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            method, path, body = item
            self._send(method, path, body)
            if self._stopped and self._queue.empty():
                return

    def _send(self, method: str, path: str, body: dict[str, Any] | None) -> None:
        headers = {"Authorization": f"Bearer {self.token}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers=headers,
        )
        try:
            with open_without_redirects(request, self.timeout) as response:
                if self.on_policy is not None and _carries_policy(path):
                    self._deliver_policy(response.read(_MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode()[:200]
            except Exception:
                pass
            logger.warning(
                "agentegrity exporter: HTTP %s on %s %s", exc.code, path, detail
            )
        except Exception as exc:
            logger.warning("agentegrity exporter: %s on %s", exc, path)

    def _deliver_policy(self, raw: bytes) -> None:
        """Hand the response's ``policy`` to ``on_policy``; a bad body or callback is logged."""
        try:
            answer = json.loads(raw) if raw else None
        except ValueError:
            return
        policy = answer.get("policy") if isinstance(answer, dict) else None
        if policy is None or self.on_policy is None:
            return
        try:
            self.on_policy(policy)
        except Exception as exc:
            logger.warning("agentegrity exporter: policy callback failed: %s", exc)

    def flush(self, timeout: float = _FLUSH_DEADLINE_SECONDS) -> None:
        """Block until queued requests are delivered, or ``timeout`` elapses."""
        self._stopped = True
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    def _flush_at_exit(self) -> None:
        try:
            self.flush()
        except Exception:
            pass


def _carries_policy(path: str) -> bool:
    """The responses Pro puts the enforcement policy in: session start, events, the policy GET."""
    return path == "/sessions" or path.endswith(("/events", "/policy"))


def from_env() -> HTTPExporter | None:
    """Build an exporter from the environment, or ``None`` when unconfigured.

    Reads ``AGENTEGRITY_TOKEN`` plus ``AGENTEGRITY_EXPORTER_URL`` (or its alias
    ``AGENTEGRITY_URL``). Both must be present; otherwise nothing is attached
    and the SDK stays fully local. A URL that is neither HTTPS nor loopback is
    refused with a warning.
    """
    token = os.environ.get(ENV_TOKEN)
    base = os.environ.get(ENV_URL) or os.environ.get(ENV_URL_ALIAS)
    if not token or not base:
        return None
    problem = transport_problem(base)
    if problem is not None:
        logger.warning("agentegrity exporter not attached: %s", problem)
        return None
    return HTTPExporter(base, token)
