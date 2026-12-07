"""HTTPExporter tests.

The exporter is the network sink that streams sessions to an agentegrity-pro
backend. Two properties matter beyond "it POSTs":

* **Ordering.** ``_notify_exporters`` fires callbacks as unawaited
  ``ensure_future`` tasks, so ``on_session_start`` and the first ``on_event``
  can complete out of order. The ingest API rejects an event for a session it
  has not seen (404), so delivery must be FIFO.
* **Fail-open.** A dead backend, a bad token, or a malformed response must
  never raise into the instrumented agent.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agentegrity.exporters.http import HTTPExporter, from_env, transport_problem


class _Recorder(HTTPServer):
    """Captures (path, body, auth) for every request, in arrival order."""

    def __init__(self, status: int = 202):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.received: list[tuple[str, dict, str | None]] = []
        self.status = status
        self.location: str | None = None
        self.methods: list[str] = []
        self.reply: bytes | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode() if length else "{}"
        self._answer("POST", json.loads(raw))

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self._answer("GET", {})

    def _answer(self, method: str, body: dict) -> None:
        self.server.received.append((self.path, body, self.headers.get("Authorization")))
        self.server.methods.append(method)
        self.send_response(self.server.status)
        if self.server.location:
            self.send_header("Location", self.server.location)
        if self.server.reply is not None:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(self.server.reply)))
        self.end_headers()
        if self.server.reply is not None:
            self.wfile.write(self.server.reply)

    def log_message(self, *args: object) -> None:
        pass  # keep test output clean


@pytest.fixture
def server():
    srv = _Recorder()
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


async def _run_session(exporter: HTTPExporter, sid: str = "a" * 32) -> None:
    await exporter.on_session_start(sid, "openai_agents", {"agent_id": "x", "name": "X"})
    await exporter.on_event(sid, {"event_type": "pre_tool_use", "data": {}})
    await exporter.on_session_end(sid, {"adapter": "openai_agents", "events": 1})


@pytest.mark.asyncio
async def test_posts_all_three_endpoints_in_order(server):
    exporter = HTTPExporter(server.base_url, "agk_live_test")
    await _run_session(exporter)
    exporter.flush()

    paths = [p for p, _, _ in server.received]
    assert paths == [
        "/sessions",
        f"/sessions/{'a' * 32}/events",
        f"/sessions/{'a' * 32}/end",
    ]


@pytest.mark.asyncio
async def test_sends_bearer_token(server):
    exporter = HTTPExporter(server.base_url, "agk_live_secret")
    await _run_session(exporter)
    exporter.flush()

    assert all(auth == "Bearer agk_live_secret" for _, _, auth in server.received)


@pytest.mark.asyncio
async def test_body_shapes_match_the_wire_contract(server):
    exporter = HTTPExporter(server.base_url, "t")
    await _run_session(exporter)
    exporter.flush()

    start, event, end = (body for _, body, _ in server.received)
    assert set(start) == {"session_id", "adapter_name", "profile"}
    assert set(event) == {"session_id", "event"}
    assert set(end) == {"session_id", "summary"}


@pytest.mark.asyncio
async def test_fills_framework_from_adapter_name(server):
    """AgentProfile.framework defaults to None; the dashboard needs it set."""
    exporter = HTTPExporter(server.base_url, "t")
    profile = {"agent_id": "x", "framework": None}
    await exporter.on_session_start("b" * 32, "crewai", profile)
    exporter.flush()

    _, body, _ = server.received[0]
    assert body["profile"]["framework"] == "crewai"
    assert profile["framework"] is None  # caller's dict not mutated


@pytest.mark.asyncio
async def test_explicit_framework_is_preserved(server):
    exporter = HTTPExporter(server.base_url, "t")
    await exporter.on_session_start("c" * 32, "crewai", {"framework": "custom"})
    exporter.flush()

    _, body, _ = server.received[0]
    assert body["profile"]["framework"] == "custom"


@pytest.mark.asyncio
async def test_unreachable_backend_never_raises():
    exporter = HTTPExporter("http://127.0.0.1:1", "t", timeout=0.5)
    await _run_session(exporter)  # must not raise
    exporter.flush(timeout=3)


@pytest.mark.asyncio
async def test_rejected_token_never_raises():
    srv = _Recorder(status=401)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        exporter = HTTPExporter(srv.base_url, "bad")
        await _run_session(exporter)  # 401 on every call, still no raise
        exporter.flush()
    finally:
        srv.shutdown()
        srv.server_close()



class TestPolicyResponses:
    """Pro answers ingest requests with the signed enforcement policy.

    The exporter only hands the ``policy`` value to ``on_policy``; verifying it
    is the hook session's job. The callback runs on the worker thread.
    """

    SIGNED = {"envelope": {"v": 1, "epoch": 3}, "signature": "ab" * 64}

    @pytest.mark.asyncio
    async def test_session_start_and_event_responses_reach_on_policy(self, server):
        server.reply = json.dumps({"ok": True, "policy": self.SIGNED}).encode()
        exporter = HTTPExporter(server.base_url, "t")
        received: list[dict] = []
        exporter.on_policy = received.append
        await _run_session(exporter)
        exporter.flush()
        # /end answers nothing a running session could still apply.
        assert received == [self.SIGNED, self.SIGNED]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "reply",
        [b'{"ok": true, "seq": 1}', b"not json", b"[1, 2]", b'{"policy": null}', b""],
    )
    async def test_a_response_without_a_policy_calls_nothing(self, server, reply):
        server.reply = reply
        exporter = HTTPExporter(server.base_url, "t")
        received: list[dict] = []
        exporter.on_policy = received.append
        await _run_session(exporter)
        exporter.flush()
        assert received == []
        assert len(server.received) == 3

    @pytest.mark.asyncio
    async def test_an_error_response_is_never_a_policy(self):
        srv = _Recorder(status=500)
        srv.reply = json.dumps({"policy": self.SIGNED}).encode()
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            exporter = HTTPExporter(srv.base_url, "t")
            received: list[dict] = []
            exporter.on_policy = received.append
            await _run_session(exporter)
            exporter.flush()
            assert received == []
        finally:
            srv.shutdown()
            srv.server_close()

    @pytest.mark.asyncio
    async def test_a_failing_callback_never_stops_delivery(self, server):
        server.reply = json.dumps({"policy": self.SIGNED}).encode()
        exporter = HTTPExporter(server.base_url, "t")

        def explode(_: dict) -> None:
            raise RuntimeError("boom")

        exporter.on_policy = explode
        await _run_session(exporter)
        exporter.flush()
        assert len(server.received) == 3

    @pytest.mark.asyncio
    async def test_request_policy_gets_the_policy_endpoint_in_order(self, server):
        server.reply = json.dumps({"policy": self.SIGNED}).encode()
        exporter = HTTPExporter(server.base_url, "agk_live_secret")
        received: list[dict] = []
        exporter.on_policy = received.append
        await exporter.on_session_start("a" * 32, "claude_code", {"agent_id": "x"})
        exporter.request_policy("a" * 32)
        exporter.flush()
        assert [p for p, _, _ in server.received] == ["/sessions", f"/sessions/{'a' * 32}/policy"]
        assert server.methods == ["POST", "GET"]
        assert server.received[1][2] == "Bearer agk_live_secret"
        assert received == [self.SIGNED, self.SIGNED]

    def test_request_policy_after_flush_does_nothing(self, server):
        exporter = HTTPExporter(server.base_url, "t")
        exporter.flush()
        exporter.request_policy("a" * 32)
        assert server.received == []

    @pytest.mark.asyncio
    async def test_pro_unreachable_never_raises_and_calls_nothing(self):
        exporter = HTTPExporter("http://127.0.0.1:1", "t", timeout=0.5)
        received: list[dict] = []
        exporter.on_policy = received.append
        await _run_session(exporter)
        exporter.request_policy("a" * 32)
        exporter.flush(timeout=5)
        assert received == []

def test_from_env_requires_both_vars(monkeypatch):
    monkeypatch.delenv("AGENTEGRITY_TOKEN", raising=False)
    monkeypatch.delenv("AGENTEGRITY_EXPORTER_URL", raising=False)
    monkeypatch.delenv("AGENTEGRITY_URL", raising=False)
    assert from_env() is None

    monkeypatch.setenv("AGENTEGRITY_TOKEN", "agk_live_x")
    assert from_env() is None  # token alone is not enough

    monkeypatch.setenv("AGENTEGRITY_EXPORTER_URL", "https://example.test/")
    exporter = from_env()
    assert exporter is not None
    assert exporter.base == "https://example.test"  # trailing slash trimmed
    assert exporter.token == "agk_live_x"


def test_from_env_accepts_url_alias(monkeypatch):
    monkeypatch.delenv("AGENTEGRITY_EXPORTER_URL", raising=False)
    monkeypatch.setenv("AGENTEGRITY_TOKEN", "agk_live_x")
    monkeypatch.setenv("AGENTEGRITY_URL", "https://alias.test")
    exporter = from_env()
    assert exporter is not None and exporter.base == "https://alias.test"


class TestTransport:
    """Session data and the token only travel over HTTPS or stay on this machine."""

    @pytest.mark.parametrize("url", [
        "http://example.test",
        "http://10.0.0.5:8787",
        "ftp://example.test",
        "example.test",
    ])
    def test_a_cleartext_remote_url_is_refused(self, url):
        with pytest.raises(ValueError, match="HTTPS"):
            HTTPExporter(url, "t")

    @pytest.mark.parametrize("url", [
        "https://example.test",
        "http://localhost:8787",
        "http://agent.localhost",
        "http://127.0.0.1:9",
        "http://[::1]:9",
    ])
    def test_https_and_loopback_are_accepted(self, url):
        assert HTTPExporter(url, "t").base == url

    def test_from_env_attaches_nothing_for_a_cleartext_remote_url(self, monkeypatch, caplog):
        monkeypatch.setenv("AGENTEGRITY_TOKEN", "agk_live_x")
        monkeypatch.setenv("AGENTEGRITY_EXPORTER_URL", "http://example.test")
        with caplog.at_level("WARNING", logger="agentegrity.exporters.http"):
            assert from_env() is None
        (record,) = caplog.records
        assert record.args == (transport_problem("http://example.test"),)
        assert "agk_live_x" not in caplog.text

    @pytest.mark.asyncio
    async def test_a_redirect_is_not_followed(self, server):
        elsewhere = _Recorder()
        thread = threading.Thread(target=elsewhere.serve_forever, daemon=True)
        thread.start()
        try:
            # urllib follows 301, 302 and 303 for a POST, as a GET that keeps Authorization.
            server.status = 303
            server.location = elsewhere.base_url + "/sessions"
            exporter = HTTPExporter(server.base_url, "agk_live_secret")
            await exporter.on_session_start("a" * 32, "x", {})
            exporter.flush()
            assert [path for path, _, _ in server.received] == ["/sessions"]
            assert elsewhere.received == []
        finally:
            elsewhere.shutdown()
            elsewhere.server_close()


class TestProCommand:
    def test_a_cleartext_remote_url_is_refused(self, capsys):
        from agentegrity.__main__ import main

        assert main(["pro", "--ingest-token", "t", "--url", "http://example.test"]) == 2
        assert "HTTPS" in capsys.readouterr().err

    def test_verify_does_not_follow_a_redirect(self, server, capsys):
        from agentegrity.__main__ import main

        elsewhere = _Recorder()
        thread = threading.Thread(target=elsewhere.serve_forever, daemon=True)
        thread.start()
        try:
            server.status = 302
            server.location = elsewhere.base_url + "/ingest/verify"
            assert main(["pro", "--ingest-token", "agk_live_secret", "--url",
                         server.base_url]) == 1
            assert elsewhere.received == []
        finally:
            elsewhere.shutdown()
            elsewhere.server_close()
