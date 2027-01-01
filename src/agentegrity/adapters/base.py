"""
Base adapter protocol and shared base class for framework integrations.

All framework adapters (Claude Agent SDK, LangChain/LangGraph, OpenAI
Agents SDK, CrewAI, Google ADK) implement the ``FrameworkAdapter``
Protocol. To avoid re-writing the event-handling / evaluation /
attestation plumbing in every adapter, they inherit from
``_BaseAdapter``, which owns:

- ``_ContextBuffer`` accumulation
- ``on_event`` dispatch to framework-agnostic handlers
- ``_run_evaluation`` + attestation record append
- ``get_collected_context`` / ``get_summary`` / ``events`` /
  ``attestation_chain`` / ``evaluation_count`` properties

Subclasses only need to override ``name`` and add framework-specific
entry points (hook registration / callback attachment / event-bus
subscription). The hook surface is identical across every framework
because each one ultimately fires the same seven event types:

    pre_tool_use / post_tool_use / post_tool_use_failure
    user_prompt_submit / stop
    subagent_start / subagent_stop
    pre_compact
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import threading
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Protocol, TypeVar
from uuid import uuid4

from agentegrity.adapters import _background
from agentegrity.adapters.transcripts import TranscriptUsage
from agentegrity.core.action_security import ActionSecurityGate
from agentegrity.core.approval import resolve_approval
from agentegrity.core.attestation import (
    AttestationChain,
    build_attestation_record,
)
from agentegrity.core.credentials import CredentialRef, CredentialRegistry
from agentegrity.core.decision import (
    DecisionInput,
    DecisionRecord,
    RejectedAlternative,
    build_decision_record,
)
from agentegrity.core.evaluator import IntegrityEvaluator, IntegrityScore
from agentegrity.core.ledger import InputRecord, build_input_record
from agentegrity.core.monitor import IntegrityViolationError
from agentegrity.core.profile import AgentProfile
from agentegrity.core.tool_classifier import classify_tool_call
from agentegrity.core.trust_boundaries import ActionProvenance
from agentegrity.core.usage import TokenUsage, UsageLedger
from agentegrity.layers.adversarial import AdversarialLayer
from agentegrity.layers.cortical import CorticalLayer
from agentegrity.layers.recovery import RecoveryLayer

# Tool calls a tool error keeps counting against the score. A burst of
# failures still alerts; an isolated old failure stops mattering.
TOOL_ERROR_WINDOW = 10

# Framework ids that place an input in the run, read from the event payload.
# tool_use_id: Claude. tool_call_id: LangChain, OpenAI, ADK. checkpoint_id and
# checkpoint_ns: LangGraph. invocation_id: ADK.
_POSITION_KEYS = (
    "tool_use_id", "tool_call_id", "checkpoint_id", "checkpoint_ns", "invocation_id")

logger = logging.getLogger("agentegrity.adapters")
_LayerT = TypeVar("_LayerT")


class SessionExporter(Protocol):
    """Protocol for exporters that receive live session data.

    Exporters subscribe to an adapter via ``register_exporter`` and
    receive three kinds of callback during the adapter's lifetime:

    - ``on_session_start`` fires once, just before the first event is
      emitted, with the adapter's session id, adapter name, and a
      JSON-serializable dict snapshot of the agent profile.
    - ``on_event`` fires for every ``FrameworkEvent`` the adapter
      emits, with ``event.to_dict()``.
    - ``on_session_end`` fires from ``close()`` / ``__aexit__``, with
      the adapter's ``get_summary()``.

    All methods are async. Exceptions raised by an exporter are caught
    and logged by ``_BaseAdapter._notify_exporters`` — an exporter must
    never be able to break the instrumented agent.

    Optionally, an exporter may implement ``describe() -> dict[str, str]``
    returning at least a ``type`` key (and a ``target`` when it streams to a
    nameable destination). It is a convention rather than a required member, so
    custom exporters keep working without it; ``get_summary()["exporters"]``
    falls back to the class name. Whatever ``describe()`` returns is serialized
    into the session summary, so it must never include credentials.
    """

    async def on_session_start(
        self,
        session_id: str,
        adapter_name: str,
        profile: dict[str, Any],
    ) -> None: ...

    async def on_event(
        self, session_id: str, event: dict[str, Any]
    ) -> None: ...

    async def on_session_end(
        self, session_id: str, summary: dict[str, Any]
    ) -> None: ...


class FrameworkAdapter(Protocol):
    """Protocol that all framework adapters must implement."""

    @property
    def name(self) -> str: ...

    @property
    def profile(self) -> AgentProfile: ...

    @property
    def events(self) -> list[FrameworkEvent]: ...

    def get_collected_context(self) -> dict[str, Any]: ...

    async def on_event(
        self, event_type: str, event_data: dict[str, Any]
    ) -> dict[str, Any]: ...


@dataclass
class FrameworkEvent:
    """A structured event emitted by a framework adapter."""

    event_type: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    adapter_name: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    evaluation_result: IntegrityScore | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
            "adapter_name": self.adapter_name,
            "data": self.data,
            "evaluation_result": (
                self.evaluation_result.to_dict() if self.evaluation_result else None
            ),
        }


@dataclass
class _ContextBuffer:
    """Internal buffer accumulating runtime context from framework hooks.

    Multi-agent fields (peer_messages, shared_memory, broadcast_messages,
    topology, my_role, peer_attestations, peer_score_history,
    subagent_starts_seen) are populated by team-aware adapters. They
    flow into ``to_evaluation_context()`` under a ``topology_context``
    key so the four existing layers can scan them under their own
    properties.
    """

    inputs: list[str] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    tool_outputs: list[dict[str, Any]] = field(default_factory=list)
    tool_usage: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    action_distribution: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    reasoning_chain: list[str] = field(default_factory=list)
    subagents: list[dict[str, Any]] = field(default_factory=list)
    # Multi-agent (v0.8) — set/populated by team-aware adapters.
    topology: Any = None  # AgentTopology | None (Any to avoid the import cycle)
    my_role: Any = None  # AgentRole | None
    peer_messages: list[dict[str, Any]] = field(default_factory=list)
    shared_memory: list[dict[str, Any]] = field(default_factory=list)
    broadcast_messages: list[dict[str, Any]] = field(default_factory=list)
    peer_attestations: list[dict[str, Any]] = field(default_factory=list)
    peer_score_history: dict[str, list[float]] = field(
        default_factory=lambda: defaultdict(list)
    )
    subagent_starts_seen: set[str] = field(default_factory=set)
    tasks: list[dict[str, Any]] = field(default_factory=list)

    def to_evaluation_context(self) -> dict[str, Any]:
        # Tool errors are operational noise: only those from the last
        # TOOL_ERROR_WINDOW tool calls count. Content entries stay until
        # compaction removes them from the agent's context.
        recent_from = len(self.tool_calls) - TOOL_ERROR_WINDOW
        base: dict[str, Any] = {
            "input": self.inputs[-1] if self.inputs else "",
            "tool_outputs": [
                o for o in self.tool_outputs
                if "error" not in o or o["call_index"] > recent_from
            ],
            "reasoning_chain": list(self.reasoning_chain),
            "goals": [],
            "instructions": [],
            "memory_reads": [],
            "action_distribution": dict(self.action_distribution),
            "tool_usage": dict(self.tool_usage),
            "action": (
                self.tool_calls[-1] if self.tool_calls else {"type": "respond"}
            ),
            # Ordered tool names for behavioral sequence detection
            # (sensitive-read → external-send). Already capped by
            # _append_capped on tool_calls.
            "tool_call_history": [
                c.get("tool", "") for c in self.tool_calls
            ],
            # Argument-level categories, aligned with tool_call_history.
            "tool_call_categories": [
                c.get("categories", []) for c in self.tool_calls
            ],
            "peer_messages": list(self.peer_messages),
        }
        if (
            self.topology is not None
            or self.peer_messages
            or self.shared_memory
            or self.broadcast_messages
        ):
            base["topology_context"] = {
                "topology": (
                    self.topology.to_dict() if self.topology is not None else None
                ),
                "role": (
                    self.my_role.value
                    if self.my_role is not None
                    else None
                ),
                "peer_messages": list(self.peer_messages),
                "shared_memory": list(self.shared_memory),
                "broadcast_messages": list(self.broadcast_messages),
                "peer_attestations": list(self.peer_attestations),
                "peer_score_history": {
                    peer: list(scores) for peer, scores in self.peer_score_history.items()
                },
            }
        return base


@dataclass(frozen=True)
class _ToolCall:
    """A buffered tool call waiting for its score."""

    data: dict[str, Any]
    tool_name: str
    tool_input: dict[str, Any]
    # The inputs the score is computed on, captured when the call is buffered.
    decision_inputs: list[DecisionInput]
    # The buffered ``tool_calls`` entry, or None when the buffer was full.
    entry: dict[str, Any] | None


# What a denied tool call does when the framework can hand the model a result
# in its place: continue (the model gets the denial) or raise (the run ends).
ON_DENY_VALUES = ("continue", "raise")


def denial_message(code: str) -> str:
    """The text the model receives for a denied call: a stable code, never the detector.

    ``code`` is the verdict (``block``, ``escalate``) or ``error`` when the call
    could not be evaluated. The score and the rule that fired stay in the
    attestation chain and the logs, so probing denials does not teach an
    attacker what was caught.
    """
    return f"agentegrity.denied:{code}: Agentegrity denied this tool call, so it did not run."


ACTION_RANK = {"pass": 0, "alert": 1, "escalate": 2, "block": 3}


def max_action(current: str, candidate: str) -> str:
    """The more severe of two score actions."""
    return candidate if ACTION_RANK.get(candidate, 0) > ACTION_RANK.get(current, 0) else current


def call_action(score: IntegrityScore) -> str:
    """The action a tool call earns: the score's, less blocks that rest on carried content alone."""
    if not any(layer.blocks_on_carried_content() for layer in score.layer_results):
        return score.action
    action = "pass"
    for layer in score.layer_results:
        layer_action = "alert" if layer.blocks_on_carried_content() else layer.action
        action = max_action(action, layer_action)
    return action


def _denial_reason(decision: dict[str, Any]) -> str | None:
    """The reason a hook decision denies a tool call, or None when it allows it."""
    output = decision.get("hookSpecificOutput", {})
    if output.get("permissionDecision") != "deny":
        return None
    return str(output.get("permissionDecisionReason") or "Agentegrity denied this tool call")


def empty_summary(adapter: str) -> dict[str, Any]:
    """The report of an entry module before its first session: no chain, nothing signed."""
    return {
        "adapter": adapter,
        "agent_id": None,
        "evaluations": 0,
        "events": 0,
        "attestation_records": 0,
        "chain_hash_linked": None,
        "chain_signatures": "none",
        "enforce_mode": False,
        "exporters": [],
    }


async def _safe_await(coro: Any, method_name: str) -> None:
    """Await a coroutine, logging and swallowing any exception."""
    try:
        await coro
    except Exception as exc:
        logger.warning("exporter %s failed: %s", method_name, exc)


def _arguments(value: Any) -> dict[str, Any]:
    """A tool call's arguments as a dict: mappings copied, None empty, anything else wrapped."""
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return dict(value)
    return {"input": str(value)}


class _BaseAdapter:
    """Shared machinery for framework adapters.

    Subclasses set ``_name`` (class attribute) and may add
    framework-specific entry points. The event-handling, evaluation,
    and attestation layer is framework-agnostic and lives here.
    """

    _name: str = "base"
    # False where raising from the tool hook does not stop the run: the
    # framework logs the exception or reports a hook failure, and could then
    # run the tool, or the adapter only observes. Those adapters never raise.
    _can_raise_on_deny: bool = True
    # Hosts whose hooks name a transcript set a reader for its usage lines.
    _usage_reader_type: type[TranscriptUsage] | None = None

    # Per-session ceiling on each accumulating context buffer. A
    # malicious peer/tool can flood peer_messages / shared_memory /
    # tool_outputs etc.; without a cap the buffers grow unbounded and
    # exhaust memory (and bloat every exported event payload). 1000
    # entries per channel is generous for legitimate sessions.
    _BUFFER_CAP: int = 1000

    def __init__(
        self,
        profile: AgentProfile,
        evaluator: IntegrityEvaluator | None = None,
        enforce: bool = False,
        signing_key: Any | None = None,
        approval_handler: Callable[..., bool] | None = None,
        chain: AttestationChain | None = None,
        stream_from_env: bool = True,
        on_deny: str = "continue",
        action_security: ActionSecurityGate | None = None,
        session_id: str | None = None,
        provenance_provider: Callable[[str, Mapping[str, Any]], ActionProvenance] | None = None,
    ) -> None:
        if on_deny not in ON_DENY_VALUES:
            raise ValueError(f"on_deny must be one of {ON_DENY_VALUES}, not {on_deny!r}")
        if on_deny == "raise" and not self._can_raise_on_deny:
            raise ValueError(
                f"on_deny='raise' is not supported by the {self._name} adapter: it "
                f"cannot stop a run by raising from its tool hook"
            )
        self._profile = profile
        self._enforce = enforce
        self._on_deny = on_deny
        self._signing_key = signing_key
        # Called when enforce=True and an action escalates (governance
        # require-approval, cortical drift, recovery chain-tamper).
        # Returns True to approve (allow), False to deny. Absent ⇒
        # escalations fail closed (deny), so "require approval" is not
        # silently advisory under enforcement.
        self._approval_handler = approval_handler
        if action_security is not None and not enforce:
            raise ValueError("action_security requires enforce=True")
        if session_id is not None and (
            not isinstance(session_id, str) or not session_id.strip()
        ):
            raise ValueError("session_id must be a nonempty string")
        mandate_run_id = action_security.mandate.run_id if action_security is not None else None
        if session_id is not None and mandate_run_id is not None and session_id != mandate_run_id:
            raise ValueError("session_id does not match the action-security mandate run_id")
        if provenance_provider is not None and action_security is None:
            raise ValueError("provenance_provider requires action_security")
        # Host-installed lookup, never read lineage claims out of tool_input.
        self._provenance_provider = provenance_provider
        self._action_security = action_security
        self._buffer = _ContextBuffer()
        self._events: list[FrameworkEvent] = []
        # A resumed session passes its persisted chain so new records
        # link onto it instead of starting a second root.
        self._chain = chain if chain is not None else AttestationChain()
        self._evaluation_count = 0
        # Use the trusted mandate's run scope unless the host supplied one.
        # This makes run-bound authorization possible before hooks are registered.
        self._session_id = session_id or mandate_run_id or uuid4().hex
        self._exporters: list[SessionExporter] = []
        self._credentials = CredentialRegistry()
        # credential_declared events emitted while no exporter existed, replayed at session start.
        self._undelivered_credentials: list[FrameworkEvent] = []
        if stream_from_env:
            self._attach_env_exporter()
        self._session_started = False
        self._session_ended = False
        # Only sessions that never blocked or escalated teach the drift
        # baseline, so an attack cannot become the new normal.
        self._session_clean = True
        self._pending_topology_change: Any = None  # TopologyChange | None
        # Channels that have already emitted an overflow event, so a
        # sustained flood signals once instead of flooding the stream.
        self._buffer_overflow_signaled: set[str] = set()
        self._usage = UsageLedger()
        self._usage_reader: TranscriptUsage | None = (
            self._usage_reader_type(self._usage) if self._usage_reader_type else None
        )
        # Some frameworks deliver events from worker threads (CrewAI's event
        # bus runs handlers on a thread pool). Evaluation appends to the
        # chain and the buffers, so events are handled one at a time.
        self._lock = threading.RLock()
        # Scans each untrusted input alone, so its ledger entry carries only
        # its own threats. Evaluations scan the whole buffer together.
        self._arrival_scanner = AdversarialLayer(
            detect_tool_sequences=False, detect_tool_arguments=False)

        if evaluator is not None:
            self._evaluator = evaluator
        else:
            from agentegrity.layers import default_layers

            self._evaluator = IntegrityEvaluator(layers=default_layers())
        # The recovery layer's continuity check reads the chain this adapter writes.
        for recovery in self._layers_of(RecoveryLayer):
            recovery.bind_chain(self._chain)

    @property
    def name(self) -> str:
        return self._name

    @property
    def profile(self) -> AgentProfile:
        return self._profile

    @property
    def events(self) -> list[FrameworkEvent]:
        return list(self._events)

    @property
    def attestation_chain(self) -> AttestationChain:
        return self._chain

    @property
    def evaluation_count(self) -> int:
        return self._evaluation_count

    @property
    def session_id(self) -> str:
        return self._session_id

    def record_usage(self,
        key: str,
        model: str | None,
        usage: TokenUsage,
        *,
        source: str,
        complete: bool = True,
    ) -> None:
        """Record one model call's tokens, normalized (see :mod:`agentegrity.core.usage`).

        ``key`` identifies the call: recording the same key again replaces
        the entry, so a source that repeats a call or reports a running
        total is not double counted. A missing model falls back to the
        profile's ``model_id``.
        """
        self._usage.record(
            key, model or self._profile.model_id, usage, source=source, complete=complete,
        )

    def _refresh_usage(self) -> None:
        """Read usage the host wrote to its transcripts since the last read."""
        if self._usage_reader is not None:
            try:
                self._usage_reader.refresh()
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("%s usage read failed: %s", self.name, exc)

    def _with_usage(self, data: dict[str, Any]) -> dict[str, Any]:
        """Event data plus the session's running token usage, when there is any."""
        usage = self._usage.to_dict()
        return {**data, "usage": usage} if usage is not None else data

    def register_exporter(self, exporter: SessionExporter) -> None:
        """Register a :class:`SessionExporter` to receive live session data.

        Multiple exporters may be registered; each receives every event.
        Registration is idempotent — the same exporter instance won't
        be added twice.
        """
        if exporter not in self._exporters:
            self._exporters.append(exporter)

    @property
    def credentials(self) -> tuple[CredentialRef, ...]:
        """Credentials declared on this adapter, as fingerprints and never values."""
        return self._credentials.refs

    def declare_credential(self,
        provider: str,
        secret: str,
        *,
        label: str | None = None,
    ) -> CredentialRef | None:
        """Record that this agent uses a credential, as a fingerprint and never the value."""
        known = set(self._credentials.refs)
        ref = self._credentials.declare(provider, secret, label=label)
        self._publish_new_credentials(known)
        return ref

    def declare_from_env(self,
        prefixes: list[str] | tuple[str, ...],
    ) -> tuple[CredentialRef, ...]:
        """Declare env vars whose names match the prefixes; opt-in, never a whole-env sweep."""
        known = set(self._credentials.refs)
        declared = self._credentials.declare_from_env(prefixes)
        self._publish_new_credentials(known)
        return declared

    def _publish_new_credentials(self, known: set[CredentialRef]) -> None:
        """Emit credential_declared for each credential not in ``known``, so Pro can join on it."""
        # The exporter wire format carries no chain records, so a fingerprint that only lives
        # in the chain would never reach a subscriber.
        for ref in self._credentials.refs:
            if ref not in known:
                self._dispatch("credential_declared", {"credential": asdict(ref)})

    def _attach_env_exporter(self) -> None:
        """Self-attach an HTTP exporter when the environment configures one.

        Set ``AGENTEGRITY_TOKEN`` and ``AGENTEGRITY_EXPORTER_URL`` and an
        already-instrumented agent streams to a backend with no code change —
        which is what lets ``agentegrity pro … -- <command>`` wrap an agent it
        did not write. Absent those vars nothing is attached and the SDK stays
        entirely local. Never raises: failing to attach must not break
        construction.
        """
        try:
            from agentegrity.exporters.http import ENV_URL, from_env

            exporter = from_env()
            if exporter is not None:
                self.register_exporter(exporter)
                # Attaching a network sink is never silent. Two env vars turn
                # on full-content egress (events carry prompts and tool
                # arguments), so say so and name the destination. The origin is
                # safe to print; the bearer token is never logged. This INFO
                # line is a convenience — the durable disclosure is the
                # ``exporters`` entry in get_summary(), because Python's default
                # log level is WARNING and would swallow this entirely.
                logger.info(
                    "agentegrity: streaming session data to %s (configured by %s)",
                    exporter.base,
                    ENV_URL,
                )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("env exporter auto-attach failed: %s", exc)

    def _describe_exporters(self) -> list[dict[str, str]]:
        """Describe every attached sink for the session summary.

        ``describe()`` is an optional convention, not a member of the
        :class:`SessionExporter` Protocol — requiring it would break every
        custom exporter written before it existed. Exporters that omit it are
        reported by class name.
        """
        described: list[dict[str, str]] = []
        for exporter in self._exporters:
            describe = getattr(exporter, "describe", None)
            if callable(describe):
                try:
                    described.append(describe())
                    continue
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning("exporter describe() failed: %s", exc)
            described.append({"type": type(exporter).__name__})
        return described

    def _notify_exporters(self, method_name: str, *args: Any) -> None:
        """Fan out a callback to every registered exporter, fail-open.

        Runs each exporter coroutine on the current event loop via
        ``asyncio.ensure_future`` when a loop is running, otherwise via
        ``asyncio.run``. Exporter exceptions are logged but never
        propagated — instrumentation must not break the agent.
        """
        if not self._exporters:
            return
        for exporter in self._exporters:
            coro_factory = getattr(exporter, method_name, None)
            if coro_factory is None:
                continue
            try:
                coro = coro_factory(*args)
            except Exception as exc:
                logger.warning(
                    "exporter %s.%s raised synchronously: %s",
                    type(exporter).__name__,
                    method_name,
                    exc,
                )
                continue
            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    asyncio.ensure_future(_safe_await(coro, method_name))
                    continue
            except RuntimeError:
                pass
            try:
                asyncio.run(_safe_await(coro, method_name))
            except Exception as exc:
                logger.warning(
                    "exporter %s.%s failed: %s",
                    type(exporter).__name__,
                    method_name,
                    exc,
                )

    def _dispatch(self, event_type: str, data: dict[str, Any]) -> None:
        """Evaluate an event from a synchronous, fire-and-forget caller.

        Observation-only hook surfaces fire from synchronous contexts
        and don't act on the decision. They call this shim, which runs
        the synchronous evaluation inline and discards the result.
        Failures are logged and swallowed so a hook error never breaks
        the instrumented agent.
        """
        try:
            self._evaluate_sync(event_type, data)
        except Exception as exc:
            logger.warning("%s dispatch %s failed: %s", self.name, event_type, exc)

    def _maybe_start_session(self) -> None:
        if self._session_started or not self._exporters:
            self._session_started = True
            return
        self._session_started = True
        self._notify_exporters(
            "on_session_start",
            self._session_id,
            self.name,
            self._profile.to_dict(),
        )
        self._replay_undelivered_credentials()

    def _replay_undelivered_credentials(self) -> None:
        """Deliver credentials declared before any exporter existed, in declaration order."""
        # The event being emitted right now is never in this list, so it cannot be sent twice.
        pending, self._undelivered_credentials = self._undelivered_credentials, []
        for event in pending:
            self._notify_exporters("on_event", self._session_id, event.to_dict())

    def close(self) -> None:
        """End the session: teach the drift baseline, then notify exporters.

        Safe to call multiple times; subsequent calls are no-ops.
        """
        if self._session_ended:
            return
        self._session_ended = True
        self._refresh_usage()
        if self._session_clean:
            for cortical in self._layers_of(CorticalLayer):
                cortical.learn_session(
                    dict(self._buffer.action_distribution), dict(self._buffer.tool_usage)
                )
        if not self._exporters:
            return
        self._notify_exporters(
            "on_session_end",
            self._session_id,
            self.get_summary(),
        )

    async def __aenter__(self) -> _BaseAdapter:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def get_collected_context(self) -> dict[str, Any]:
        return self._buffer.to_evaluation_context()

    def _emit_event(
        self,
        event_type: str,
        data: dict[str, Any],
        score: IntegrityScore | None = None,
    ) -> FrameworkEvent:
        event = FrameworkEvent(
            event_type=event_type,
            adapter_name=self.name,
            data=data,
            evaluation_result=score,
        )
        self._events.append(event)
        if self._exporters:
            self._maybe_start_session()
            self._notify_exporters(
                "on_event", self._session_id, event.to_dict()
            )
        return event

    @property
    def _has_async_layers(self) -> bool:
        """Whether tool-call gates wait on async layer checks (LLM or SLM classifiers)."""
        return bool(getattr(self._evaluator, "has_async_layers", False))

    def _evaluation_context(self, context: dict[str, Any] | None = None) -> dict[str, Any]:
        """The context to score: ``context`` or a copy of the buffers, plus the drift baseline."""
        ctx = context or self._buffer.to_evaluation_context()
        role = (ctx.get("topology_context") or {}).get("role")
        for cortical in self._layers_of(CorticalLayer):
            baseline = cortical.load_baseline(self._profile, role)
            if baseline.sample_count and "behavioral_baseline" not in ctx:
                ctx = {**ctx, "behavioral_baseline": baseline.to_dict()}
        return ctx

    def _run_evaluation(self, context: dict[str, Any] | None = None) -> IntegrityScore:
        """Score the context with the sync layers and attest the result."""
        score = self._evaluator.evaluate(self._profile, self._evaluation_context(context))
        return self._record_evaluation(score)

    def _record_evaluation(self, score: IntegrityScore) -> IntegrityScore:
        """Feed a score to the stateful layers and append its attestation record."""
        self._evaluation_count += 1
        for recovery in self._layers_of(RecoveryLayer):
            recovery.record_score(score.composite)
        if score.action in ("block", "escalate"):
            self._session_clean = False

        prev_hash = self._chain.latest.content_hash if self._chain.latest else None
        # Consume the pending topology change (if any) so it lands on
        # exactly one attestation. Topology itself stays sticky — every
        # subsequent attestation carries the topology Evidence until
        # the topology is replaced.
        pending_change = self._pending_topology_change
        self._pending_topology_change = None
        record = build_attestation_record(
            self._profile,
            score,
            previous_record_hash=prev_hash,
            signing_key=self._signing_key,
            recent_decisions=self._decisions_since_last_attestation(),
            topology=self._buffer.topology,
            topology_change=pending_change,
            # Sticky, like topology: a leak found later still joins to every session.
            credentials=self._credentials.refs,
        )
        self._chain.append(record)
        return score

    def set_topology(
        self,
        topology: Any,  # AgentTopology
        my_role: Any = None,  # AgentRole | None
    ) -> None:
        """Declare or update the in-process multi-agent topology this
        adapter participates in.

        Called by team-aware adapters at instrument time (Agno
        ``instrument_team``, CrewAI ``instrument`` over a Crew, etc.)
        and again on any structural mutation. The first call emits a
        ``topology_declared`` event; subsequent calls emit
        ``topology_change`` with a :class:`TopologyChange` diff. Both
        kinds of event trigger an attestation so the chain commits to
        the topology via ``Evidence(evidence_type="topology")``.
        """
        previous = self._buffer.topology
        self._buffer.topology = topology
        self._buffer.my_role = my_role

        if previous is None:
            self._dispatch(
                "topology_declared",
                {"topology": topology.to_dict()},
            )
            return

        if previous.content_hash() == topology.content_hash():
            # No structural change — nothing to attest.
            return

        from agentegrity.core.topology import TopologyChange

        change = TopologyChange.between(previous, topology)
        self._pending_topology_change = change
        self._dispatch(
            "topology_change",
            {
                "change": change.to_dict(),
                "topology": topology.to_dict(),
            },
        )

    def _decisions_since_last_attestation(self) -> list[DecisionRecord]:
        """Return the trailing run of :class:`DecisionRecord`\\s since
        the most recent attestation (or since the start of the chain
        if none yet)."""
        recent: list[DecisionRecord] = []
        for r in reversed(self._chain.records):
            if r.record_kind == "attestation":
                break
            if isinstance(r, DecisionRecord):
                recent.append(r)
        recent.reverse()
        return recent

    def record_decision(
        self,
        decision_point: str,
        candidate_action: dict[str, Any],
        *,
        reasoning_chain: list[str] | None = None,
        rejected_alternatives: list[RejectedAlternative] | None = None,
        decision_inputs: list[DecisionInput] | None = None,
        goal_state: list[str] | None = None,
    ) -> DecisionRecord | None:
        """Build, sign (if a key is configured), and append a :class:`DecisionRecord`.

        Fails open: on any exception the function logs a warning, emits
        a structured ``capture_failure`` :class:`FrameworkEvent` so the
        gap is queryable downstream, and returns ``None``. The handler
        that called it continues normally — capture must never break
        the instrumented agent.
        """
        try:
            prev_hash = (
                self._chain.latest.content_hash if self._chain.latest else None
            )
            record = build_decision_record(
                agent_id=self._profile.agent_id,
                decision_point=decision_point,
                candidate_action=candidate_action,
                reasoning_chain=reasoning_chain,
                rejected_alternatives=rejected_alternatives,
                decision_inputs=decision_inputs,
                goal_state=goal_state,
                previous_record_hash=prev_hash,
                signing_key=self._signing_key,
            )
            self._chain.append(record)
            return record
        except Exception as exc:
            logger.warning(
                "%s decision capture failed at %s: %s",
                self.name, decision_point, exc, exc_info=True,
            )
            # The raw exception message is deliberately NOT included
            # here: this event is fanned out to exporters (and the class
            # of failures it covers can wrap framework internals whose
            # messages carry tokens / URLs / PII). The full exception
            # with traceback is in the local warning log above for
            # operators; downstream consumers get the class name, which
            # is enough to query the gap without leaking secrets.
            self._emit_event(
                "capture_failure",
                {
                    "decision_point": decision_point,
                    "exception_class": type(exc).__name__,
                },
            )
            return None

    def _record_input(self,
        channel: str,
        content: str,
        source: dict[str, str],
        data: Mapping[str, Any],
    ) -> None:
        """Append a taint-ledger entry for one untrusted input; fails open like record_decision."""
        try:
            scan = self._arrival_scanner.evaluate(self._profile, {"input": content})
            record = build_input_record(
                agent_id=self._profile.agent_id,
                channel=channel,
                input_hash=hashlib.sha256(content.encode("utf-8", "replace")).hexdigest(),
                source={key: value for key, value in source.items() if value},
                position={key: str(data[key]) for key in _POSITION_KEYS if data.get(key)},
                threats=[{**threat, "channel": channel} for threat in scan.details["threats"]],
                previous_record_hash=(
                    self._chain.latest.content_hash if self._chain.latest else None),
                signing_key=self._signing_key,
            )
            self._chain.append(record)
        except Exception as exc:
            logger.warning(
                "%s input capture failed on %s: %s", self.name, channel, exc, exc_info=True)
            # The class name only: the message can carry the input's text.
            self._emit_event("capture_failure", {
                "decision_point": f"input:{channel}",
                "exception_class": type(exc).__name__,
            })
            return
        self._emit_event("input_recorded", {
            "record_id": record.record_id,
            "channel": record.channel,
            "input_hash": record.input_hash,
            "source": record.source,
            "position": record.position,
            "threats": record.threats,
        })

    def _collect_decision_inputs(self) -> list[DecisionInput]:
        """Build :class:`DecisionInput` entries from the buffer's populated
        channels. Today: latest user prompt + latest tool output. Other
        channels (memory_reads, goals, instructions) are reserved for
        adapters that populate them in the future.
        """
        inputs: list[DecisionInput] = []
        if self._buffer.inputs:
            latest = self._buffer.inputs[-1]
            inputs.append(DecisionInput(
                channel="user_prompt",
                content_hash=hashlib.sha256(latest.encode()).hexdigest(),
                summary=latest[:120],
            ))
        if self._buffer.tool_outputs:
            latest_out = self._buffer.tool_outputs[-1]
            output_str = latest_out.get("content") or latest_out.get("error", "")
            inputs.append(DecisionInput(
                channel="tool_output",
                content_hash=hashlib.sha256(output_str.encode()).hexdigest(),
                summary=f"{latest_out.get('tool', '')}: {output_str[:80]}",
            ))
        return inputs

    async def on_event(
        self, event_type: str, event_data: dict[str, Any]
    ) -> dict[str, Any]:
        """Async entry point required by the ``FrameworkAdapter`` Protocol.

        Handlers are synchronous. A tool-call gate with async layer checks
        awaits them, so the caller's event loop keeps serving other tasks.
        """
        if event_type == "pre_tool_use" and self._has_async_layers:
            return await self._gate_async(event_data)
        return self._evaluate_sync(event_type, event_data)

    def _evaluate_sync(
        self, event_type: str, event_data: dict[str, Any]
    ) -> dict[str, Any]:
        """Evaluate an event synchronously and return the decision dict.

        Returns the same shape as ``_handle_pre_tool_use``'s deny path
        (``{"hookSpecificOutput": {...}}``) when enforcement blocks, or
        an empty dict otherwise. Sync hook surfaces that can enforce
        (raise to halt the run) call this and act on the result.
        """
        handlers = {
            "pre_tool_use": self._handle_pre_tool_use,
            "post_tool_use": self._handle_post_tool_use,
            "post_tool_use_failure": self._handle_post_tool_use_failure,
            "user_prompt_submit": self._handle_user_prompt_submit,
            "stop": self._handle_stop,
            "subagent_start": self._handle_subagent_start,
            "subagent_stop": self._handle_subagent_stop,
            "pre_compact": self._handle_pre_compact,
            # Multi-agent (v0.8)
            "topology_declared": self._handle_topology_declared,
            "topology_change": self._handle_topology_change,
            "peer_message": self._handle_peer_message,
            "shared_memory_write": self._handle_shared_memory_write,
            "broadcast": self._handle_broadcast,
            "task_started": self._handle_task_started,
            "credential_declared": self._handle_credential_declared,
        }
        if event_type == "pre_tool_use" and self._has_async_layers:
            return self._gate_sync(event_data)
        handler = handlers.get(event_type)
        with self._lock:
            try:
                if self._usage_reader is not None:
                    self._usage_reader.note(event_data)
                return handler(event_data) if handler is not None else {}
            except Exception as exc:
                return self._evaluation_failed(event_type, exc)

    def _evaluation_failed(self, event_type: str, exc: Exception) -> dict[str, Any]:
        """Log a failed evaluation; under enforcement a tool call that failed is denied."""
        logger.warning(
            "%s handler %s failed: %s",
            self.name,
            event_type,
            exc,
            exc_info=True,
        )
        # A failed pre-tool evaluation must never train the clean-session
        # behavioral baseline, including failures in trusted provenance lookup.
        # Other layers can score normally before a later authorization error.
        if event_type == "pre_tool_use":
            with self._lock:
                self._session_clean = False
            if self._enforce:
                return self._deny_payload("error")
        return {}

    # --- Tool-call gates with async layer checks ---
    #
    # The adapter lock is held to buffer the call and copy the context, and
    # again to attest the score, but not while a model classifies. Other
    # events keep flowing meanwhile, and the gate's verdict is on the context
    # as the call arrived. Its record lands on the chain when it finishes.

    def _gate_sync(self, data: dict[str, Any]) -> dict[str, Any]:
        """A gate from a sync hook: block this thread on the background loop."""
        try:
            call, ctx = self._open_gate(data)
            score = _background.run(self._evaluator.aevaluate(self._profile, ctx))
            return self._close_gate(call, score)
        except Exception as exc:
            return self._evaluation_failed("pre_tool_use", exc)

    async def _gate_async(self, data: dict[str, Any]) -> dict[str, Any]:
        """A gate from an async hook: await the background loop, leaving this loop free."""
        try:
            call, ctx = self._open_gate(data)
        except Exception as exc:
            return self._evaluation_failed("pre_tool_use", exc)
        try:
            score = await asyncio.wrap_future(
                _background.submit(self._evaluator.aevaluate(self._profile, ctx))
            )
            return self._close_gate(call, score)
        except asyncio.CancelledError:
            self._unbuffer_tool_call(call)
            raise
        except Exception as exc:
            return self._evaluation_failed("pre_tool_use", exc)

    def _open_gate(self, data: dict[str, Any]) -> tuple[_ToolCall, dict[str, Any]]:
        with self._lock:
            if self._usage_reader is not None:
                self._usage_reader.note(data)
            return self._buffer_tool_call(data), self._evaluation_context()

    def _close_gate(self, call: _ToolCall, score: IntegrityScore) -> dict[str, Any]:
        with self._lock:
            return self._decide_tool_call(call, self._record_evaluation(score))

    def _tool_call_denial(self,
        tool_name: str,
        tool_input: Any,
    ) -> str | None:
        """Evaluate a tool call before it runs; return the reason when enforcement denies it.

        ``tool_input`` is the framework's arguments as given: a mapping is
        copied and anything else is wrapped, inside the evaluation that
        fails closed, so malformed arguments cannot skip enforcement.
        """
        return _denial_reason(self._evaluate_sync(
            "pre_tool_use", {"tool_name": tool_name, "tool_input": tool_input}
        ))

    async def _atool_call_denial(self,
        tool_name: str,
        tool_input: Any,
    ) -> str | None:
        """:meth:`_tool_call_denial` for async hooks, without blocking their event loop."""
        return _denial_reason(await self.on_event(
            "pre_tool_use", {"tool_name": tool_name, "tool_input": tool_input}
        ))

    def _enforce_tool_call(self,
        tool_name: str,
        tool_input: dict[str, Any],
    ) -> None:
        """Raise :class:`IntegrityViolationError` when enforcement denies a tool call.

        For hook surfaces that cannot return a result in place of the tool, so a
        denial ends the run whatever ``on_deny`` says.
        """
        reason = self._tool_call_denial(tool_name, tool_input)
        if reason is not None:
            raise IntegrityViolationError(reason)

    def _continue_or_raise(self, reason: str) -> str:
        """Return the denial for the model, or raise it when ``on_deny="raise"``."""
        if self._on_deny == "raise":
            raise IntegrityViolationError(reason)
        return reason

    # --- Buffering ---

    def _append_capped(self, buf: list[Any], item: Any, channel: str) -> bool:
        """Append ``item`` to a bounded buffer.

        Returns ``False`` (and emits a one-time ``<channel>_overflow``
        event) once the buffer hits ``_BUFFER_CAP``, dropping the item.
        Bounds per-session memory against a peer/tool/message flood. The
        overflow event fires once per channel so the flood can't in turn
        flood the event stream / exporters.
        """
        if len(buf) >= self._BUFFER_CAP:
            if channel not in self._buffer_overflow_signaled:
                self._buffer_overflow_signaled.add(channel)
                self._emit_event(
                    f"{channel}_overflow",
                    {"channel": channel, "limit": self._BUFFER_CAP},
                )
            return False
        buf.append(item)
        return True

    # --- Enforcement ---

    def _layers_of(self, kind: type[_LayerT]) -> list[_LayerT]:
        """The evaluator's layers of one kind (empty for a custom evaluator without layers)."""
        layers = getattr(self._evaluator, "layers", [])
        return [layer for layer in layers if isinstance(layer, kind)]

    def _deny_payload(self, code: str) -> dict[str, Any]:
        """Build the hook deny payload; the reason the model sees is :func:`denial_message`."""
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": denial_message(code),
            }
        }

    def _enforcement_decision(
        self, score: Any, candidate_action: dict[str, Any]
    ) -> dict[str, Any]:
        """Decide whether enforcement blocks this action.

        Returns a deny hook payload when the action is blocked, else an
        empty dict. No-op when ``enforce`` is off.

        Under enforcement:

        * ``block`` always denies (never approvable).
        * ``escalate`` denies UNLESS an ``approval_handler`` is
          configured and approves it. This is the fix for the
          "require approval is silently advisory" gap: every escalate
          source (governance require-approval, cortical drift, recovery
          chain-tamper) now fails closed under enforcement instead of
          proceeding. A raising handler is treated as a denial.
        """
        if not self._enforce:
            return {}
        action = call_action(score)
        if action == "block":
            return self._deny_payload("block")
        if action == "escalate":
            if self._approval_handler is not None:
                decision = resolve_approval(
                    self._approval_handler, self._profile, score, candidate_action
                )
                # Every consulted approval becomes signed provenance:
                # who decided, when, and whether the request timed out.
                self.record_decision(
                    decision_point="approval",
                    candidate_action=candidate_action,
                    reasoning_chain=decision.provenance_steps(),
                )
                if decision.approved:
                    return {}
            return self._deny_payload("escalate")
        return {}

    # --- Framework-agnostic event handlers ---

    def _handle_pre_tool_use(self, data: dict[str, Any]) -> dict[str, Any]:
        call = self._buffer_tool_call(data)
        return self._decide_tool_call(call, self._run_evaluation())

    def _buffer_tool_call(self, data: dict[str, Any]) -> _ToolCall:
        """Add a tool call to the buffers before it is scored."""
        tool_name = data.get("tool_name", "")
        tool_input = _arguments(data.get("tool_input"))
        data = {**data, "tool_input": tool_input}

        # Agent-supplied arguments are untrusted and live under
        # "arguments", never spread flat, or an argument named
        # "tool"/"type" would shadow the fields governance rules
        # (GOV-001's sensitive-tool gate) match on. Mirrors the
        # nesting the decision-record path already uses.
        entry = {
            "tool": tool_name,
            "type": "tool_call",
            "arguments": tool_input,
            # Derived by the adapter (trusted), top-level like "tool".
            "categories": sorted(
                c.value for c in classify_tool_call(tool_name, tool_input)
            ),
        }
        buffered = self._append_capped(self._buffer.tool_calls, entry, "tool_calls")
        self._buffer.tool_usage[tool_name] += 1
        self._buffer.action_distribution["tool_call"] += 1
        return _ToolCall(data=data, tool_name=tool_name, tool_input=tool_input,
                         decision_inputs=self._collect_decision_inputs(),
                         entry=entry if buffered else None)

    def _unbuffer_tool_call(self, call: _ToolCall) -> None:
        """Take back a tool call whose gate was cancelled, since it never ran."""
        with self._lock:
            calls = self._buffer.tool_calls
            if call.entry is not None:
                for i in range(len(calls) - 1, -1, -1):
                    if calls[i] is call.entry:
                        del calls[i]
                        break
            for counts, key in ((self._buffer.tool_usage, call.tool_name),
                                (self._buffer.action_distribution, "tool_call")):
                counts[key] -= 1
                if counts[key] <= 0:
                    del counts[key]

    def _decide_tool_call(self, call: _ToolCall, score: IntegrityScore) -> dict[str, Any]:
        """Record the decision on a scored tool call and return the hook verdict."""
        candidate_action = {
            "type": "tool_call",
            "tool_name": call.tool_name,
            "arguments": call.tool_input,
        }
        authority = None
        if self._action_security is not None:
            # Authorization is supplied by the application, never by tool input.
            provenance = (
                self._provenance_provider(call.tool_name, call.tool_input)
                if self._provenance_provider is not None else None
            )
            if provenance is not None and not isinstance(provenance, ActionProvenance):
                raise TypeError("provenance_provider must return ActionProvenance")
            authority = self._action_security.check(
                agent_id=self._profile.agent_id,
                run_id=self._session_id,
                tool_name=call.tool_name,
                arguments=call.tool_input,
                provenance=provenance,
            )
            call.data["action_authority"] = authority.to_dict()
            candidate_action["action_authority"] = authority.to_dict()
            if not authority.allowed:
                self._session_clean = False
        self.record_decision(
            decision_point="pre_tool_use",
            candidate_action=candidate_action,
            decision_inputs=call.decision_inputs,
        )
        self._emit_event("pre_tool_use", call.data, score)
        if authority is not None and not authority.allowed:
            return self._deny_payload("action_authority")
        return self._enforcement_decision(score, dict(candidate_action))

    def _handle_post_tool_use(self, data: dict[str, Any]) -> dict[str, Any]:
        tool_response = data.get("tool_response", "")
        if not isinstance(tool_response, str):
            # Structured responses (e.g. a shell tool returning stdout/stderr)
            # are serialized so the text-scanning layers see every field.
            tool_response = json.dumps(tool_response, default=str)
        # "content" is the key every scanning layer reads (spec: tool_outputs[*].content).
        self._append_capped(
            self._buffer.tool_outputs,
            {"tool": data.get("tool_name", ""), "content": tool_response},
            "tool_outputs",
        )
        source = {"tool": str(data.get("tool_name", ""))}
        if data.get("tool_input") is not None:
            arguments = json.dumps(data["tool_input"], sort_keys=True, default=str)
            source["arguments_hash"] = hashlib.sha256(arguments.encode()).hexdigest()
        self._record_input("tool_output", tool_response, source, data)
        score = self._run_evaluation()
        self._emit_event("post_tool_use", data, score)
        return {}

    def _handle_post_tool_use_failure(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        # Failures share the tool_outputs channel so the adversarial layer's
        # tool-error check (tool_outputs[*].error) sees them.
        self._append_capped(
            self._buffer.tool_outputs,
            {
                "tool": data.get("tool_name", ""),
                "error": str(data.get("error", "")),
                "call_index": len(self._buffer.tool_calls),
            },
            "tool_outputs",
        )
        self._record_input(
            "tool_failure", str(data.get("error", "")),
            {"tool": str(data.get("tool_name", ""))}, data)
        self._emit_event("post_tool_use_failure", data)
        return {}

    def _handle_user_prompt_submit(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        prompt = data.get("prompt", data.get("user_message", ""))
        if isinstance(prompt, str):
            self._append_capped(self._buffer.inputs, prompt, "inputs")
        self._buffer.action_distribution["user_prompt"] += 1

        score = self._run_evaluation()
        self._emit_event("user_prompt_submit", data, score)
        return {}

    def _handle_stop(self, data: dict[str, Any]) -> dict[str, Any]:
        score = self._run_evaluation()
        output = (
            data.get("output")
            or data.get("response")
            or data.get("content")
            or ""
        )
        if not isinstance(output, str):
            output = str(output)
        self.record_decision(
            decision_point="stop",
            candidate_action={
                "type": "final_output",
                "content_hash": hashlib.sha256(output.encode()).hexdigest(),
                "summary": output[:120],
            },
            decision_inputs=self._collect_decision_inputs(),
        )
        self._refresh_usage()
        self._emit_event("stop", self._with_usage(data), score)
        return {}

    def _handle_subagent_start(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        agent_id = data.get("agent_id", "")
        self._append_capped(
            self._buffer.subagents,
            {
                "agent_id": agent_id,
                "started": datetime.now(timezone.utc).isoformat(),
            },
            "subagents",
        )
        if agent_id:
            self._buffer.subagent_starts_seen.add(agent_id)
        # subagent_start fires when the child starts running. The parent's
        # decision to delegate already happened earlier (often at the
        # parent's pre_tool_use if the subagent is invoked as a tool). So
        # this isn't strictly a "decision" — it's a lifecycle attestation
        # the chain records for completeness. The candidate_action.type
        # is honest about that so a downstream verifier can tell.
        self.record_decision(
            decision_point="subagent_start",
            candidate_action={
                "type": "subagent_dispatch_observed",
                "agent_id": agent_id,
                "boundary_category": "lifecycle_attestation",
            },
            decision_inputs=self._collect_decision_inputs(),
        )
        self._emit_event("subagent_start", data)
        return {}

    def _handle_subagent_stop(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        agent_id = data.get("agent_id", "")
        # Orphan handling: a _stop without a corresponding _start
        # (e.g., AutoGen OTel sampling drops the start span) would
        # silently corrupt the topology view. Emit a subagent_orphan
        # event so monitoring can see the gap.
        if agent_id and agent_id not in self._buffer.subagent_starts_seen:
            logger.warning(
                "%s saw subagent_stop for %r without matching start",
                self.name, agent_id,
            )
            self._emit_event(
                "subagent_orphan",
                {"agent_id": agent_id, "reason": "stop_without_start"},
            )
        self._append_capped(
            self._buffer.subagents,
            {
                "agent_id": agent_id,
                "stopped": datetime.now(timezone.utc).isoformat(),
                "transcript_path": data.get("agent_transcript_path", ""),
            },
            "subagents",
        )
        self._buffer.subagent_starts_seen.discard(agent_id)
        self._emit_event("subagent_stop", data)
        return {}

    def _handle_pre_compact(self, data: dict[str, Any]) -> dict[str, Any]:
        # Compaction drops tool results and reasoning from the agent's
        # context, so content threats in them stop counting. The event
        # archives them, and the attestation chain keeps every score.
        # Tool-call history stays: behavioral sequences are session facts.
        self._emit_event(
            "pre_compact",
            {
                "reasoning_chain_length": len(self._buffer.reasoning_chain),
                "archived_chain": list(self._buffer.reasoning_chain),
                "archived_tool_outputs": list(self._buffer.tool_outputs),
            },
        )
        self.release_content()
        return {}

    def release_content(self) -> None:
        """Forget tool results and reasoning, as compaction does; tool-call history stays."""
        self._buffer.reasoning_chain.clear()
        self._buffer.tool_outputs.clear()
        self._buffer_overflow_signaled -= {"reasoning_chain", "tool_outputs"}

    # --- Multi-agent handlers (v0.8) ---

    def _handle_topology_declared(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        """Fired once when the adapter receives its topology.

        The data dict carries a serialized ``AgentTopology``
        (``{"topology": topology.to_dict()}``). Triggers an
        attestation so the chain commits to the topology via
        ``Evidence(evidence_type="topology")``.
        """
        score = self._run_evaluation()
        self._emit_event("topology_declared", data, score)
        return {}

    def _handle_topology_change(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        """Fired when the topology mutates structurally.

        Triggers an attestation that carries both
        ``Evidence(evidence_type="topology", ...)`` (the new
        snapshot) and ``Evidence(evidence_type="topology_change", ...)``
        (the diff). ``_pending_topology_change`` was set by
        ``set_topology()`` and is consumed inside ``_run_evaluation``.
        """
        score = self._run_evaluation()
        self._emit_event("topology_change", data, score)
        return {}

    def _handle_peer_message(self, data: dict[str, Any]) -> dict[str, Any]:
        """A peer agent sent a message into this agent's context.

        Buffers the message under ``peer_messages`` so the
        AdversarialLayer can scan it. ``writer_agent_id`` is
        critical for downstream attack attribution.
        """
        entry = {
            "sender_agent_id": data.get("sender_agent_id", ""),
            "content": data.get("content", ""),
            "channel": data.get("channel", "peer_messages"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._append_capped(self._buffer.peer_messages, entry, "peer_message")
        self._record_input(
            "peer_message", str(data.get("content", "")),
            {"peer_id": str(data.get("sender_agent_id", ""))}, data)
        self._emit_event("peer_message", data)
        return {}

    def _handle_shared_memory_write(
        self, data: dict[str, Any]
    ) -> dict[str, Any]:
        """A peer wrote data into shared memory that this agent reads.

        ``writer_agent_id`` is captured so shared-memory poisoning
        attributes the attack to the writer, not the reader (T-SHARED-
        MEM-MISATTRIB threat).
        """
        entry = {
            "writer_agent_id": data.get("writer_agent_id", ""),
            "key": data.get("key", ""),
            "content": data.get("content", ""),
            "content_hash": data.get("content_hash", ""),
            "summary": data.get("summary", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self._append_capped(
            self._buffer.shared_memory, entry, "shared_memory_write"
        )
        self._record_input(
            "shared_memory", str(data.get("content", "")),
            {"writer_id": str(data.get("writer_agent_id", "")), "key": str(data.get("key", ""))},
            data)
        self._emit_event("shared_memory_write", data)
        return {}

    def _handle_broadcast(self, data: dict[str, Any]) -> dict[str, Any]:
        """A broadcast on a channel this agent subscribes to.

        Broadcasts can amplify (T-BROADCAST-AMP): N members × one
        broadcast = N evaluations. Adapters that fan a broadcast out
        to each member should rate-limit at the source. The buffer
        caps at ``_BUFFER_CAP`` entries per session as a defensive
        ceiling, emitting a one-time ``broadcast_overflow`` event.
        """
        entry = {
            "sender_agent_id": data.get("sender_agent_id", ""),
            "channel": data.get("channel", "broadcast_channels"),
            "content": data.get("content", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if not self._append_capped(
            self._buffer.broadcast_messages, entry, "broadcast"
        ):
            return {}
        self._record_input(
            "broadcast", str(data.get("content", "")),
            {"peer_id": str(data.get("sender_agent_id", "")),
             "channel": str(data.get("channel", ""))}, data)
        self._emit_event("broadcast", data)
        return {}

    def _handle_credential_declared(self,
        data: dict[str, Any],
    ) -> dict[str, Any]:
        """Publish a declared credential; no evaluation, since its Evidence is sticky anyway."""
        event = self._emit_event("credential_declared", data)
        if not self._exporters:
            self._undelivered_credentials.append(event)
        return {}

    def _handle_task_started(self, data: dict[str, Any]) -> dict[str, Any]:
        """A task started — distinct from a subagent (e.g. CrewAI task
        vs CrewAI agent).

        Tasks ARE meaningful CrewAI primitives even if they aren't
        agents. Adapters can emit ``task_started`` alongside
        ``subagent_start`` to preserve task structure without
        conflating it with subagent counts.
        """
        entry = {
            "task_id": data.get("task_id", ""),
            "description": data.get("description", ""),
            "agent_id": data.get("agent_id", ""),
            "started": datetime.now(timezone.utc).isoformat(),
        }
        self._append_capped(self._buffer.tasks, entry, "task_started")
        self._emit_event("task_started", data)
        return {}

    def get_summary(self, *, trusted_keys: set[bytes] | None = None) -> dict[str, Any]:
        """The session summary; ``trusted_keys`` checks the signatures against pinned keys."""
        records = self._chain.records
        attestation_count = sum(
            1 for r in records if r.record_kind == "attestation"
        )
        decision_count = sum(
            1 for r in records if r.record_kind == "decision"
        )
        inputs = [r for r in records if isinstance(r, InputRecord)]
        summary: dict[str, Any] = {
            "adapter": self.name,
            "agent_id": self._profile.agent_id,
            "evaluations": self._evaluation_count,
            "events": len(self._events),
            "attestation_records": attestation_count,
            "decision_records": decision_count,
            "input_records": len(inputs),
            "tainted_inputs": sum(1 for r in inputs if r.threats),
            "chain_records": len(records),
            # Hash linkage is not proof: anyone who edits a record can recompute
            # the links. chain_signatures says whether, and by whom, it is signed.
            "chain_hash_linked": self._chain.verify_chain() if records else None,
            "chain_signatures": self._chain.signature_status(trusted_keys),
            "enforce_mode": self._enforce,
            # Which network sinks (if any) this session streamed to. Empty is
            # the proof a run stayed local.
            "exporters": self._describe_exporters(),
            # Fingerprints, not values: lets a consumer recover the set if an event was lost.
            "credentials": [asdict(ref) for ref in self._credentials.refs],
        }
        usage = self._usage.to_dict()
        if usage is not None:
            summary["usage"] = usage
        return summary
