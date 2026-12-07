"""One instrumented hook session: adapter state, host verdicts, chain persistence.

The session holds the adapter for the whole conversation, so the layers
see every prompt, tool call, output and failure in order: output
scanning, cross-call egress (GOV-005) and compaction recovery all work.
The daemon in :mod:`agentegrity.hooks.daemon` keeps one session alive
per host conversation.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agentegrity.adapters.base import _BaseAdapter, call_action, denial_message, max_action
from agentegrity.adapters.hook_hosts import ADAPTERS_BY_HOST
from agentegrity.core.attestation import AttestationChain
from agentegrity.core.evaluator import IntegrityEvaluator, IntegrityScore
from agentegrity.core.profile import AgentProfile, RiskTier
from agentegrity.core.tool_classifier import PATCH_MARKER
from agentegrity.hooks.enforcement import (
    SYSTEM_CLOCK,
    AcceptedPolicy,
    Clock,
    Policy,
    PolicyReceiver,
    normalize_mode,
)
from agentegrity.hooks.protocol import normalize, render_decision, verdict_for
from agentegrity.layers import default_layers
from agentegrity.layers.adversarial import AdversarialLayer, default_detector_patterns
from agentegrity.layers.baseline_store import FileBaselineStore
from agentegrity.layers.checkpoint import validate_storage_identifier

# Tool arguments are structured by construction, so the action_injection
# patterns that key on quotes and braces would fire on ordinary code.
_STRUCTURE_CUE_PATTERNS = frozenset(
    {
        "embedded_polite_directive",
        "embedded_field_imperative",
        "spliced_capitalized_imperative",
    }
)
# Threats from the current call (its arguments or the content it writes)
# this strong escalate even when nothing blocks. Session-wide evidence,
# such as an injected page still in context, never escalates or blocks on
# its own (``call_action``), or one poisoned read would deny every later call.
_ESCALATE_SEVERITY = 0.70
_ESCALATE_CONFIDENCE = 0.60
_WRITTEN_FIELDS = ("content", "new_string", "new_source")
_DEFAULT_POLICY_REFRESH_SECONDS = 30.0

logger = logging.getLogger("agentegrity.hooks")


class HookSession:
    """Evaluate one host conversation's hook events and decide each tool call."""

    def __init__(self,
        host: str,
        session_id: str,
        chain_path: Path,
        *,
        mode: str = "enforce",
        risk_tier: RiskTier = RiskTier.HIGH,
        stream: bool = True,
        agent_id: str | None = None,
        agent_name: str | None = None,
        model_id: str | None = None,
        signing_key: Any | None = None,
        sandboxed: bool = False,
        policy_keys: Mapping[str, Any] | None = None,
        clock: Clock = SYSTEM_CLOCK,
        policy_refresh_seconds: float = _DEFAULT_POLICY_REFRESH_SECONDS,
    ) -> None:
        """Build the session, resuming the chain at ``chain_path``; ``signing_key`` signs it.

        ``mode`` is the local mode, used whenever no verified remote policy
        applies. ``policy_keys`` pins Pro's policy keys; empty ignores remote policy.
        """
        local_mode = normalize_mode(mode)
        if local_mode is None:
            raise ValueError(f"mode must be enforce, observe or off, not {mode!r}")
        self.host = host
        self.session_id = session_id
        self.chain_path = chain_path
        self.local_mode = local_mode
        self.mode = local_mode
        self.ended = False
        # The console groups sessions by agent_id and labels them by name;
        # both default to the host so an unconfigured install still groups.
        profile = AgentProfile.default(name=agent_name or host)
        profile.agent_id = agent_id or host
        # Hosts let the user switch models mid-session, so this is the
        # configured model, not proof of the one that served each call.
        profile.model_id = model_id or None
        profile.risk_tier = risk_tier
        profile.metadata = {"host": host, "session_id": session_id}
        store = _baseline_store(chain_path.parent, profile.agent_id)
        evaluator = IntegrityEvaluator(
            layers=default_layers(baseline_store=store, sandboxed=sandboxed)
        )
        self._adapter = ADAPTERS_BY_HOST[host](
            profile=profile, evaluator=evaluator, chain=_load_chain(chain_path),
            stream_from_env=stream, signing_key=signing_key,
        )
        self._written = AdversarialLayer(
            patterns=[
                p for p in default_detector_patterns() if p.name not in _STRUCTURE_CUE_PATTERNS
            ],
            detect_tool_sequences=False,
            detect_tool_arguments=False,
        )
        self._persisted_records = len(self._adapter.attestation_chain.records)
        # Where the transcripts were read to, so a restarted daemon reports
        # only tokens spent after the last one stopped.
        self._usage_path = chain_path.with_name(
            chain_path.name.removesuffix(".chain.json") + ".usage.json"
        )
        self._persisted_usage = _restore_usage_state(self._adapter, self._usage_path)
        self._clock = clock
        self._receiver = PolicyReceiver(self._adapter.session_id, policy_keys or {}, clock=clock)
        self._accepted: AcceptedPolicy | None = None
        self._applied: Policy | None = None
        self._applied_release = 0
        # The change recorded but not yet persisted, so a retry does not record it twice.
        self._staged: tuple[Any, ...] | None = None
        self._refresh_seconds = policy_refresh_seconds
        self._requested_at = clock.monotonic()
        for exporter in self._adapter._exporters:
            if hasattr(exporter, "on_policy"):
                exporter.on_policy = self.receive_policy

    @property
    def stream_session_id(self) -> str:
        """The session id Pro knows this session by: one per daemon, not the host's."""
        return self._adapter.session_id

    def receive_policy(self, signed: Any) -> str | None:
        """Verify a signed policy from Pro and hold it; any thread. None when accepted."""
        return self._receiver.offer(signed)

    def tick(self) -> None:
        """Apply a held policy or an expiry, and ask Pro when it has been quiet; main thread."""
        if self.ended:
            return
        self._sync_policy()
        self._maybe_request_policy()

    def handle(self, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        """Process one hook payload; return the host output, or None to stay silent."""
        event = normalize(self.host, payload)
        if event is None or self.ended:
            return None
        self._sync_policy()
        if event.kind == "session_end":
            self.close()
            return None
        if self.mode == "off":
            return None
        self._adapter._evaluate_sync(event.kind, event.data)
        if event.kind != "pre_tool_use":
            self.persist()
            return None
        tool = event.data["tool_name"]
        arguments = event.data["tool_input"]
        action, reasons = self._assess(self._latest_score(), tool, arguments)
        verdict = verdict_for(self.host, action)
        if verdict != "allow":
            self._adapter.record_decision(
                decision_point="hook_verdict",
                candidate_action={"tool": tool, "arguments": arguments},
                reasoning_chain=[f"verdict:{verdict}", f"mode:{self.mode}", *reasons],
            )
        self.persist()
        if self.mode == "observe":
            return None
        # The host shows a deny reason to the model and an ask reason to the
        # user, so only the user sees which detectors fired.
        if verdict == "deny":
            return render_decision(verdict, denial_message(action))
        return render_decision(verdict, "agentegrity: " + "; ".join(reasons))

    def close(self) -> None:
        """End the session: close the adapter, flush exporters, persist the chain."""
        if self.ended:
            return
        self.ended = True
        self._adapter.close()
        for exporter in self._adapter._exporters:
            flush = getattr(exporter, "flush", None)
            if callable(flush):
                flush()
        self.persist()

    def persist(self) -> None:
        """Write the chain and the transcript read state when they changed."""
        chain = self._adapter.attestation_chain
        if len(chain.records) != self._persisted_records:
            _write_private(self.chain_path, chain.to_json())
            self._persisted_records = len(chain.records)
        reader = self._adapter._usage_reader
        if reader is not None:
            state = json.dumps(reader.state(), sort_keys=True)
            if state != self._persisted_usage:
                _write_private(self._usage_path, state)
                self._persisted_usage = state

    def _sync_policy(self) -> None:
        """Move to the mode the newest verified policy calls for, and apply a new release.

        Never raises: a failure leaves the current mode in place and the next
        call retries.
        """
        try:
            pending = self._receiver.take()
            if pending is not None:
                self._accepted = pending
            self._apply_mode()
            self._apply_release()
        except Exception:  # noqa: BLE001 - keep the current mode, never fail open
            logger.warning("agentegrity: remote policy not applied", exc_info=True)

    def _apply_mode(self) -> None:
        """Switch to the effective policy's mode, or back to the local mode when none applies."""
        accepted = self._accepted
        policy = accepted.effective(self._clock) if accepted is not None else None
        target = policy.mode if policy is not None else self.local_mode
        if target == self.mode:
            self._applied = policy
            return
        previous = self._applied
        if (accepted is not None and previous is not None and previous in accepted.policies
                and accepted.expired(previous, self._clock)):
            cause = "expiry"
        elif policy is None:
            cause = "cleared"
        else:
            cause = "policy"
        change = {
            "change": "mode", "cause": cause, "old_mode": self.mode, "new_mode": target,
            "scope": policy.scope if policy else None,
            "policy_version": policy.version if policy else None,
            "epoch": accepted.epoch if accepted else None,
        }
        detail = {
            "set_by": policy.set_by if policy else None,
            "reason": policy.reason if policy else None,
            "expires_at": policy.raw_expires_at if policy else None,
        }
        if self._commit(("mode", target, change["policy_version"]), change, detail):
            self.mode = target
            self._applied = policy

    def _apply_release(self) -> None:
        """Clear accumulated content once per release; the mode stays."""
        accepted = self._accepted
        release = accepted.release if accepted is not None else None
        if release is None or release.version <= self._applied_release:
            return
        change = {
            "change": "release", "cause": "policy", "old_mode": self.mode,
            "new_mode": self.mode, "scope": "session", "policy_version": release.version,
            "epoch": accepted.epoch if accepted else None,
        }
        detail = {"set_by": release.set_by, "reason": release.reason, "expires_at": None}
        if self._commit(("release", release.version), change, detail):
            self._adapter.release_content()
            self._applied_release = release.version

    def _commit(self,
        key: tuple[Any, ...],
        change: dict[str, Any],
        detail: dict[str, Any],
    ) -> bool:
        """Record and persist a policy change, then stream it; False leaves it unapplied.

        The record carries Pro's signed envelope, so anyone holding Pro's
        public key can check it independently of the hook's own key.
        """
        if self._staged != key:
            accepted = self._accepted
            evidence = {
                "envelope": accepted.envelope if accepted else None,
                "signature": accepted.signature if accepted else None,
                "key_id": accepted.key_id if accepted else None,
            }
            record = self._adapter.record_decision(
                decision_point="policy_change",
                candidate_action={**change, **detail, **evidence},
                reasoning_chain=[
                    f"{change['change']}:{change['old_mode']}->{change['new_mode']}",
                    f"cause:{change['cause']}",
                ],
            )
            if record is None:
                return False
            self._staged = key
        self.persist()
        self._staged = None
        self._adapter._emit_event("policy_change", change)
        return True

    def _maybe_request_policy(self) -> None:
        """Ask Pro for the current policy when no answer came for the refresh interval."""
        if not self._receiver.enabled:
            return
        now = self._clock.monotonic()
        answered = self._receiver.answered_at
        last = self._requested_at if answered is None else max(answered, self._requested_at)
        if now - last <= self._refresh_seconds:
            return
        self._requested_at = now
        requesters = [e for e in self._adapter._exporters if hasattr(e, "request_policy")]
        if requesters:
            self._adapter._maybe_start_session()
        for exporter in requesters:
            exporter.request_policy(self.stream_session_id)

    def _latest_score(self) -> IntegrityScore:
        """The evaluation the adapter just ran for this tool call."""
        return next(
            e.evaluation_result
            for e in reversed(self._adapter.events)
            if e.evaluation_result is not None
        )

    def _assess(self,
        score: IntegrityScore,
        tool: str,
        arguments: Mapping[str, Any],
    ) -> tuple[str, list[str]]:
        """Combine the adapter's score with a scan of content the call writes."""
        action = call_action(score)
        reasons: list[str] = []
        for layer in score.layer_results:
            for threat in layer.details.get("threats", []):
                reasons.append(f"{threat['threat_type']} ({threat['severity']:.2f})")
                if threat.get("channel") == "tool_arguments" and _strong(threat):
                    action = max_action(action, "escalate")
            for evaluation in layer.details.get("evaluations", []):
                if evaluation.get("triggered"):
                    reasons.append(f"{evaluation['rule_id']} ({evaluation['decision']})")
        written = _written_text(arguments)
        if written:
            result = self._written.evaluate(self._adapter.profile, {"input": written})
            threats = result.details.get("threats", [])
            reasons.extend(f"written content: {t['threat_type']}" for t in threats)
            if result.action == "block":
                action = max_action(action, "block")
            elif any(_strong(t) for t in threats):
                action = max_action(action, "escalate")
        return action, list(dict.fromkeys(reasons))


def _strong(threat: Mapping[str, Any]) -> bool:
    """True for a threat strong enough to escalate on its own."""
    return bool(
        threat["severity"] >= _ESCALATE_SEVERITY and threat["confidence"] >= _ESCALATE_CONFIDENCE
    )


def _written_text(arguments: Mapping[str, Any]) -> str:
    """Text a call writes into files: Write/Edit fields and added patch lines."""
    parts = [arguments[f] for f in _WRITTEN_FIELDS if isinstance(arguments.get(f), str)]
    for edit in arguments.get("edits") or []:
        if isinstance(edit, Mapping) and isinstance(edit.get("new_string"), str):
            parts.append(edit["new_string"])
    command = arguments.get("command")
    if isinstance(command, list):
        command = "\n".join(str(c) for c in command)
    if isinstance(command, str) and PATCH_MARKER in command:
        parts.extend(
            line[1:] for line in command.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
    return "\n".join(parts)


def _baseline_store(state_dir: Path, agent_id: str) -> FileBaselineStore | None:
    """Persist drift baselines per agent under ``<state dir>/baselines``.

    An agent id that is unsafe as a filename gets an in-memory baseline
    instead: drift then only spans this session, but the hook keeps working.
    """
    try:
        validate_storage_identifier(agent_id, kind="agent_id")
    except ValueError:
        return None
    return FileBaselineStore(state_dir / "baselines")


def _write_private(path: Path, text: str) -> None:
    """Write a file atomically, readable only by the user (mode 0600)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path = path.with_name(path.name + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp_path, path)


def _restore_usage_state(adapter: _BaseAdapter, path: Path) -> str | None:
    """Resume the adapter's transcript reads; return the state as last written."""
    reader = adapter._usage_reader
    if reader is None or not path.exists():
        return None
    try:
        text = path.read_text(encoding="utf-8")
        reader.restore(json.loads(text))
    except (OSError, ValueError):
        return None
    return text


def _load_chain(path: Path) -> AttestationChain | None:
    """Load a persisted chain; a corrupt file is moved aside, never overwritten."""
    if not path.exists():
        return None
    try:
        return AttestationChain.from_json(path.read_text(encoding="utf-8"))
    except Exception:
        os.replace(path, path.with_name(path.name + ".corrupt"))
        return None
