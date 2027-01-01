"""
Taint ledger: a signed, hash-linked record of every untrusted input.

:class:`agentegrity.core.decision.DecisionRecord` captures what the agent
decided; :class:`InputRecord` captures what it was given. Each entry holds the
input's hash, its source, the framework position it arrived at and the threats
a scan of that input alone found. The content is never stored. Recovery reads
the entries to find the input that started a compromise and the point to
restore. Entries share the session's :class:`AttestationChain` with the
attestation and decision records.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from agentegrity.core.attestation import _sign_canonical, _verify_canonical


@dataclass
class InputRecord:
    """One untrusted input, recorded when it entered the agent's context.

    ``input_hash`` is the SHA-256 of the text the scanning layers read.
    ``source`` names the tool, peer or writer it came from. ``position`` holds
    the framework ids that place it in the run, and is empty when the framework
    exposes none.
    """

    agent_id: str
    channel: str  # tool_output | tool_failure | peer_message | shared_memory | broadcast
    input_hash: str
    source: dict[str, str]
    position: dict[str, str] = field(default_factory=dict)
    threats: list[dict[str, Any]] = field(default_factory=list)
    record_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    chain_previous: str | None = None
    signature: bytes | None = None
    public_key: bytes | None = None
    record_kind: str = "input"

    def _payload(self) -> dict[str, Any]:
        return {
            "record_kind": self.record_kind,
            "record_id": self.record_id,
            "agent_id": self.agent_id,
            "timestamp": self.timestamp.isoformat(),
            "channel": self.channel,
            "input_hash": self.input_hash,
            "source": self.source,
            "position": self.position,
            "threats": self.threats,
            "chain_previous": self.chain_previous,
        }

    @property
    def canonical_payload(self) -> str:
        """Deterministic JSON used for signing and hashing."""
        return json.dumps(self._payload(), sort_keys=True, separators=(",", ":"))

    @property
    def content_hash(self) -> str:
        """SHA-256 of the canonical payload, which the next record links to."""
        return hashlib.sha256(self.canonical_payload.encode()).hexdigest()

    def sign(self, private_key: Any) -> None:
        """Sign the record with an Ed25519 private key."""
        self.signature, self.public_key = _sign_canonical(self.canonical_payload, private_key)

    def verify(self, public_key: Any | None = None) -> bool:
        """Verify the signature, against the embedded key by default."""
        return _verify_canonical(
            self.canonical_payload, self.signature, self.public_key, public_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            **self._payload(),
            "content_hash": self.content_hash,
            "signature": self.signature.hex() if self.signature else None,
            "public_key": self.public_key.hex() if self.public_key else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InputRecord:
        """Rebuild from ``to_dict`` output; ``content_hash`` is recomputed."""
        signature, public_key = data.get("signature"), data.get("public_key")
        return cls(
            agent_id=data["agent_id"],
            channel=data["channel"],
            input_hash=data["input_hash"],
            source=dict(data["source"]),
            position=dict(data["position"]),
            threats=list(data["threats"]),
            record_id=data["record_id"],
            timestamp=datetime.fromisoformat(data["timestamp"]),
            chain_previous=data.get("chain_previous"),
            signature=bytes.fromhex(signature) if signature else None,
            public_key=bytes.fromhex(public_key) if public_key else None,
        )


def build_input_record(agent_id: str,
    channel: str,
    input_hash: str,
    source: dict[str, str],
    *,
    position: dict[str, str] | None = None,
    threats: list[dict[str, Any]] | None = None,
    previous_record_hash: str | None = None,
    signing_key: Any | None = None,
) -> InputRecord:
    """Build an :class:`InputRecord`, signed when a key is given."""
    record = InputRecord(
        agent_id=agent_id,
        channel=channel,
        input_hash=input_hash,
        source=dict(source),
        position=dict(position or {}),
        threats=list(threats or []),
        chain_previous=previous_record_hash,
    )
    if signing_key is not None:
        record.sign(signing_key)
    return record
