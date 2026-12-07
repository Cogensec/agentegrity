"""Remote enforcement policies from agentegrity-pro: verify, hold, resolve.

Pro signs every policy with a dedicated Ed25519 key and returns it on each
ingest response. The hook session applies only what verifies against a key
pinned in its own configuration (``AGENTEGRITY_POLICY_KEYS``), so the ingest
token the agent's tools can read cannot change enforcement.

The exporter's worker thread offers each policy to :class:`PolicyReceiver`,
which verifies it and holds the newest one. The session's main thread takes
it, resolves the most specific policy that has not expired, and records the
change before using the new mode (:mod:`agentegrity.hooks.session`).
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # the [crypto] extra is absent: remote policies stay off
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    InvalidSignature = Exception  # type: ignore[assignment,misc]

logger = logging.getLogger("agentegrity.hooks")

MODES = ("enforce", "observe", "off")
# Broadest first: the last one that applies wins.
SCOPES = ("workspace", "agent", "session")
ENVELOPE_TYPE = "agentegrity.enforcement_policy"
ENVELOPE_VERSION = 1
# Domain separation: a policy signature never passes as another document's.
SIGNING_PREFIX = b"agentegrity.enforcement_policy.v1\n"
# Off must end on its own, within this long of the envelope being signed.
MAX_OFF = timedelta(days=7)
_MODE_SYNONYMS = {"alert": "observe"}


class Clock(Protocol):
    """Wall time for expiry timestamps, monotonic time for the time since receipt."""

    def wall(self) -> datetime: ...

    def monotonic(self) -> float: ...


class SystemClock:
    """The process clocks."""

    def wall(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()


SYSTEM_CLOCK = SystemClock()


def normalize_mode(value: str | None) -> str | None:
    """The mode ``value`` names (``alert`` is ``observe``), or None when it names none."""
    if value is None:
        return None
    mode = _MODE_SYNONYMS.get(value, value)
    return mode if mode in MODES else None


def key_id_of(raw_public_key: bytes) -> str:
    """The id Pro puts in ``key_id``: the SHA-256 of the raw public key, first 16 hex digits."""
    return hashlib.sha256(raw_public_key).hexdigest()[:16]


def parse_policy_keys(text: str | None) -> dict[str, Any]:
    """Pinned Pro public keys by key id, from comma-separated hex; bad entries are skipped."""
    entries = [part.strip() for part in (text or "").split(",") if part.strip()]
    if not entries:
        return {}
    if Ed25519PublicKey is None:
        logger.warning(
            "AGENTEGRITY_POLICY_KEYS is set but cryptography is not installed: "
            "remote policies are ignored (install agentegrity[crypto])"
        )
        return {}
    keys: dict[str, Any] = {}
    for entry in entries:
        try:
            raw = bytes.fromhex(entry)
            keys[key_id_of(raw)] = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            logger.warning(
                "AGENTEGRITY_POLICY_KEYS: skipped %r, not a hex Ed25519 public key", entry[:16]
            )
    return keys


@dataclass(frozen=True)
class Policy:
    """One scope's policy as Pro signed it."""

    scope: str
    mode: str
    version: int
    expires_at: datetime | None
    set_by: Any
    reason: str
    raw_expires_at: str | None

    @property
    def key(self) -> tuple[str, int, str | None]:
        """What makes it the same policy across envelopes: Pro re-signs it on every response."""
        return (self.scope, self.version, self.raw_expires_at)


@dataclass(frozen=True)
class Release:
    """An admin's request to clear the session's accumulated content."""

    version: int
    set_by: Any
    reason: str


@dataclass(frozen=True)
class AcceptedPolicy:
    """A verified envelope and, per policy, when it ends on this machine's monotonic clock."""

    envelope: dict[str, Any]
    signature: str
    key_id: str
    epoch: int
    issued_at: datetime
    deadlines: Mapping[tuple[str, int, str | None], float]
    policies: tuple[Policy, ...]
    release: Release | None

    def effective(self, clock: Clock) -> Policy | None:
        """The most specific policy that has not expired, or None."""
        for policy in reversed(self.policies):
            if not self.expired(policy, clock):
                return policy
        return None

    def expired(self, policy: Policy, clock: Clock) -> bool:
        """Expired by the wall clock or by the lifetime Pro gave it, whichever ends first.

        The lifetime is measured from receipt on the monotonic clock, so a
        client whose wall clock runs behind cannot stretch it.
        """
        if policy.expires_at is None:
            return False
        if clock.wall() >= policy.expires_at:
            return True
        return clock.monotonic() >= self.deadlines[policy.key]


class _Refused(Exception):
    """A policy this client must not apply; the message is the logged reason."""


class PolicyReceiver:
    """Verify signed policies for one session and hold the newest (thread safe)."""

    def __init__(self,
        session_id: str,
        keys: Mapping[str, Any],
        *,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """``keys`` maps key id to a pinned Ed25519 public key; empty disables remote policy."""
        self._session_id = session_id
        self._keys = dict(keys)
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: AcceptedPolicy | None = None
        self._highest_epoch = -1
        # Each policy's earliest deadline across deliveries, for those still delivered.
        self._deadlines: dict[tuple[str, int, str | None], float] = {}
        self._disabled_logged = False
        self.answered_at: float | None = None

    @property
    def enabled(self) -> bool:
        """True when at least one Pro key is pinned."""
        return bool(self._keys)

    def offer(self, signed: Any) -> str | None:
        """Verify ``signed`` and hold it; return None when accepted, else the refusal reason."""
        if not self._keys:
            if not self._disabled_logged:
                self._disabled_logged = True
                logger.info("agentegrity: remote policy ignored (remote_disabled): "
                            "AGENTEGRITY_POLICY_KEYS is not set")
            return "remote_disabled"
        with self._lock:
            self.answered_at = self._clock.monotonic()
        try:
            accepted = self._verify(signed)
        except _Refused as refusal:
            return self._refuse(str(refusal))
        with self._lock:
            if accepted.epoch < self._highest_epoch:
                stale = True
            else:
                stale = False
                self._highest_epoch = accepted.epoch
                self._deadlines = {
                    key: min(deadline, self._deadlines.get(key, deadline))
                    for key, deadline in accepted.deadlines.items()
                }
                self._pending = replace(accepted, deadlines=dict(self._deadlines))
        return self._refuse("stale") if stale else None

    def take(self) -> AcceptedPolicy | None:
        """The newest verified policy since the last take, if any."""
        with self._lock:
            pending, self._pending = self._pending, None
        return pending

    def _refuse(self, reason: str) -> str:
        logger.warning("agentegrity: remote policy refused (%s)", reason)
        return reason

    def _verify(self, signed: Any) -> AcceptedPolicy:
        """Check shape, key, signature, document type, session and off's expiry, in that order."""
        if not isinstance(signed, Mapping):
            raise _Refused("malformed")
        envelope, signature = signed.get("envelope"), signed.get("signature")
        if not isinstance(envelope, dict) or not isinstance(signature, str):
            raise _Refused("malformed")
        key_id = envelope.get("key_id")
        try:
            signature_bytes = bytes.fromhex(signature)
        except ValueError:
            raise _Refused("malformed") from None
        if not isinstance(key_id, str):
            raise _Refused("malformed")
        key = self._keys.get(key_id)
        if key is None:
            raise _Refused("untrusted_key")
        canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
        try:
            key.verify(signature_bytes, SIGNING_PREFIX + canonical)
        except InvalidSignature:
            raise _Refused("bad_signature") from None
        if envelope.get("v") != ENVELOPE_VERSION or envelope.get("type") != ENVELOPE_TYPE:
            raise _Refused("unsupported")
        if envelope.get("session_id") != self._session_id:
            raise _Refused("wrong_session")
        try:
            issued_at = _timestamp(envelope["issued_at"])
            policies = _policies(envelope.get("policies") or [])
            received_at = self._clock.monotonic()
            accepted = AcceptedPolicy(
                envelope=envelope,
                signature=signature,
                key_id=key_id,
                epoch=_integer(envelope["epoch"]),
                issued_at=issued_at,
                deadlines={
                    p.key: received_at + (p.expires_at - issued_at).total_seconds()
                    for p in policies if p.expires_at is not None
                },
                policies=policies,
                release=_release(envelope.get("release")),
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            raise _Refused("malformed") from None
        if any(_unbounded_off(policy, accepted.issued_at) for policy in accepted.policies):
            raise _Refused("unbounded_off")
        return accepted


def _policies(items: Any) -> tuple[Policy, ...]:
    """Parse the policy list, broadest scope first; unknown scopes or modes are refused."""
    if not isinstance(items, list):
        raise TypeError("policies is not a list")
    policies = []
    for item in items:
        if item.get("scope") not in SCOPES or item.get("mode") not in MODES:
            raise _Refused("unsupported")
        raw_expiry = item.get("expires_at")
        policies.append(Policy(
            scope=item["scope"],
            mode=item["mode"],
            version=_integer(item["version"]),
            expires_at=_timestamp(raw_expiry) if raw_expiry is not None else None,
            set_by=item.get("set_by"),
            reason=str(item.get("reason") or ""),
            raw_expires_at=raw_expiry,
        ))
    return tuple(sorted(policies, key=lambda p: SCOPES.index(p.scope)))


def _unbounded_off(policy: Policy, issued_at: datetime) -> bool:
    """Off with no expiry, or one further than MAX_OFF past signing: never applied."""
    if policy.mode != "off":
        return False
    return policy.expires_at is None or policy.expires_at - issued_at > MAX_OFF


def _release(item: Any) -> Release | None:
    if item is None:
        return None
    return Release(version=_integer(item["version"]), set_by=item.get("set_by"),
                   reason=str(item.get("reason") or ""))


def _integer(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("not an integer")
    return value


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise TypeError("not a timestamp")
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("timestamp without a zone")
    return moment
