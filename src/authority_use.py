"""Use-time authority evaluation (spec sections 4 and 6).

`authority_check` validates a grant document. This module answers the use-time
question for one effect: may this principal perform this effect now, under this
exact grant revision? It also provides the two protected coordination pieces
the spec requires around that decision:

* `RevocationRegistry` - revocation and a kill switch that take effect without
  the agent's cooperation and are evaluated before every lease acquisition and
  every use;
* `LeaseTable` and `FencedTarget` - leases with monotonically increasing
  fencing epochs, and the mutation target's side of fencing, which refuses a
  write carrying an epoch lower than one it has already applied.

Everything fails closed: unknown, ambiguous or stale evidence is a refusal.
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from authority_primitives import Finding, parse_rfc3339  # noqa: E402

USE_SCOPE = "AUTH-USE-001"
USE_STATE = "AUTH-USE-002"
USE_TIME = "AUTH-USE-003"
USE_BUDGET = "AUTH-USE-004"
USE_LEASE = "AUTH-USE-005"
REVOKED = "AUTH-REVOKED-001"
STALE = "AUTH-STALE-001"
FENCED = "AUTH-FENCE-001"

# Fields that do not change what the grant authorizes. State is evaluated on its
# own (and revocation independently of the document); history grows with every
# transition; the lease block is a coordination snapshot, not authority.
GRANT_DIGEST_EXCLUDES = frozenset({"history", "state", "lease"})

T = TypeVar("T")


def grant_digest(grant: dict[str, Any]) -> str:
    """`sha256:` digest of the authority content of one grant revision."""
    content = {key: value for key, value in grant.items() if key not in GRANT_DIGEST_EXCLUDES}
    raw = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AuthorityRefused(RuntimeError):
    """A fail-closed refusal carrying a stable finding code."""

    def __init__(self, code: str, path: str, message: str) -> None:
        super().__init__(f"{code} {path}: {message}")
        self.finding = Finding(code, path, message)

    @property
    def code(self) -> str:
        return self.finding.code


@dataclass(frozen=True)
class UseRequest:
    """One requested effect, bound to the exact grant revision the caller resolved."""

    grant_id: str
    grant_revision: int
    grant_digest: str
    subject: str
    capability: str
    resource: str
    effect: str
    policy_digest: str
    lease_id: str | None = None
    lease_epoch: int | None = None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    grant_id: str
    revision: int | None
    grant_digest: str | None
    lease_epoch: int | None = None
    finding: Finding | None = None

    @property
    def code(self) -> str | None:
        return None if self.finding is None else self.finding.code

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "grantId": self.grant_id,
            "revision": self.revision,
            "grantDigest": self.grant_digest,
            "leaseEpoch": self.lease_epoch,
            "finding": None if self.finding is None else self.finding.render(),
        }


def _require_aware(at: datetime) -> None:
    if not isinstance(at, datetime) or at.tzinfo is None:
        raise ValueError("evaluation time must be a timezone-aware datetime")


class RevocationRegistry:
    """Protected revocation state, consulted independently of the grant document."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked: dict[str, str] = {}
        self._killed: str | None = None

    def revoke(self, grant_id: str, reason: str) -> None:
        if not reason.strip():
            raise ValueError("revocation needs a reason")
        with self._lock:
            self._revoked.setdefault(grant_id, reason)

    def kill(self, reason: str) -> None:
        if not reason.strip():
            raise ValueError("kill switch needs a reason")
        with self._lock:
            self._killed = reason

    def refusal(self, grant_id: str) -> Finding | None:
        with self._lock:
            if self._killed is not None:
                return Finding(REVOKED, "/killSwitch", f"kill switch engaged: {self._killed}")
            if grant_id in self._revoked:
                return Finding(REVOKED, "/grantId", f"grant revoked: {self._revoked[grant_id]}")
        return None


@dataclass(frozen=True)
class Lease:
    lease_id: str
    owner: str
    grant_id: str
    epoch: int
    acquired_at: datetime
    expires_at: datetime


class LeaseTable:
    """Fenced leases: every acquisition gets a strictly higher epoch for its lease id."""

    def __init__(self, revocations: RevocationRegistry) -> None:
        self._revocations = revocations
        self._lock = threading.Lock()
        self._current: dict[str, Lease] = {}
        self._epochs: dict[str, int] = {}

    def acquire(
        self, lease_id: str, owner: str, *, grant_id: str, at: datetime, ttl: timedelta
    ) -> Lease:
        _require_aware(at)
        if ttl <= timedelta(0):
            raise ValueError("lease ttl must be positive")
        refusal = self._revocations.refusal(grant_id)  # spec 6: before each acquisition
        if refusal is not None:
            raise AuthorityRefused(refusal.code, refusal.path, refusal.message)
        with self._lock:
            held = self._current.get(lease_id)
            if held is not None and held.expires_at > at and held.owner != owner:
                raise AuthorityRefused(USE_LEASE, "/lease", f"held by {held.owner} until expiry")
            epoch = self._epochs.get(lease_id, 0) + 1
            self._epochs[lease_id] = epoch
            lease = Lease(lease_id, owner, grant_id, epoch, at, at + ttl)
            self._current[lease_id] = lease
            return lease

    def release(self, lease: Lease) -> None:
        with self._lock:
            if self._current.get(lease.lease_id) == lease:
                del self._current[lease.lease_id]

    def current(self, lease_id: str) -> Lease | None:
        with self._lock:
            return self._current.get(lease_id)


class FencedTarget:
    """The mutation target's side of fencing.

    A write is applied only when its epoch is at least the highest epoch already
    applied to that resource, so a holder whose lease expired and was re-acquired
    by someone else can never overwrite the newer holder's state.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._highest: dict[str, int] = {}

    def apply(self, resource: str, epoch: int, mutate: Callable[[], T]) -> T:
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
            raise AuthorityRefused(FENCED, "/leaseEpoch", "a positive fencing epoch is required")
        with self._lock:
            highest = self._highest.get(resource, 0)
            if epoch < highest:
                raise AuthorityRefused(
                    FENCED, "/leaseEpoch", f"epoch {epoch} is older than applied epoch {highest}"
                )
            result = mutate()
            self._highest[resource] = epoch
            return result

    def highest(self, resource: str) -> int:
        with self._lock:
            return self._highest.get(resource, 0)


def _refuse(grant: dict[str, Any], request: UseRequest, code: str, path: str, message: str):
    revision = grant.get("revision") if isinstance(grant, dict) else None
    return Decision(
        False,
        request.grant_id,
        revision if isinstance(revision, int) else None,
        None,
        request.lease_epoch,
        Finding(code, path, message),
    )


def evaluate_use(
    grant: dict[str, Any],
    request: UseRequest,
    *,
    at: datetime,
    protected_policy_digest: str,
    revocations: RevocationRegistry,
    leases: LeaseTable | None = None,
    uses_consumed: int = 0,
    in_flight: int = 0,
) -> Decision:
    """Decide one effect against the protected, current revision of a grant."""
    _require_aware(at)
    if not isinstance(grant, dict) or grant.get("grantId") != request.grant_id:
        return _refuse(grant, request, USE_SCOPE, "/grantId", "grant does not resolve uniquely")

    refusal = revocations.refusal(request.grant_id)
    if refusal is not None:
        return _refuse(grant, request, refusal.code, refusal.path, refusal.message)
    state = grant.get("state")
    if state == "revoked":
        return _refuse(grant, request, REVOKED, "/state", "grant is revoked")
    if state != "active":
        return _refuse(grant, request, USE_STATE, "/state", f"grant is {state!r}, not active")

    revision = grant.get("revision")
    if not isinstance(revision, int) or isinstance(revision, bool):
        return _refuse(grant, request, STALE, "/revision", "protected grant has no revision")
    if request.grant_revision != revision:
        return _refuse(
            grant,
            request,
            STALE,
            "/revision",
            f"request bound to revision {request.grant_revision}, current is {revision}",
        )
    digest = grant_digest(grant)
    if request.grant_digest != digest:
        return _refuse(grant, request, STALE, "/grantDigest", "grant content changed since binding")
    if grant.get("policyDigest") != protected_policy_digest:
        return _refuse(grant, request, STALE, "/policyDigest", "protected policy changed")
    if request.policy_digest != protected_policy_digest:
        return _refuse(grant, request, STALE, "/policyDigest", "request bound to another policy")

    findings: list[Finding] = []
    validity = grant.get("validity") if isinstance(grant.get("validity"), dict) else {}
    not_before = parse_rfc3339(validity.get("notBefore"), "/validity/notBefore", findings)
    expires_at = parse_rfc3339(validity.get("expiresAt"), "/validity/expiresAt", findings)
    if not_before is None or expires_at is None:
        return _refuse(grant, request, USE_TIME, "/validity", "validity interval is unreadable")
    if not (not_before <= at < expires_at):
        return _refuse(grant, request, USE_TIME, "/validity", "outside the validity interval")

    subject = grant.get("subject") if isinstance(grant.get("subject"), dict) else {}
    scope = grant.get("scope") if isinstance(grant.get("scope"), dict) else {}
    checks = (
        ("/subject", request.subject == subject.get("uri")),
        ("/scope/capabilities", request.capability in (scope.get("capabilities") or [])),
        ("/scope/resources", request.resource in (scope.get("resources") or [])),
        ("/scope/allowedEffects", request.effect in (scope.get("allowedEffects") or [])),
        ("/scope/deniedEffects", request.effect not in (scope.get("deniedEffects") or [])),
    )
    for path, ok in checks:
        if not ok:
            return _refuse(grant, request, USE_SCOPE, path, "request does not match exactly")

    budgets = grant.get("budgets") if isinstance(grant.get("budgets"), dict) else {}
    max_uses, max_concurrent = budgets.get("maxUses"), budgets.get("maxConcurrent")
    if not isinstance(max_uses, int) or uses_consumed >= max_uses:
        return _refuse(grant, request, USE_BUDGET, "/budgets/maxUses", "use budget exhausted")
    if not isinstance(max_concurrent, int) or in_flight >= max_concurrent:
        return _refuse(
            grant, request, USE_BUDGET, "/budgets/maxConcurrent", "concurrency exhausted"
        )

    lease_policy = grant.get("lease") if isinstance(grant.get("lease"), dict) else {}
    required = lease_policy.get("required")
    if required is False:
        if request.lease_id is not None or request.lease_epoch is not None:
            return _refuse(
                grant, request, USE_LEASE, "/lease", "lease coordinates on a lease-free grant"
            )
    elif required is True:
        if leases is None:
            return _refuse(grant, request, USE_LEASE, "/lease", "no lease table to evaluate")
        if request.lease_id != lease_policy.get("leaseId"):
            return _refuse(grant, request, USE_LEASE, "/lease/leaseId", "not this grant's lease")
        lease = leases.current(request.lease_id)
        if lease is None or lease.expires_at <= at:
            return _refuse(grant, request, USE_LEASE, "/lease", "no current lease")
        if lease.owner != request.subject or lease.grant_id != request.grant_id:
            return _refuse(grant, request, USE_LEASE, "/lease/owner", "lease not owned by subject")
        if lease.expires_at > expires_at:
            return _refuse(grant, request, USE_LEASE, "/lease/expiresAt", "lease outlives grant")
        if request.lease_epoch != lease.epoch:
            return _refuse(
                grant,
                request,
                FENCED,
                "/lease/epoch",
                f"request epoch {request.lease_epoch} is not current epoch {lease.epoch}",
            )
    else:
        return _refuse(grant, request, USE_LEASE, "/lease/required", "lease policy is ambiguous")

    return Decision(True, request.grant_id, revision, digest, request.lease_epoch)


def fenced_mutation(
    grant: dict[str, Any],
    request: UseRequest,
    target: FencedTarget,
    mutate: Callable[[], T],
    **evaluation: Any,
) -> T:
    """Evaluate the use, then apply `mutate` at the request's fencing epoch."""
    decision = evaluate_use(grant, request, **evaluation)
    if not decision.allowed:
        assert decision.finding is not None
        raise AuthorityRefused(
            decision.finding.code, decision.finding.path, decision.finding.message
        )
    if request.lease_epoch is None:
        return mutate()
    return target.apply(request.resource, request.lease_epoch, mutate)
