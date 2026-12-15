from dataclasses import dataclass
import secrets
from threading import Lock
import time
from typing import Callable, Protocol

from .binding import Action
from .policy import Policy
from .protocol import parse_request


class Cancelled(Exception):
    pass


class Repository(Protocol):
    def tip(self, policy: Policy) -> str | None: ...
    def changes(self, action: Action) -> tuple[str, ...] | None:
        """Return snapshot messages only for a known, strict fast-forward."""
        ...
    def compare_and_swap(self, action: Action) -> bool:
        """Update exactly this ref if old_oid still matches. False means stale."""
        ...


class Approver(Protocol):
    def consent(self, action: Action, review: str) -> bool: ...
    def assert_presence(self, challenge: bytes) -> bytes: ...
    def verify(self, challenge: bytes, assertion: bytes) -> bool: ...


@dataclass(frozen=True)
class Result:
    request_id: str
    status: str


class Broker:
    def __init__(self, policy: Policy, repo: Repository, approver: Approver,
                 clock: Callable[[], float] = time.time,
                 audit: Callable[[Result], None] | None = None):
        self._policy = policy
        self._repo = repo
        self._approver = approver
        self._clock = clock
        self._audit = audit
        self.events: list[Result] = []
        self._review = Lock()
        self._state = Lock()
        self._consumed: set[str] = set()
        self._uncertain: tuple[str, Policy, Action] | None = None

    def replace_policy(self, policy: Policy):
        with self._state:
            if policy.revision <= self._policy.revision:
                raise ValueError("policy revision must increase")
            self._policy = policy

    def _record(self, request_id: str, status: str) -> Result:
        event = Result(request_id, status)
        self.events.append(event)
        return event

    def submit(self, raw: str, *, requester: str) -> Result:
        """The trusted caller supplies requester separately from the wire data."""
        request_id = secrets.token_hex(16)
        if not self._review.acquire(blocking=False):
            return self._record(request_id, "busy")
        try:
            try:
                status = self._process(request_id, raw, requester)
            except (Cancelled, KeyboardInterrupt):
                status = "cancelled"
            except TimeoutError:
                status = "timeout"
            except OSError:
                status = "unavailable"
            return self._record(request_id, status)
        finally:
            self._review.release()

    def _process(self, request_id: str, raw: str, requester: str) -> str:
        with self._state:
            if self._uncertain:
                return "reconciliation_required"
            policy = self._policy
        try:
            new = parse_request(raw, policy)
        except ValueError:
            return "invalid"
        old = self._repo.tip(policy)
        if not old or not policy.valid_oid(old) or old == new:
            return "invalid_tip"
        action = Action(policy.repository, policy.destination, policy.ref, old, new,
                        policy.revision, requester, secrets.token_hex(32),
                        int(self._clock()) + 60)
        messages = self._repo.changes(action)
        if not messages:
            return "invalid_change"
        if self._approver.consent(action, action.review(messages)) is not True:
            return "denied"
        if self._clock() >= action.expires_at:
            return "expired"
        challenge = action.challenge()
        assertion = self._approver.assert_presence(challenge)
        if self._approver.verify(challenge, assertion) is not True:
            return "verification_failed"
        approved = self._record(request_id, "approved")
        if self._audit:
            self._audit(approved)
        return self._execute(request_id, policy, action)

    def _execute(self, request_id: str, policy: Policy, action: Action) -> str:
        # Serialize policy changes, single-use consumption and submission.
        with self._state:
            if action.nonce in self._consumed:
                return "replayed"
            if self._policy != policy:
                return "policy_changed"
            if self._clock() >= action.expires_at:
                return "expired"
            self._consumed.add(action.nonce)
            self._uncertain = (request_id, policy, action)
            try:
                status = "executed" if self._repo.compare_and_swap(action) else "stale"
                self._uncertain = None
                return status
            except (Exception, KeyboardInterrupt):  # the write may have happened
                return "unknown"

    def reconcile(self) -> Result | None:
        """Observe the ref after a lost response. Never resubmit a write."""
        with self._state:
            if not self._uncertain:
                return None
            request_id, policy, action = self._uncertain
            tip = self._repo.tip(policy)
            if not tip or not policy.valid_oid(tip):
                return self._record(request_id, "unknown")
            self._uncertain = None
            status = "observed_new" if tip == action.new_oid else "observed_other"
            return self._record(request_id, status)
