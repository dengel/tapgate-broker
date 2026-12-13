"""Offline fixtures shared only by the demo and tests."""
import hmac
import json
import secrets
from threading import Lock

from .binding import Action
from .policy import Policy

POLICY = Policy("demo", "demo-origin", "refs/heads/main", 1)
ROOT, OLD, NEW, OTHER = (c * 40 for c in "abcd")
REQUEST = json.dumps(dict(version=1, operation="git.push", repository="demo",
                          ref=POLICY.ref, new_oid=NEW))


class Clock:
    now = 1700000000

    def __call__(self):
        return self.now


class MemoryRepo:
    def __init__(self):
        self.refs = {POLICY.ref: OLD, "refs/heads/side": ROOT}
        self.graph = {ROOT: (None, "Initialize"), OLD: (ROOT, "Add parser"),
                      NEW: (OLD, "Check request fields"), OTHER: (ROOT, "Alternative")}
        self.attempts = []
        self.lose_response = False
        self.lock = Lock()

    def tip(self, policy):
        with self.lock:
            return self.refs.get(policy.ref)

    def changes(self, action):
        current = action.new_oid
        messages = []
        while current != action.old_oid:
            if current not in self.graph:
                return None
            current, message = self.graph[current]
            messages.append(message)
        return tuple(reversed(messages)) if current in self.graph else None

    def compare_and_swap(self, action):
        with self.lock:
            self.attempts.append(action)
            if self.refs.get(action.ref) != action.old_oid:
                return False
            self.refs[action.ref] = action.new_oid
            if self.lose_response:
                raise ConnectionError("simulated lost response")
            return True


class SimulatedApprover:
    def __init__(self):
        self._key = secrets.token_bytes(32)
        self.reviews: list[tuple[Action, str]] = []

    def consent(self, action, review):
        self.reviews.append((action, review))
        return True

    def assert_presence(self, challenge):
        return hmac.digest(self._key, challenge, "sha256")

    def verify(self, challenge, assertion):
        expected = hmac.digest(self._key, challenge, "sha256")
        return hmac.compare_digest(expected, assertion)
