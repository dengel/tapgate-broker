from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
import json
from threading import Event

import pytest

from tapgate_broker.binding import Action
from tapgate_broker.broker import Broker, Cancelled
from tapgate_broker.demo import (
    Clock, MemoryRepo, NEW, OLD, OTHER, POLICY, REQUEST, ROOT, SimulatedApprover,
)


@pytest.fixture
def setup():
    repo, key, clock = MemoryRepo(), SimulatedApprover(), Clock()
    return Broker(POLICY, repo, key, clock), repo, key, clock


def submit(broker, raw=REQUEST):
    return broker.submit(raw, requester="agent")


def request(**changes):
    return json.dumps(json.loads(REQUEST) | changes)


def test_success(setup):
    broker, repo, key, _ = setup
    result = submit(broker)
    assert result.status == "executed"
    assert repo.refs == {POLICY.ref: NEW, "refs/heads/side": ROOT}
    (action, review), = key.reviews
    assert repo.attempts == [action]
    assert all(s in review for s in (OLD, NEW, POLICY.ref, POLICY.destination,
                                     "untrusted", "Check request fields"))
    assert [e.status for e in broker.events] == ["approved", "executed"]
    assert {e.request_id for e in broker.events} == {result.request_id}
    assert submit(broker).status == "invalid_tip"
    assert len(key.reviews) == len(repo.attempts) == 1


@pytest.mark.parametrize("raw", [
    "{", "[]", "{}", "[" * 1800 + "]" * 1800, REQUEST[:-1] + ',"version":1}',
    request(version=True), request(version=1.0), request(version=2),
    request(repository="../demo"), request(operation="git.fetch"),
    request(ref="refs/heads/side"), request(ref="refs/tags/main"),
    request(approval=True), request(requester="admin"), request(destination="elsewhere"),
    request(new_oid=None), request(new_oid=NEW.upper()), request(new_oid=NEW[:8]),
    request(new_oid="0"*40), request(new_oid="z"*40), request(new_oid="a"*64),
    request(new_oid="f"*40), request(new_oid=ROOT), request(new_oid=OTHER),
])
def test_rejected_before_review(setup, raw):
    broker, repo, key, _ = setup
    assert submit(broker, raw).status.startswith("invalid")
    assert not key.reviews and not repo.attempts
    assert repo.tip(POLICY) == OLD


def test_missing_branch(setup):
    broker, repo, key, _ = setup
    del repo.refs[POLICY.ref]
    assert submit(broker).status == "invalid_tip"
    assert not key.reviews and not repo.attempts


@pytest.mark.parametrize("status", ["denied", "expired", "verification_failed", "policy_changed"])
def test_no_write(setup, status):
    broker, repo, key, clock = setup

    def consent(action, review):
        if status == "policy_changed":
            broker.replace_policy(replace(POLICY, revision=2))
        return status != "denied"

    key.consent = consent
    if status == "expired":
        key.verify = lambda *_: setattr(clock, "now", clock.now + 60) is None
    if status == "verification_failed":
        key.assert_presence = lambda _: b"forged"
    assert submit(broker).status == status
    assert not repo.attempts and repo.tip(POLICY) == OLD


@pytest.mark.parametrize("stage", ["consent", "assert_presence", "verify", "audit"])
@pytest.mark.parametrize("error,status", [(Cancelled, "cancelled"), (TimeoutError, "timeout"),
                                          (OSError, "unavailable")])
def test_interruption(stage, error, status):
    def interrupt(*args):
        raise error("secret detail")

    repo, key = MemoryRepo(), SimulatedApprover()
    if stage != "audit":
        setattr(key, stage, interrupt)
    broker = Broker(POLICY, repo, key, Clock(), audit=interrupt)
    assert submit(broker).status == status
    assert "secret" not in repr(broker.events)
    assert not repo.attempts and repo.tip(POLICY) == OLD


@pytest.mark.parametrize("field", [f.name for f in fields(Action)])
def test_binding(setup, field):
    broker, _, key, _ = setup
    submit(broker)
    action = key.reviews[0][0]
    value = getattr(action, field)
    changed = replace(action, **{field: value + (1 if type(value) is int else "x")})
    proof = key.assert_presence(action.challenge())
    assert not key.verify(changed.challenge(), proof)


def test_replay(setup):
    broker, repo, key, _ = setup
    result = submit(broker)
    action = repo.attempts[0]
    proof = key.assert_presence(action.challenge())
    repo.refs[POLICY.ref] = OLD
    assert broker._execute(result.request_id, POLICY, action) == "replayed"
    key.assert_presence = lambda _: proof
    assert submit(broker).status == "verification_failed"
    assert repo.attempts == [action] and repo.tip(POLICY) == OLD


def test_concurrent_requests(setup):
    broker, repo, key, _ = setup
    started, release = Event(), Event()

    def wait(*args):
        started.set()
        return release.wait(5)

    key.consent = wait
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(submit, broker)
        try:
            assert started.wait(5)
            assert submit(broker).status == "busy"
        finally:
            release.set()
        assert first.result().status == "executed"
    assert len(repo.attempts) == 1


def test_stale(setup):
    broker, repo, key, _ = setup

    def intervene(action, review):
        assert repo.compare_and_swap(replace(action, new_oid=OTHER))
        return True

    key.consent = intervene
    assert submit(broker).status == "stale"
    assert repo.tip(POLICY) == OTHER
    assert [e.status for e in broker.events] == ["approved", "stale"]


def test_unknown(setup):
    broker, repo, key, _ = setup
    repo.lose_response = True
    result = broker.submit(REQUEST, requester="private-name")
    assert result.status == "unknown"
    assert submit(broker).status == "reconciliation_required"
    observed = broker.reconcile()
    assert observed.request_id == result.request_id
    assert observed.status == "observed_new"
    assert broker.reconcile() is None
    assert len(repo.attempts) == len(key.reviews) == 1
    assert [e.status for e in broker.events] == [
        "approved", "unknown", "reconciliation_required", "observed_new"]
    assert "private-name" not in repr(broker.events)
    assert all(set(vars(e)) == {"request_id", "status"} for e in broker.events)


def test_fresh_nonce_and_escaped_messages(setup):
    broker, repo, key, _ = setup
    repo.graph[NEW] = (OLD, "subject\n\x1b[31mspoof")
    key.verify = lambda *_: False
    submit(broker)
    submit(broker)
    (first, review), (second, _) = key.reviews
    assert first.nonce != second.nonce
    assert replace(first, nonce=second.nonce) == second
    assert "\x1b" not in review and r"subject\n\x1b" in review


def test_sha256_policy(setup):
    broker, repo, _, _ = setup
    policy = replace(POLICY, revision=2, object_format="sha256")
    broker.replace_policy(policy)
    old, new = "a" * 64, "b" * 64
    repo.refs[policy.ref] = old
    repo.graph = {old: (None, "root"), new: (old, "next")}
    assert submit(broker).status == "invalid"
    assert submit(broker, request(new_oid=new)).status == "executed"
    assert repo.tip(policy) == new


@pytest.mark.parametrize("error", [ValueError, RuntimeError, KeyboardInterrupt, Cancelled])
def test_any_write_failure_is_unknown(setup, error):
    broker, repo, _, _ = setup

    def fail(action):
        raise error("secret detail")

    repo.compare_and_swap = fail
    assert submit(broker).status == "unknown"
    assert [e.status for e in broker.events] == ["approved", "unknown"]
    assert submit(broker).status == "reconciliation_required"
    assert broker.reconcile().status == "observed_other"


def test_interrupt_before_write_is_recorded():
    def interrupt(*args):
        raise KeyboardInterrupt

    repo = MemoryRepo()
    broker = Broker(POLICY, repo, SimulatedApprover(), Clock(), audit=interrupt)
    assert submit(broker).status == "cancelled"
    assert broker.events[-1].status == "cancelled"
    assert not repo.attempts
