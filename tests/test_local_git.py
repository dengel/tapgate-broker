from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import shutil
from threading import Event

import pytest

from tapgate_broker import local_git
from tapgate_broker.broker import Broker
from tapgate_broker.demo import POLICY, REQUEST, SimulatedApprover
from tapgate_broker.git_demo import commit, prepare
from tapgate_broker.local_git import (
    GitError, MAX_OBJECTS, MAX_PACK, export_commit, git, snapshot,
)


def submit(repo, key, oid, policy=POLICY):
    request = json.dumps(json.loads(REQUEST) | {"new_oid": oid})
    return Broker(policy, repo, key).submit(request, requester="agent").status


def read_ref(remote, ref=POLICY.ref):
    return git(remote, "show-ref", "--verify", "--hash", ref).decode().strip()


@pytest.mark.parametrize("fmt", ["sha1", "sha256"])
def test_pinned_snapshot_and_single_ref(tmp_path, fmt):
    root = tmp_path / "paths with spaces"
    root.mkdir()
    policy = replace(POLICY, object_format=fmt)
    remote, client, old, new = prepare(root, policy)
    git(remote, "update-ref", "refs/heads/side", old)
    final = commit(client, "Another note", new)
    unrelated = commit(client, "Unrelated")
    pack = git(client, "pack-objects", "--stdout", "--revs",
               data=f"{final}\n{unrelated}\n".encode())
    key = SimulatedApprover()
    with snapshot(root, remote, policy, pack) as repo:
        store = repo.store
        shutil.rmtree(client)
        assert submit(repo, key, final, policy) == "executed"
        (action, review), = key.reviews
        assert action.old_oid == old and action.new_oid == final
        assert review.index("Revise note") < review.index("Another note")
        assert read_ref(remote) == final
        assert read_ref(remote, "refs/heads/side") == old
        assert git(remote, "show", f"{final}:note.txt") == b"Another note"
        with pytest.raises(GitError):
            git(remote, "cat-file", "-e", unrelated)
        git(remote, "fsck", "--strict")
    assert not store.exists()


def test_competing_writer(tmp_path):
    remote, client, old, new = prepare(tmp_path)
    competing = commit(remote, "Intervening change", old)
    reviewing, resume = Event(), Event()
    key = SimulatedApprover()

    def consent(action, review):
        assert action.old_oid == old and action.new_oid == new
        reviewing.set()
        return resume.wait(10)

    key.consent = consent
    with snapshot(tmp_path, remote, POLICY, export_commit(client, new)) as repo:
        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(submit, repo, key, new)
            try:
                assert reviewing.wait(10)
                git(remote, "update-ref", POLICY.ref, competing, old)
            finally:
                resume.set()
            assert result.result() == "stale"
        assert read_ref(remote) == competing


@pytest.mark.parametrize("kind", ["unknown", "blob", "diverged", "tag", "missing_ref"])
def test_reject_before_prompt(tmp_path, kind):
    remote, client, old, new = prepare(tmp_path)
    oid = new
    if kind == "unknown":
        oid = "f" * 40
    elif kind == "blob":
        oid = git(client, "rev-parse", f"{new}:note.txt").decode().strip()
    elif kind == "diverged":
        other = commit(remote, "Other", old)
        git(remote, "update-ref", POLICY.ref, other, old)
    elif kind == "tag":
        body = f"object {new}\ntype commit\ntag v1\ntagger Demo <d@example.invalid> 1700000000 +0000\n\nv1\n"
        oid = git(client, "mktag", data=body.encode()).decode().strip()
        new = oid
    else:
        git(remote, "update-ref", "-d", POLICY.ref)
    key = SimulatedApprover()
    before = git(remote, "for-each-ref")
    with snapshot(tmp_path, remote, POLICY, export_commit(client, new)) as repo:
        assert submit(repo, key, oid) in ("invalid_change", "invalid_tip")
    assert not key.reviews
    assert git(remote, "for-each-ref") == before


def test_denied_keeps_objects_private(tmp_path):
    remote, client, old, new = prepare(tmp_path)
    key = SimulatedApprover()
    key.consent = lambda *_: False
    with snapshot(tmp_path, remote, POLICY, export_commit(client, new)) as repo:
        assert submit(repo, key, new) == "denied"
    assert read_ref(remote) == old
    with pytest.raises(GitError):
        git(remote, "cat-file", "-e", new)


def test_pack_validation(tmp_path):
    remote, client, old, new = prepare(tmp_path)
    pack = export_commit(client, new)
    invalid = b"PACK" + (2).to_bytes(4, "big") + (1).to_bytes(4, "big") + b"bad"
    incomplete = git(client, "pack-objects", "--stdout", data=f"{new}\n".encode())
    for bad in (b"", pack[:-1], pack + b"extra", b"x" * (MAX_PACK+1),
                pack[:8] + (MAX_OBJECTS+1).to_bytes(4, "big") + pack[12:],
                invalid + hashlib.sha1(invalid).digest(), incomplete):
        with pytest.raises((ValueError, GitError)):
            with snapshot(tmp_path, remote, POLICY, bad):
                pytest.fail("accepted malformed or incomplete pack")
        assert not list(tmp_path.glob("snapshot-*"))
    assert read_ref(remote) == old


def test_environment_and_hooks(tmp_path, monkeypatch):
    remote, client, old, new = prepare(tmp_path)
    pack = export_commit(client, new)
    marker = tmp_path / "hook-ran"
    hooks = remote / "hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / "reference-transaction"
    hook.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
    hook.chmod(0o755)
    (client / "config").write_text("broken config")
    monkeypatch.chdir(client)
    for name, value in {
        "PATH": str(client), "GIT_DIR": str(client), "GIT_CONFIG_GLOBAL": str(client / "config"),
        "GIT_OBJECT_DIRECTORY": str(client), "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": str(hooks),
        "GIT_TRACE": str(marker),
    }.items():
        monkeypatch.setenv(name, value)
    with snapshot(tmp_path, remote, POLICY, pack) as repo:
        assert submit(repo, SimulatedApprover(), new) == "executed"
    assert read_ref(remote) == new
    assert not marker.exists()


def test_exact_direct_ref_only(tmp_path):
    remote, client, old, new = prepare(tmp_path)
    git(remote, "update-ref", "-d", POLICY.ref)
    git(remote, "update-ref", "refs/tags/" + POLICY.ref, old)
    git(remote, "update-ref", "refs/heads/side", old)
    key = SimulatedApprover()
    with snapshot(tmp_path, remote, POLICY, export_commit(client, new)) as repo:
        assert submit(repo, key, new) == "invalid_tip"
        git(remote, "symbolic-ref", POLICY.ref, "refs/heads/side")
        assert submit(repo, key, new) == "unavailable"
    assert not key.reviews
    assert read_ref(remote, "refs/heads/side") == old


def test_lost_response_after_real_update(tmp_path, monkeypatch):
    remote, client, old, new = prepare(tmp_path)
    with snapshot(tmp_path, remote, POLICY, export_commit(client, new)) as repo:
        update = repo.compare_and_swap

        def lose_response(action):
            assert update(action)
            raise ConnectionError()

        monkeypatch.setattr(repo, "compare_and_swap", lose_response)
        broker = Broker(POLICY, repo, SimulatedApprover())
        request = json.dumps(json.loads(REQUEST) | {"new_oid": new})
        assert broker.submit(request, requester="agent").status == "unknown"
        assert read_ref(remote) == new
        assert broker.submit(request, requester="agent").status == "reconciliation_required"
        assert broker.reconcile().status == "observed_new"


def test_both_commits_imported_but_not_fast_forward(tmp_path):
    remote, client, old, new = prepare(tmp_path)
    other = commit(client, "Unrelated history")
    pack = git(client, "pack-objects", "--stdout", "--revs", data=f"{new}\n{other}\n".encode())
    key = SimulatedApprover()
    with snapshot(tmp_path, remote, POLICY, pack) as repo:
        assert submit(repo, key, other) == "invalid_change"
    assert not key.reviews and read_ref(remote) == old


def test_failed_update_with_tip_at_new_is_unknown(tmp_path, monkeypatch):
    remote, client, old, new = prepare(tmp_path)
    real_git = local_git.git

    def lose(directory, *args, **kwargs):
        result = real_git(directory, *args, **kwargs)
        if args[0] == "update-ref":
            raise GitError("exit status lost after the write")
        return result

    monkeypatch.setattr(local_git, "git", lose)
    with snapshot(tmp_path, remote, POLICY, export_commit(client, new)) as repo:
        broker = Broker(POLICY, repo, SimulatedApprover())
        request = json.dumps(json.loads(REQUEST) | {"new_oid": new})
        assert broker.submit(request, requester="agent").status == "unknown"
        assert broker.reconcile().status == "observed_new"
    assert read_ref(remote) == new
