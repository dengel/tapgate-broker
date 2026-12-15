"""Disposable local Git fixtures. Never point the demo at an existing checkout."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .broker import Broker
from .demo import Clock, POLICY, REQUEST, SimulatedApprover
from .local_git import export_commit, git, init_bare, snapshot


def commit(path: Path, subject: str, parent: str | None = None) -> str:
    blob = git(path, "hash-object", "-w", "--stdin", data=subject.encode()).strip()
    tree = git(path, "mktree", data=b"100644 blob " + blob + b"\tnote.txt\n").strip()
    body = b"tree " + tree + b"\n"
    if parent:
        body += f"parent {parent}\n".encode()
    identity = b"Demo <demo@example.invalid> 1700000000 +0000\n"
    body += b"author " + identity + b"committer " + identity + b"\n" + subject.encode() + b"\n"
    return git(path, "hash-object", "-w", "-t", "commit", "--stdin", data=body).decode().strip()


def prepare(root: Path, policy=POLICY):
    remote, client = root / "remote.git", root / "client.git"
    for path in (remote, client):
        init_bare(path, policy)
        old = commit(path, "Initial note")
        git(path, "update-ref", policy.ref, old)
    new = commit(client, "Revise note", old)
    git(client, "update-ref", policy.ref, new, old)
    return remote, client, old, new


def run():
    print("Disposable local Git repositories. Simulated consent, software key.")
    with TemporaryDirectory(prefix="tapgate-") as tmp:
        root = Path(tmp)
        remote, client, old, new = prepare(root)
        pack = export_commit(client, new)
        key = SimulatedApprover()
        with snapshot(root, remote, POLICY, pack) as repo:
            broker = Broker(POLICY, repo, key, Clock())
            request = json.dumps(json.loads(REQUEST) | {"new_oid": new})
            result = broker.submit(request, requester="demo-agent")
            for _, review in key.reviews:
                print(review)
            print("Events:", " -> ".join(event.status for event in broker.events))
            final = repo.tip(POLICY)
            print("Final remote tip:", final)
            return int(result.status != "executed" or final != new or old == new)
