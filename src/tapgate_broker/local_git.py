"""Local bare Git adapter. Paths and executable are trusted broker configuration."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from .binding import Action
from .policy import Policy

MAX_PACK = 8 * 1024 * 1024
MAX_OBJECTS = 4096


class GitError(OSError):
    """Do not propagate Git diagnostics containing untrusted text to the client."""


def git(directory: Path, *args: str, data: bytes = b"", allow=(0,)) -> bytes:
    """Run only broker-selected commands in a controlled directory."""
    directory = directory.resolve(strict=True)
    env = {
        "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_DIR": str(directory),
    }
    try:
        result = subprocess.run(
            ["/usr/bin/git", "-c", "core.hooksPath=/dev/null",
             "-c", "credential.helper=", *args],
            cwd=directory, env=env, input=data, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=15,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("Git timed out") from exc
    if result.returncode not in allow:
        raise GitError(f"Git {args[0]} failed")
    return result.stdout


def init_bare(path: Path, policy: Policy):
    path.mkdir(mode=0o700)
    git(path, "init", "--bare", "--template=", "-b", "main",
        f"--object-format={policy.object_format}")


def export_commit(path: Path, oid: str) -> bytes:
    """Repack only objects reachable from a selected commit."""
    return git(path, "pack-objects", "--stdout", "--revs", data=f"{oid}\n".encode())


def _import(path: Path, pack: bytes, policy: Policy):
    if type(pack) is not bytes or not 12 < len(pack) <= MAX_PACK:
        raise ValueError("invalid pack size or type")
    digest = hashlib.new(policy.object_format)
    if (pack[:4] != b"PACK" or int.from_bytes(pack[4:8], "big") not in (2, 3)
            or not 1 <= int.from_bytes(pack[8:12], "big") <= MAX_OBJECTS):
        raise ValueError("invalid pack header")
    digest.update(pack[:-digest.digest_size])
    if digest.digest() != pack[-digest.digest_size:]:
        raise ValueError("invalid pack checksum")
    git(path, "index-pack", "--strict", "--stdin", data=pack)


@contextmanager
def snapshot(root: Path, remote: Path, policy: Policy, pack: bytes):
    """Import a self-contained pack into a fresh broker-owned object database."""
    with TemporaryDirectory(dir=root, prefix="snapshot-") as tmp:
        store = Path(tmp) / "objects.git"
        init_bare(store, policy)
        _import(store, pack, policy)
        yield LocalGit(policy, store, remote.resolve(strict=True))


class LocalGit:
    def __init__(self, policy: Policy, store: Path, remote: Path):
        self.policy = policy
        self.store = store
        self.remote = remote
        if (git(remote, "rev-parse", "--is-bare-repository") != b"true\n"
                or git(remote, "rev-parse", "--show-object-format").strip()
                != policy.object_format.encode()):
            raise GitError("expected a matching bare destination")

    def tip(self, policy: Policy) -> str | None:
        if policy != self.policy:
            raise GitError("unconfigured destination")
        # Avoid revision shorthand falling back to a similarly named tag.
        refs = git(self.remote, "for-each-ref", "--format=%(refname)%00%(objectname)%00%(symref)",
                   policy.ref)
        for row in refs.splitlines():
            ref, oid, target = row.split(b"\0")
            if ref == policy.ref.encode():
                if target:
                    raise GitError("symbolic destination")
                return oid.decode("ascii")
        return None

    def _check(self, action: Action):
        p = self.policy
        if (action.repository != p.repository or action.destination != p.destination
                or action.ref != p.ref or action.policy_revision != p.revision
                or not p.valid_oid(action.old_oid) or not p.valid_oid(action.new_oid)
                or action.old_oid == action.new_oid):
            raise GitError("action outside configured policy")

    def changes(self, action: Action) -> tuple[str, ...] | None:
        self._check(action)
        old, new = action.old_oid, action.new_oid
        for oid in (old, new):
            if git(self.store, "cat-file", "-t", oid, allow=(0, 128)) != b"commit\n":
                return None
        if git(self.store, "merge-base", "--all", old, new, allow=(0, 1)).strip() != old.encode():
            return None
        subjects = git(self.store, "log", "--reverse", "--no-show-signature",
                       "--format=%s", "-z", f"{old}..{new}")
        return tuple(s.decode("utf-8", "replace") for s in subjects.split(b"\0")[:-1])

    def compare_and_swap(self, action: Action) -> bool:
        self._check(action)
        pack = export_commit(self.store, action.new_oid)
        _import(self.remote, pack, self.policy)
        try:
            git(self.remote, "update-ref", "--no-deref", action.ref,
                action.new_oid, action.old_oid)
        except GitError:
            # A tip already at new_oid may be this write: leave it unknown.
            if self.tip(self.policy) not in (action.old_oid, action.new_oid):
                return False
            raise
        return True
