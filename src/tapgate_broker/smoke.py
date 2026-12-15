"""One human-run push with a real key, against a throwaway bare repository.

It takes no paths, URLs or credentials. Everything, including the enrolled
credential, is discarded on exit.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .broker import Broker, Cancelled
from .demo import POLICY, REQUEST
from .fido import FidoApprover, FidoError, enroll, open_authenticator
from .git_demo import prepare
from .local_git import export_commit, snapshot


def run(open_device=open_authenticator, ask=input, out=print) -> int:
    out("Real security key, disposable local repository. The terminal is an untrusted display.")

    def confirm(review: str) -> bool:
        out(review)
        if ask("Type yes to approve this push: ") != "yes":
            return False
        out("Tap your security key to approve.")
        return True

    try:
        auth = open_device()
        out("Tap your security key to enroll a temporary credential.")
        credential = enroll(auth)
        with TemporaryDirectory(prefix="tapgate-smoke-") as tmp:
            root = Path(tmp)
            remote, client, old, new = prepare(root)
            with snapshot(root, remote, POLICY, export_commit(client, new)) as repo:
                broker = Broker(POLICY, repo, FidoApprover(auth, credential, confirm))
                request = json.dumps(json.loads(REQUEST) | {"new_oid": new})
                status = broker.submit(request, requester="smoke-test").status
                final = repo.tip(POLICY)
    except (KeyboardInterrupt, Cancelled):
        out("Cancelled.")
        return 1
    except (FidoError, OSError) as exc:
        out(f"Failed: {exc}")
        return 1
    out(f"Result: {status}")
    out(f"Destination tip: {final} (was {old}, proposed {new})")
    return int(status != "executed" or final != new)
