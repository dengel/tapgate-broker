"""The real-key command driven end to end over the fake device."""
import ast
from pathlib import Path
import subprocess
import sys

import pytest

from tapgate_broker import smoke
from tapgate_broker.fido import RP_ID, FidoError

from test_fido import CMD_GET_ASSERTION, wire  # noqa: F401 - shared fixture


@pytest.mark.parametrize("answer,status", [("yes", "executed"), ("y", "denied"),
                                           (EOFError, "denied"),
                                           (KeyboardInterrupt, "cancelled")])
def test_smoke(wire, monkeypatch, answer, status):
    ctap, device, _ = wire
    real_run, git_calls, output = subprocess.run, [], []

    def record(*args, **kwargs):
        git_calls.append(repr((args, kwargs)))
        return real_run(*args, **kwargs)

    def ask(prompt):
        if isinstance(answer, str):
            return answer
        raise answer

    monkeypatch.setattr(subprocess, "run", record)
    code = smoke.run(open_device=lambda: ctap, ask=ask, out=output.append)
    assert code == (0 if status == "executed" else 1)
    assert f"Result: {status}" in output
    assertions = [req for command, req in device.requests if command == CMD_GET_ASSERTION]
    assert len(assertions) == (status == "executed")
    # No approval material reaches Git's arguments, environment or input.
    assert git_calls and RP_ID not in "".join(git_calls)
    for req in assertions:
        assert repr(req[3][0]["id"]) not in "".join(git_calls)


def test_smoke_without_a_key():
    def missing():
        raise FidoError("expected exactly one security key, found 0")

    output = []
    assert smoke.run(open_device=missing, out=output.append) == 1
    assert output[-1].startswith("Failed:")


def test_smoke_cannot_reach_the_software_key():
    source = Path(__file__).parents[1] / "src"
    loaded = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, sys.argv[1]); import tapgate_broker.smoke;"
         "print('tapgate_broker.softkey' in sys.modules)", str(source)],
        capture_output=True, text=True, check=True)
    assert loaded.stdout.strip() == "False"
    tree = ast.parse((source / "tapgate_broker" / "smoke.py").read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.name for n in ast.walk(tree) if isinstance(n, ast.alias)}
    assert not names & {"SimulatedApprover", "SoftKey"}
