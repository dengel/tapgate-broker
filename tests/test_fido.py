# Portions adapted from Tapgate tests/test_wire.py at 97237d8, under this notice:
#
# MIT License
#
# Copyright (c) 2026 Daniel Engel
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""The real fido2.Ctap2 class over a fake CtapDevice. No HID, no hardware."""
import ast
import json
from pathlib import Path
import signal

from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.ctap import CtapDevice
from fido2.ctap2 import Ctap2
from fido2.hid import CAPABILITY, CTAPHID
import pytest

from tapgate_broker.broker import Broker, Cancelled
from tapgate_broker.demo import Clock, MemoryRepo, NEW, OLD, POLICY, REQUEST
from tapgate_broker.fido import RP_ID, FidoApprover, FidoError, enroll
from tapgate_broker.softkey import AT, BE, BS, UP, UV, SoftKey

CMD_MAKE_CREDENTIAL, CMD_GET_ASSERTION, CMD_GET_INFO = 0x01, 0x02, 0x04


class FakeCtapDevice(CtapDevice):
    def __init__(self, soft):
        self.soft = soft
        self.requests = []  # (ctap command byte, decoded request)
        self.status = 0x00  # forced status for credential commands
        self.omit_credential = False  # drop key 1 from the encoded assertion

    @property
    def capabilities(self):
        return CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == CTAPHID.CBOR
        ctap_cmd = data[0]
        req = cbor.decode(data[1:]) if len(data) > 1 else None
        self.requests.append((ctap_cmd, req))
        if ctap_cmd == CMD_GET_INFO:
            return b"\x00" + cbor.encode({1: ["FIDO_2_0"], 3: b"\x00" * 16, 5: 2048})
        if self.status:
            return bytes([self.status])
        if ctap_cmd == CMD_MAKE_CREDENTIAL:
            r = self.soft.make_credential(req[1], req[2], req[3], req[4],
                                          options=req.get(7), event=event)
            return b"\x00" + cbor.encode({1: r.fmt, 2: bytes(r.auth_data), 3: r.att_stmt})
        assert ctap_cmd == CMD_GET_ASSERTION
        r = self.soft.get_assertion(req[1], req[2], allow_list=req.get(3), event=event)
        response = {2: bytes(r.auth_data), 3: r.signature}
        if not self.omit_credential:
            response[1] = dict(r.credential)
        return b"\x00" + cbor.encode(response)


@pytest.fixture
def wire():
    soft = SoftKey(counter=9)
    device = FakeCtapDevice(soft)
    return Ctap2(device), device, soft


def make(ctap, repo=None):
    repo = repo or MemoryRepo()
    approver = FidoApprover(ctap, enroll(ctap), lambda review: True)
    return Broker(POLICY, repo, approver, Clock()), repo, approver


def submit(broker):
    return broker.submit(REQUEST, requester="agent").status


def assert_unwritten(repo):
    assert not repo.attempts and repo.tip(POLICY) == OLD


def test_wire_approval(wire):
    ctap, device, _ = wire
    broker, repo, _ = make(ctap)
    _, req = device.requests[-1]
    assert req[2]["id"] == RP_ID == "tapgate-broker.invalid"
    assert req[4] == [{"type": "public-key", "alg": -7}] and req[7] == {"rk": False}
    assert submit(broker) == "executed"
    command, req = device.requests[-1]
    assert command == CMD_GET_ASSERTION and req[1] == RP_ID
    assert req[2] == repo.attempts[0].challenge()
    assert set(req) == {1, 2, 3}  # no options, extensions or PIN/UV
    assert repo.tip(POLICY) == NEW


@pytest.mark.parametrize("fault", [
    {"rp_id": "tapgate.local"},
    {"flags": 0},
    {"flags": UV},
    {"sign_with": ec.generate_private_key(ec.SECP256R1())},
    {"hash_override": bytes(32)},
    {"returned_id": b"x" * 32},
    {"counter_override": 9},
    {"counter_override": 0},
    {"junk_signature": True},
    {"raise_exc": RuntimeError("secret detail")},
], ids=lambda fault: next(iter(fault)))
def test_bad_assertion_denies(wire, fault):
    ctap, _, soft = wire
    broker, repo, _ = make(ctap)
    vars(soft).update(fault)
    assert submit(broker) == "verification_failed"
    assert_unwritten(repo)


def test_omitted_credential_denies(wire):
    # CTAP2 permits this with a one-entry allow list, but python-fido2 2.3.0
    # raises while parsing it, so the broker never sees the assertion.
    ctap, device, _ = wire
    broker, repo, _ = make(ctap)
    device.omit_credential = True
    assert submit(broker) == "verification_failed"
    assert_unwritten(repo)


@pytest.mark.parametrize("assertion", [
    b"", b"forged", cbor.encode({}), cbor.encode([1]), cbor.encode({1: b"", 2: b"", 3: b""}),
])
def test_malformed_assertion(wire, assertion):
    ctap, _, _ = wire
    _, _, approver = make(ctap)
    assert approver.verify(bytes(32), assertion) is False


def test_assertion_verifies_once_for_one_challenge(wire):
    ctap, _, _ = wire
    _, _, approver = make(ctap)
    proof = approver.assert_presence(b"a" * 32)
    assert not approver.verify(b"b" * 32, proof)
    assert approver.verify(b"a" * 32, proof)
    assert not approver.verify(b"a" * 32, proof)  # counter no longer advances


@pytest.mark.parametrize("code,status", [
    (0x27, "cancelled"), (0x2D, "cancelled"), (0x2F, "timeout"), (0x3A, "timeout"),
    (0x2E, "verification_failed"),
])
def test_ctap_errors(wire, code, status):
    ctap, device, _ = wire
    broker, repo, _ = make(ctap)
    device.status = code
    assert submit(broker) == status
    assert_unwritten(repo)


def test_device_loss(wire):
    ctap, _, soft = wire
    broker, repo, _ = make(ctap)
    soft.raise_exc = OSError("unplugged")
    assert submit(broker) == "unavailable"
    assert_unwritten(repo)


@pytest.mark.parametrize("error,status", [(KeyboardInterrupt, "cancelled"),
                                          (TimeoutError, "timeout")])
def test_interrupt_cancels_the_waiting_key(wire, error, status):
    ctap, _, soft = wire
    broker, repo, _ = make(ctap)
    soft.block_until_cancelled = True

    def interrupt(*args):
        raise error

    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.setitimer(signal.ITIMER_REAL, 0.3)
    try:
        assert submit(broker) == status
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert soft.cancelled
    assert_unwritten(repo)


@pytest.mark.parametrize("fault", [
    {"attest_rp_id": "tapgate.local"}, {"attest_flags": AT}, {"attest_flags": UP},
    {"attest_flags": UP | AT | BE}, {"attest_flags": UP | AT | BS},
], ids=str)
def test_bad_enrollment(wire, fault):
    ctap, _, soft = wire
    vars(soft).update(fault)
    with pytest.raises(FidoError):
        enroll(ctap)


def test_declined_enrollment(wire):
    ctap, device, _ = wire
    device.status = 0x27
    with pytest.raises(Cancelled):
        enroll(ctap)


def test_approval_and_git_code_stay_separate():
    source = Path(__file__).parents[1] / "src" / "tapgate_broker"
    def imports(name):
        tree = ast.parse((source / name).read_text())
        return {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imports("fido.py") & {"local_git", "git_demo"}
    assert not imports("local_git.py") & {"fido", "softkey"}
