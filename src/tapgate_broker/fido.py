# Portions adapted from Tapgate src/tapgate/fido.py at 97237d8, under this notice:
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

"""FIDO2 enrollment and approval over CTAP2.

The broker's frozen action challenge is the getAssertion clientDataHash. The
credential and signature counter live in memory only. Nothing here runs Git or
holds a Git credential: the approval key can sign a challenge and nothing else.

Counter policy: each accepted assertion must report a strictly larger count
than the last one. Authenticators that always report zero are unsupported.
Attestation is not verified, so enrollment trusts whichever key is tapped.
"""
from dataclasses import dataclass
import hashlib
import os
import threading
from typing import Any, Callable, Protocol

from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap import CtapError
from fido2.webauthn import AuthenticatorData

from .broker import Cancelled

RP_ID = "tapgate-broker.invalid"  # Never share Tapgate's: credentials must not cross.
RP_ID_HASH = hashlib.sha256(RP_ID.encode()).digest()
UP = AuthenticatorData.FLAG.UP
AT = AuthenticatorData.FLAG.AT
BACKUP_FLAGS = AuthenticatorData.FLAG.BE | AuthenticatorData.FLAG.BS
CANCEL_GRACE_SECONDS = 2.0


class FidoError(Exception):
    """Enrollment or assertion failed. Always a deny."""


class Authenticator(Protocol):
    """The two CTAP2 calls used; fido2.ctap2.Ctap2 satisfies this."""

    def make_credential(self, *args: Any, **kwargs: Any) -> Any: ...

    def get_assertion(self, *args: Any, **kwargs: Any) -> Any: ...


@dataclass(frozen=True)
class Credential:
    credential_id: bytes
    public_key: ES256
    counter: int  # signCount reported at enrollment


def open_authenticator() -> Authenticator:
    """The single connected CTAP2 HID device. Only the smoke command calls this."""
    from fido2.ctap2 import Ctap2
    from fido2.hid import CtapHidDevice

    try:
        devices = list(CtapHidDevice.list_devices())
        if len(devices) != 1:
            raise FidoError(f"expected exactly one security key, found {len(devices)}")
        return Ctap2(devices[0])
    except (FidoError, OSError):
        raise
    except Exception as exc:
        raise FidoError(f"cannot open security key ({type(exc).__name__})") from exc


def _run_cancellable(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a blocking authenticator call so an interrupt can cancel it.

    The call runs in a worker thread. If the waiting thread is interrupted, the
    event makes fido2 send CTAPHID_CANCEL before the exception continues.
    """
    event = threading.Event()
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["result"] = fn(*args, event=event, **kwargs)
        except BaseException as exc:  # handed back to the caller
            box["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    try:
        while worker.is_alive():
            worker.join(0.1)  # short joins so signal handlers run promptly
    except BaseException:
        event.set()
        worker.join(CANCEL_GRACE_SECONDS)
        raise
    if "error" in box:
        raise box["error"]
    return box["result"]


def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Map authenticator failures onto the outcomes the broker records."""
    try:
        return _run_cancellable(fn, *args, **kwargs)
    except KeyboardInterrupt:
        raise Cancelled from None
    except (Cancelled, OSError):  # OSError includes TimeoutError
        raise
    except CtapError as exc:
        if exc.code in (CtapError.ERR.OPERATION_DENIED, CtapError.ERR.KEEPALIVE_CANCEL):
            raise Cancelled from None
        if exc.code in (CtapError.ERR.USER_ACTION_TIMEOUT, CtapError.ERR.ACTION_TIMEOUT):
            raise TimeoutError("security key timed out") from None
        raise FidoError(f"security key error {int(exc.code):#04x}") from exc
    except Exception as exc:
        raise FidoError(f"security key call failed ({type(exc).__name__})") from exc


def enroll(auth: Authenticator) -> Credential:
    """Create a non-resident ES256 credential. Requires a tap."""
    response = _call(
        auth.make_credential,
        os.urandom(32),
        {"id": RP_ID, "name": "tapgate-broker"},
        {"id": os.urandom(16), "name": "tapgate-broker", "displayName": "tapgate-broker"},
        [{"type": "public-key", "alg": ES256.ALGORITHM}],
        options={"rk": False},
    )
    data = response.auth_data
    created = data.credential_data
    if data.rp_id_hash != RP_ID_HASH:
        raise FidoError("enrollment rpIdHash mismatch")
    if not data.flags & UP or not data.flags & AT or created is None:
        raise FidoError("enrollment lacks user presence or credential data")
    if data.flags & BACKUP_FLAGS:
        raise FidoError("credential is not device-bound")
    if type(created.public_key) is not ES256 or not created.credential_id:
        raise FidoError("enrolled credential is not ES256")
    return Credential(bytes(created.credential_id), created.public_key, data.counter)


class FidoApprover:
    """The broker's Approver: typed consent, then a verified key assertion."""

    def __init__(self, auth: Authenticator, credential: Credential,
                 confirm: Callable[[str], bool]):
        self._auth = auth
        self._credential = credential
        self._counter = credential.counter
        self._confirm = confirm

    def consent(self, action, review: str) -> bool:
        try:
            return self._confirm(review)
        except EOFError:
            return False
        except KeyboardInterrupt:
            raise Cancelled from None

    def assert_presence(self, challenge: bytes) -> bytes:
        """Return the encoded assertion, or nothing (which never verifies)."""
        credential_id = self._credential.credential_id
        try:
            response = _call(
                self._auth.get_assertion, RP_ID, challenge,
                allow_list=[{"type": "public-key", "id": credential_id}],
            )
            return cbor.encode({
                1: response.credential["id"],
                2: bytes(response.auth_data),
                3: bytes(response.signature),
            })
        except (Cancelled, OSError):
            raise
        except Exception:
            return b""

    def verify(self, challenge: bytes, assertion: bytes) -> bool:
        """Check the assertion for this exact challenge, then advance the counter."""
        try:
            fields = cbor.decode(assertion)
            data = AuthenticatorData(fields[2])
            if (fields[1] != self._credential.credential_id
                    or data.rp_id_hash != RP_ID_HASH
                    or not data.flags & UP
                    or data.counter <= self._counter):
                return False
            self._credential.public_key.verify(bytes(data) + challenge, fields[3])
        except (Cancelled, TimeoutError):
            raise
        except Exception:  # any malformed or forged input is a deny
            return False
        self._counter = data.counter
        return True
