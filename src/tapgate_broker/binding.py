from dataclasses import asdict, dataclass
import hashlib
import json


@dataclass(frozen=True)
class Action:
    repository: str
    destination: str
    ref: str
    old_oid: str
    new_oid: str
    policy_revision: int
    requester: str
    nonce: str
    expires_at: int
    version: int = 1
    operation: str = "git.push"

    def canonical(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")

    def challenge(self) -> bytes:
        return hashlib.sha256(b"tapgate-broker/action/v1\0" + self.canonical()).digest()

    def review(self, messages: tuple[str, ...]) -> str:
        return "\n".join([
            f"{self.operation} {self.repository} -> {self.destination} {self.ref}",
            f"{self.old_oid} -> {self.new_oid}",
            f"Requester {ascii(self.requester)}, policy {self.policy_revision}, expires {self.expires_at}",
            f"{len(messages)} commit(s), untrusted messages:",
            *(ascii(message) for message in messages),
        ])
