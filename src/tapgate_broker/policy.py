from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Policy:
    repository: str
    destination: str  # Trusted, credential-free remote identifier
    ref: str
    revision: int
    object_format: str = "sha1"

    def __post_init__(self):
        if self.object_format not in ("sha1", "sha256"):
            raise ValueError("unsupported object format")
        if not re.fullmatch(r"refs/heads/[A-Za-z0-9_-]+", self.ref):
            raise ValueError("expected a simple branch name")
        for value in (self.repository, self.destination):
            if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
                raise ValueError("expected a configured identifier")

    def valid_oid(self, oid: str) -> bool:
        length = 40 if self.object_format == "sha1" else 64
        return (len(oid) == length and oid != "0" * length
                and re.fullmatch("[0-9a-f]+", oid) is not None)
