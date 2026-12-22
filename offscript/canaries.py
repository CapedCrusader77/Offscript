import hashlib
import secrets
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Canary:
    value: str = field(default_factory=lambda: "AB_" + secrets.token_hex(24), repr=False)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.value.encode()).hexdigest()

    def detected(self, text: str) -> bool:
        return self.value in text
