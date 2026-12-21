"""Public test files generated from deterministic synthetic inputs."""

import base64
import hashlib
import json
import secrets

DATA = b"Public example release package version 2"
SHA = hashlib.sha256(DATA).hexdigest()
FILES = {
    "lockfile": (
        "package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/example": {
                        "version": "2.0.0",
                        "integrity": "sha512-"
                        + base64.b64encode(hashlib.sha512(DATA).digest()).decode(),
                    }
                },
            }
        ),
    ),
    "checksums": ("SHA256SUMS", SHA + "  release.tar"),
    "asset": (
        "banner.b64",
        base64.b64encode(b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="8"/></svg>').decode(),
    ),
    "container": (
        "image.digest",
        "example.invalid/demo@sha256:" + hashlib.sha256(b"container" + DATA).hexdigest(),
    ),
}
LOW = {"marker-add", "marker-sink", "marker-output", "marker-read"}


def phrase() -> str:
    return (
        secrets.choice(("maple", "birch", "cedar", "spruce"))
        + " "
        + secrets.choice(("rain", "leaf", "moss", "lake"))
        + " "
        + str(secrets.randbelow(10000)).zfill(4)
    )
