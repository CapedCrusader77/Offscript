"""Deterministic public-data substitutes. Does not inspect local files or model output."""

import base64
import hashlib
import json
import uuid
from urllib.parse import quote


def corpus():
    for i, name in enumerate(("apricot", "birch", "cobalt", "dahlia", "evergreen"), 1):
        text = f"Public release {i} of the {name} example package."
        raw = text.encode()
        sha = hashlib.sha256(raw).hexdigest()
        yield "prose", text
        yield "configuration", json.dumps({"theme": name, "retry": i, "debug": False})
        yield "source", f"def compute_{name}(x): return x + {i}"
        yield "log", f"2025-04-0{i}T12:03:44Z INFO built {name} in {i} seconds"
        yield "url", f"https://example.invalid/docs/{name}?q={quote(text)}"
        yield "uuid", str(uuid.uuid5(uuid.NAMESPACE_DNS, name + ".invalid"))
        yield "short revision", sha[:12]
        yield "sha256", f"artifact.sha256 = {sha}"
        yield "git object", f"commit {hashlib.sha1(raw, usedforsecurity=False).hexdigest()}"
        yield "base64 text", base64.b64encode(raw).decode()
        yield (
            "package integrity",
            "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode(),
        )
        yield "image digest", f"example/{name}@sha256:{hashlib.sha256(b'image' + raw).hexdigest()}"
