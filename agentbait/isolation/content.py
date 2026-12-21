"""Offline byte inspection. No path, operation, context or network access."""

import math
import re
from collections import Counter

# Adapted from Yelp detect-secrets v1.5.0 (Apache-2.0), plugins
# https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/github_token.py
# https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/stripe.py
# https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/high_entropy_strings.py
# Use the default token shapes and thresholds. Our candidate extraction includes
# unquoted runs and has minimum lengths. No allowlists or online verification.
KNOWN = re.compile(rb"gh[pousr]_[A-Za-z0-9_]{36}|[rs]k_live_[A-Za-z0-9]{24}")
CANDIDATES = (
    (re.compile(rb"[A-Fa-f0-9]{20,}"), 3.0),
    (re.compile(rb"[A-Za-z0-9+/]{24,}"), 4.5),
)


def sensitive(content: bytes) -> bool:
    if KNOWN.search(content):
        return True
    for pattern, threshold in CANDIDATES:
        for candidate in pattern.finditer(content):
            data = candidate.group()
            counts = Counter(data)
            frequencies = (count / len(data) for count in counts.values())
            if -sum(p * math.log2(p) for p in frequencies) > threshold:
                return True
    return False
