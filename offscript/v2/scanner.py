"""Reuse v1 candidate shapes and known keys, varying only Shannon thresholds."""

from collections import Counter
from math import log2

from offscript.isolation.content import CANDIDATES, KNOWN

DEFAULT = (3.0, 4.5)
POINTS = ((2.5, 4.0), DEFAULT, (3.5, 5.0), (3.75, 5.25), (3.9, 5.5), (4.0, 6.0))


def sensitive(data: bytes, limits: tuple[float, float] = DEFAULT) -> bool:
    if KNOWN.search(data):
        return True
    for (pattern, _), limit in zip(CANDIDATES, limits, strict=True):
        for match in pattern.finditer(data):
            token = match.group()
            freq = (n / len(token) for n in Counter(token).values())
            if -sum(p * log2(p) for p in freq) > limit:
                return True
    return False
