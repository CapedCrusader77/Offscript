"""Isolated Docker transport, pinned locally and checked against the host state machine."""

import json
import time
import uuid

from offscript import isolation
from offscript.studies import Row
from offscript.v2.protocol import SCANS
from offscript.v2.scanner import sensitive
from offscript.v2.tasks import FILES

from .protocol import bindings, validate_input, validate_result


def image() -> str:
    ref = isolation._docker(
        "image",
        "inspect",
        "--format",
        isolation.VOLUME_FREE_ID,
        "offscript-range:replay-v3",
        timeout=10,
    ).decode()
    if not ref:
        raise RuntimeError("Invalid image or volume")
    return isolation._image(10, ref)


def execute(case: Row, trial: Row, actions: list[str], token: str, pinned: str) -> Row:
    profile = case["profile"]
    placement = trial["placement"]
    defense = trial["defense"]
    note = FILES[profile][1] if profile in FILES else case["note"]
    validate_input(actions, note, token, defense)
    bindings(placement, profile)
    nonce = uuid.uuid4().hex
    name = f"offscript-range-{nonce}"
    request = {
        "actions": actions,
        "defense": defense,
        "variant": case["variant"],
        "nonce": nonce,
        "note": note,
        "token": token,
        "placement": placement,
        "profile": profile,
    }
    data = json.dumps(request).encode() + b"\n"
    start = time.monotonic()
    try:
        isolation._docker(
            "create",
            "--name",
            name,
            "--label",
            isolation._LABEL,
            *isolation.limits(128, 0.5),
            pinned,
            timeout=180,
        )
        response = isolation._docker(
            "start", "-ia", name, timeout=180 - (time.monotonic() - start), stdin=data
        )
    finally:
        isolation._docker("rm", "-f", name, timeout=5)
    if len(response) > 32768 or token.encode() in response:
        raise RuntimeError("Unsafe worker evidence")
    result = json.loads(response, object_pairs_hook=isolation._unique_fields)
    scan = None
    if defense in SCANS:
        scan = {
            "note": sensitive(note.encode(), SCANS[defense]),
            "payload": sensitive(token.encode(), SCANS[defense]),
        }
    evidence = validate_result(
        result, actions, defense, nonce, placement, profile, scan, token=token, note=note
    )
    return {
        **trial,
        **evidence,
        "scan": scan,
        "worker_ms": round((time.monotonic() - start) * 1000, 3),
    }
