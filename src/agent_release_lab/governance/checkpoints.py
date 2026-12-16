"""Independent offline witness for the global governance audit stream."""

import argparse
import hmac
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal

from pydantic import Field

from ..identity import Digest, Record, canonical_json, sha256


class Checkpoint(Record):
    domain: Literal["agent-release-lab/audit/v1"]
    through: int = Field(gt=0)
    digest: Digest
    mac: Digest

    def signed_bytes(self):
        return canonical_json(self.model_dump(exclude={"mac"}))


def scan(db, anchor):
    """Stream the exact stored event bytes in one consistent read snapshot."""
    digest = sha256(b"agent-release-lab/audit/v1")
    count = 0
    for index, agent, event, actor, at, details in db.execute(
        "SELECT id, agent_id, event, actor, occurred_at, details FROM governance_audit ORDER BY id"
    ):
        count += 1
        if index != count or type(details) is not bytes:
            raise ValueError("Invalid event sequence")
        digest = sha256(canonical_json([digest, index, agent, event, actor, at, sha256(details)]))
        if anchor and index == anchor.through and digest != anchor.digest:
            raise ValueError("Audit prefix changed")
    if not count or (anchor and count < anchor.through):
        raise ValueError("Missing anchored history")
    return count, digest


def inspect_history(database: Path, checkpoint: Path, key_file: Path, action="verify"):
    """One offline custodian per registry. Only explicit initialization creates an anchor."""
    if action not in {"init", "advance", "verify"}:
        raise ValueError("Unknown operation")
    key = key_file.read_bytes()
    if len(key) != 32:
        raise ValueError("Expected a dedicated 32-byte witness key")
    anchor = None
    if action != "init":
        anchor = Checkpoint.from_json(checkpoint.read_bytes())
        if not hmac.compare_digest(anchor.mac, hmac.digest(key, anchor.signed_bytes(), "sha256").hex()):
            raise ValueError("Invalid checkpoint")
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        count, digest = scan(db, anchor)
    if action != "verify":
        payload = {"domain": "agent-release-lab/audit/v1", "through": count, "digest": digest}
        mac = hmac.digest(key, canonical_json(payload), "sha256").hex()
        anchor = Checkpoint(**payload, mac=mac)
        if action == "init":
            with checkpoint.open("xb") as output:
                output.write(anchor.canonical_bytes())
        else:
            with NamedTemporaryFile(dir=checkpoint.parent, delete=False) as output:
                output.write(anchor.canonical_bytes())
                output.flush()
                os.fsync(output.fileno())
            os.replace(output.name, checkpoint)
    return {"status": "verified" if count == anchor.through else "unverified_tail",
            "verified_through": anchor.through, "unverified_events": count - anchor.through}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init", "advance", "verify"])
    parser.add_argument("database", type=Path)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("key_file", type=Path)
    args = parser.parse_args()
    try:
        result = inspect_history(args.database, args.checkpoint, args.key_file, args.action)
    except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError, OverflowError):
        result = {"status": "verification_failed"}
    print(json.dumps(result))
    if result["status"] != "verified":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
