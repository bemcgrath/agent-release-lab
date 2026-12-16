"""Offline trust administration for the local governance database."""

import argparse
import json
import os
from pathlib import Path

from ..registry import Registry
from .models import LocalTrust
from .service import Governance


def archive_trust(directory: Path, trust: LocalTrust) -> None:
    """Retain the exact verification configuration under independent operator custody."""
    path = directory / (trust.fingerprint + ".trust-archive")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        if LocalTrust.from_json(path.read_bytes()).fingerprint != trust.fingerprint:
            raise ValueError("Archive conflict")
    else:
        with os.fdopen(fd, "wb") as stream:
            stream.write(trust.canonical_bytes())
            stream.flush()
            os.fsync(stream.fileno())


def main() -> None:
    parser = argparse.ArgumentParser(description="Activate the operator's local governance trust configuration")
    parser.add_argument("action", choices=["activate"])
    parser.parse_args()
    trust_path = os.environ.get("AGENT_RELEASE_LAB_TRUST")
    if not trust_path:
        parser.error("Set AGENT_RELEASE_LAB_TRUST to the local trust configuration file")
    database = os.environ.get("AGENT_RELEASE_LAB_DB", "agent-release-lab.sqlite3")
    try:
        trust = LocalTrust.from_json(Path(trust_path).read_bytes())
        if trust.shared:
            archive = os.environ.get("AGENT_RELEASE_LAB_TRUST_ARCHIVE")
            if not archive:
                parser.error("Set AGENT_RELEASE_LAB_TRUST_ARCHIVE to a protected directory outside the repository")
            archive_trust(Path(archive), trust)
    except (OSError, ValueError, RecursionError):
        parser.error("The local trust configuration file could not be read, validated or archived")
    revision = Governance(Registry(database), trust).activate_trust()
    print(json.dumps(revision))


if __name__ == "__main__":
    main()
