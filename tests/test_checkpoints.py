"""A separate synthetic witness covers the ordered stream, including global events."""

import json
import secrets

import pytest

from agent_release_lab.governance.checkpoints import inspect_history
from agent_release_lab.synthetic_cases import setup


@pytest.fixture
def witness(tmp_path):
    service, request, _, _ = setup(tmp_path, {"change": "prompt", "fresh": True})
    path = tmp_path / "witness"
    path.mkdir()
    key = path / "key"
    key.write_bytes(secrets.token_bytes(32))
    args = service.registry.path, path / "latest", key
    return service, request, args


def test_missing_invalid_tail_and_advance(witness):
    service, request, args = witness
    _, anchor, key = args
    for action in ("verify", "advance"):
        with pytest.raises(FileNotFoundError):
            inspect_history(*args, action)
    first = inspect_history(*args, "init")
    assert first == inspect_history(*args)
    assert first["status"] == "verified"
    with pytest.raises(FileExistsError):
        inspect_history(*args, "init")
    service.assess("submitter", request)
    assert inspect_history(*args) == first | {"unverified_events": 1, "status": "unverified_tail"}
    assert inspect_history(*args, "advance")["verified_through"] == first["verified_through"] + 1
    assert inspect_history(*args)["status"] == "verified"
    original = anchor.read_bytes()
    anchor.write_text(json.dumps(json.loads(original) | {"through": 1}))
    with pytest.raises(ValueError):
        inspect_history(*args)
    anchor.write_bytes(original)
    key.write_bytes(secrets.token_bytes(32))
    with pytest.raises(ValueError):
        inspect_history(*args)


@pytest.mark.parametrize("mutation", [
    "UPDATE governance_audit SET actor='different' WHERE id=1",
    "UPDATE governance_audit SET details=x'7b7d' WHERE id=2",
    "DELETE FROM governance_audit WHERE id=2",
    "UPDATE governance_audit SET id=CASE id WHEN 1 THEN 0 ELSE id END WHERE id=1",
    "DELETE FROM governance_audit WHERE id=(SELECT MAX(id) FROM governance_audit)",
    "UPDATE governance_audit SET id=-id WHERE id IN (1,2); UPDATE governance_audit SET id=3+id WHERE id<0",
])
def test_tamper_cannot_be_reanchored(witness, mutation):
    service, _, args = witness
    inspect_history(*args, "init")
    before = args[1].read_bytes()
    with service.registry.transaction(write=True) as db:
        db.executescript(mutation)
    for operation in ("verify", "advance"):
        with pytest.raises(ValueError):
            inspect_history(*args, operation)
    assert args[1].read_bytes() == before
